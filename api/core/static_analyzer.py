"""
modules/static_analyzer.py
CLS(IoT) CCC SP-151-4 v1.2 — Static / Evidence-Based Analysis Module

Covers the provisions that cannot be assessed purely via network scanning
and require firmware binary analysis, developer-supplied evidence, and/or
structured questionnaire input:

  5.1-2  Password generation randomness / resistance to automated attacks
  5.1-4  Mechanism for user to change authentication value
  5.3-2  Anti-rollback + modified-firmware rejection
  5.3-3  Updates shall not modify user-configured preferences
  5.3-8  Device checks update support period after init
  5.3-10 Update authenticity / integrity via trust relationship (digital sig)
  5.3-13 Published end-of-life / support period
  5.3-16 Model designation as recognisable element
  5.4-1  Sensitive security parameters encrypted in persistent storage
  5.4-2  Hard-coded unique per-device identifiers resist tampering
  5.4-3  No hard-coded critical security parameters in source code
  5.4-4  Critical security parameters unique per device, resist automation
  5.5-8  Secure management of security parameters over lifecycle
  5.8-2  Sensitive personal data transmission protected
  5.8-3  Clear-text data transmission justification
  5.11-1 Telemetry data necessary and proportionate

Each check returns a standardised result dict matching the format used by
CLSChecker so results integrate seamlessly into the existing compliance report.

Two analysis modes are supported:

  1. FIRMWARE BINARY MODE — pass a local firmware file path; the module
     extracts strings, searches for hard-coded secrets, weak crypto, and
     checks for common debug/credential patterns.

  2. QUESTIONNAIRE MODE — pass a structured dict of developer declarations;
     the module validates them and produces PASS / FAIL / WARNING / MANUAL
     results with specific gap notes.

Both modes can be combined: binary analysis finds concrete evidence while
questionnaire fills the gaps that binary analysis cannot determine.
"""

import os
import re
import math
import logging
import subprocess
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# ── Patterns for hard-coded secret detection ──────────────────────────────────
# Each entry: (regex_pattern, label, severity, cls_provision)
HARDCODED_SECRET_PATTERNS: list[tuple] = [
    # Private keys
    (
        r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "PEM private key",
        "CRITICAL",
        "5.4-3",
    ),
    (r"-----BEGIN CERTIFICATE-----", "Embedded X.509 certificate", "HIGH", "5.4-3"),
    # AWS / cloud credentials
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "CRITICAL", "5.4-3"),
    (
        r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}",
        "AWS Secret Key",
        "CRITICAL",
        "5.4-3",
    ),
    # Generic passwords hard-coded in source/config
    (
        r'(?i)(password|passwd|pwd)\s*[=:]\s*["\'][^"\']{4,}["\']',
        "Hard-coded password string",
        "CRITICAL",
        "5.4-3",
    ),
    (
        r'(?i)(secret|api_?key|token|auth_?key)\s*[=:]\s*["\'][^"\']{8,}["\']',
        "Hard-coded secret/token",
        "CRITICAL",
        "5.4-3",
    ),
    # SSH keys embedded
    (
        r"(?i)ssh-rsa AAAA[A-Za-z0-9+/=]{100,}",
        "Embedded SSH public key (check for paired private)",
        "MEDIUM",
        "5.4-3",
    ),
    # Default admin credentials
    (
        r'(?i)(admin|root|supervisor)\s*[=:]\s*["\'][^"\']{1,20}["\']',
        "Potential default credential",
        "HIGH",
        "5.1-1",
    ),
    # Hard-coded IPs / endpoints that suggest static provisioning
    (
        r"\b(?:192\.168|10\.\d+|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b",
        "Hard-coded private IP address",
        "MEDIUM",
        "5.4-3",
    ),
]

# Patterns indicating weak / deprecated crypto in firmware strings
WEAK_CRYPTO_PATTERNS: list[tuple] = [
    (r"\bMD5\b", "MD5 (deprecated hash)", "HIGH"),
    (r"\bSHA1\b|\bSHA-1\b", "SHA-1 (deprecated hash)", "HIGH"),
    (r"\bDES\b(?!tination)", "DES (deprecated cipher)", "CRITICAL"),
    (r"\b3DES\b|\bTRIPLE.?DES\b", "3DES (deprecated cipher)", "HIGH"),
    (r"\bRC4\b", "RC4 (deprecated stream cipher)", "CRITICAL"),
    (r"\bSSLv[23]\b", "SSLv2/3 (deprecated protocol)", "CRITICAL"),
    (r"\bTLSv1\b(?!\.2|\.3)", "TLS 1.0/1.1 (deprecated)", "HIGH"),
    (r"\bECB\b", "ECB mode (insecure block cipher mode)", "HIGH"),
    (r"\bNULL.?CIPHER\b", "NULL cipher suite", "CRITICAL"),
]

# Patterns that indicate personal data handling
PERSONAL_DATA_PATTERNS: list[tuple] = [
    (r"(?i)\bemail\b", "Email address handling"),
    (r"(?i)\bphone\b|\bmobile\b", "Phone number handling"),
    (r"(?i)\bgps\b|\blocation\b|\blatitude\b|\blongitude\b", "Location data handling"),
    (r"(?i)\bbiometric\b", "Biometric data handling"),
    (r"(?i)\bhealth\b|\bmedical\b", "Health data handling"),
    (r"(?i)\bcredit.?card\b", "Payment card data handling"),
    (r"(?i)\bpassport\b|\bnric\b|\bidentif", "Identity document handling"),
    (
        r"(?i)\bsend.*http\b|\bpost.*http\b|\bhttp.*post\b",
        "HTTP data transmission (may be unencrypted)",
    ),
]

# Password randomness indicators — patterns that suggest NON-random generation
SEQUENTIAL_PASSWORD_PATTERNS: list[tuple] = [
    (r"^(.)\1{3,}$", "Repeated character pattern"),
    (r"(?i)^password\d*$", "Common 'password' base word"),
    (r"^(?:12345|qwerty|abcdef)", "Keyboard/sequential pattern"),
    (r"^admin\d*$", "Admin-based password"),
    (r"^[0-9]{4,8}$", "Numeric-only PIN (low entropy)"),
]

# Known strong PRNG / key generation identifiers
STRONG_PRNG_KEYWORDS = [
    "cryptographically secure",
    "csprng",
    "random_bytes",
    "urandom",
    "getrandom",
    "randombytes",
    "crypto.randomBytes",
    "SecureRandom",
    "openssl rand",
    "bcrypt",
    "scrypt",
    "argon2",
    "pbkdf2",
    "os.urandom",
    "secrets.token",
    "hardware rng",
    "hwrng",
    "trng",
]

# Strong hash algorithms for stored credentials (NIST SP 800-131A)
STRONG_HASH_KEYWORDS = [
    "bcrypt",
    "scrypt",
    "argon2",
    "pbkdf2",
    "sha256",
    "sha-256",
    "sha384",
    "sha-384",
    "sha512",
    "sha-512",
    "sha3",
    "sha-3",
]

# Accepted signature algorithms (NIST SP 800-131A)
STRONG_SIGNATURE_KEYWORDS = [
    "rsa-4096",
    "rsa4096",
    "ecdsa",
    "ed25519",
    "rsa-2048",
    "rsa2048",
    "rsa-3072",
    "rsa3072",
    "sha256withrsa",
    "sha384withrsa",
    "sha512withrsa",
    "rsassa-pkcs1-v1_5",
    "rsassa-pss",
    "pkcs#11",
    "pkcs11",
]

# Tamper-resistant storage mechanisms
TAMPER_RESISTANT_KEYWORDS = [
    "rom",
    "efuse",
    "otp",
    "one-time programmable",
    "secure element",
    "tee",
    "trusted execution",
    "trustzone",
    "se050",
    "atecc",
    "tpm",
    "physically unclonable",
    "puf",
    "hsm",
    "hardware security module",
    "secure enclave",
    "keystore",
    "keyvault",
    "android keystore",
]

# Anti-rollback indicators
ANTI_ROLLBACK_KEYWORDS = [
    "anti-rollback",
    "rollback protection",
    "version counter",
    "monotonic counter",
    "anti_rollback",
    "rollback_counter",
    "efuse counter",
    "fuse bits",
    "downgrade prevention",
    "secure boot",
    "version check",
    "minimum version",
    "nvram counter",
    "replay protection",
]

# Digital signature / firmware integrity keywords
SIGNATURE_VERIFY_KEYWORDS = [
    "digital signature",
    "verify signature",
    "signature verification",
    "rsa verify",
    "ecdsa verify",
    "pkcs7",
    "cms verify",
    "firmware signature",
    "image signature",
    "secure boot",
    "code signing",
    "ssl pinning",
    "certificate pinning",
    "public key",
    "x.509",
    "x509",
    "openssl verify",
    "mbedtls",
    "wolfssl",
    "trusted key",
]


# ─────────────────────────────────────────────────────────────────────────────
class StaticAnalyzer:
    """
    Performs static / evidence-based CLS(IoT) checks for the 8 provisions
    that are not assessable by network scanning alone.
    """

    def run_all(
        self, firmware_path: str | None = None, questionnaire: dict | None = None
    ) -> dict:
        """
        Entry point.

        Args:
            firmware_path: Path to a firmware binary, squashfs image, or
                           extracted directory to analyse. Optional.
            questionnaire: Structured dict of developer declarations.
                           Keys documented in _validate_questionnaire(). Optional.

        Returns:
            Structured result dict compatible with CLSChecker output.
        """
        q = questionnaire or {}
        fw_strings: list[str] = []
        fw_findings: list[dict] = []

        # ── Extract strings from firmware if provided ──────────────────────
        if firmware_path and os.path.exists(firmware_path):
            fw_strings, fw_findings = self._analyse_firmware(firmware_path)
            logger.info(
                "Firmware analysis: %d strings extracted, %d findings",
                len(fw_strings),
                len(fw_findings),
            )
        elif firmware_path:
            logger.warning("Firmware path does not exist: %s", firmware_path)

        provisions = [
            self._check_5_1_2(q, fw_strings),
            self._check_5_1_4(q),
            self._check_5_3_2(q, fw_strings),
            self._check_5_3_3(q),
            self._check_5_3_8(q),
            self._check_5_3_10(q, fw_strings),
            self._check_5_3_13(q),
            self._check_5_3_16(q),
            self._check_5_4_1(q, fw_strings, fw_findings),
            self._check_5_4_2(q, fw_strings),
            self._check_5_4_3(q, fw_strings, fw_findings),
            self._check_5_4_4(q, fw_strings),
            self._check_5_5_8(q),
            self._check_5_8_2(q, fw_strings, fw_findings),
            self._check_5_8_3(q),
            self._check_5_11_1(q),
        ]

        passed = sum(1 for p in provisions if p["result"] == "PASS")
        failed = sum(1 for p in provisions if p["result"] == "FAIL")
        manual = sum(1 for p in provisions if p["result"] == "MANUAL")
        warning = sum(1 for p in provisions if p["result"] == "WARNING")

        return {
            "standard": "CLS(IoT) CCC SP-151-4 v1.2 (2025) — Static / Evidence-Based Analysis",
            "analysed_at": datetime.now().isoformat(),
            "firmware_path": firmware_path or "Not provided",
            "fw_findings": fw_findings,
            "provisions": provisions,
            "summary": {
                "total": len(provisions),
                "passed": passed,
                "failed": failed,
                "manual": manual,
                "warning": warning,
                "compliance_pct": round(passed / max(len(provisions), 1) * 100, 1),
            },
        }

    # =========================================================================
    # PROVISION CHECKS
    # =========================================================================

    # ── 5.1-2  Password generation randomness ─────────────────────────────────
    def _check_5_1_2(self, q: dict, fw_strings: list[str]) -> dict:
        """
        Verify that pre-loaded passwords are generated with a mechanism that
        reduces the risk of automated attacks (sufficient randomness, no
        predictable patterns).
        """
        step_begin()
        issues = []
        evidence = []

        # ── Questionnaire checks ──
        gen_method = q.get("password_generation_method", "").lower()
        sample_passwords: list[str] = self._string_to_list(
            q.get("sample_passwords", "")
        )
        generation_location = q.get("password_generation_location", "").lower()
        force_change_on_init = q.get("force_password_change_on_init", None)

        # If device forces user to set password, this provision is N/A
        if force_change_on_init is True:
            step(
                "Questionnaire: force_password_change_on_init",
                "True — provision N/A",
                "PASS",
            )
            return {
                "provision": "5.1-2",
                "title": "Pre-loaded Password Generation Randomness",
                "cls_level": 1,
                "result": "PASS",
                "issues": [],
                "evidence": [
                    "Device forces user to define password on initialisation — provision not applicable per CCC SP-151-4 §5.1-2"
                ],
                "test_steps": step_end(),
                "remediation": [],
                "reference": "CCC SP-151-4 §5.1-2",
            }

        # Check generation method
        if not gen_method:
            issues.append("Password generation method not declared by developer")
        else:
            strong_prng_found = any(kw in gen_method for kw in STRONG_PRNG_KEYWORDS)
            if strong_prng_found:
                evidence.append(f"Strong PRNG declared: '{gen_method}' ✓")
            else:
                issues.append(
                    f"Password generation method '{gen_method}' does not appear to use a cryptographically secure PRNG"
                )

        # Check generation location
        if generation_location:
            if any(
                kw in generation_location
                for kw in ["factory", "manufacturing", "provisioning", "boot"]
            ):
                evidence.append(
                    f"Password generation location: '{generation_location}' ✓"
                )
            else:
                evidence.append(
                    f"Password generation location declared: '{generation_location}'"
                )

        # ── Sample password analysis ──
        if not sample_passwords:
            issues.append(
                "10 sample pre-loaded passwords not provided — cannot assess randomness"
            )
        else:
            if len(sample_passwords) < 5:
                issues.append(
                    f"Only {len(sample_passwords)} sample passwords provided — CSA requires at least 10 samples"
                )

            # Check each sample for weak patterns
            weak_samples = []
            for pw in sample_passwords:
                for pattern, label in SEQUENTIAL_PASSWORD_PATTERNS:
                    if re.search(pattern, pw, re.IGNORECASE):
                        weak_samples.append(f"'{pw[:4]}***': {label}")
                        break

            if weak_samples:
                issues.append(
                    f"Weak password patterns detected in samples: {'; '.join(weak_samples)}"
                )
            elif sample_passwords:
                evidence.append(
                    f"Reviewed {len(sample_passwords)} sample passwords — no obvious sequential patterns ✓"
                )

            # Check for relatability to known public info (MAC, serial patterns)
            public_info_refs = self._string_to_list(
                q.get("public_info_references", "")
            )  # e.g. ["MAC", "serial_number"]
            for pw in sample_passwords:
                for ref in public_info_refs:
                    if str(ref).lower() in pw.lower():
                        issues.append(
                            f"Sample password appears related to public info ({ref}): '{pw[:6]}***'"
                        )

            # Entropy estimation
            if sample_passwords:
                avg_len = sum(len(p) for p in sample_passwords) / len(sample_passwords)
                charset = self._estimate_charset(sample_passwords)
                entropy_bits = avg_len * math.log2(charset) if charset > 1 else 0
                if entropy_bits >= 40:
                    evidence.append(
                        f"Estimated password entropy: {entropy_bits:.1f} bits (charset≈{charset}, avg_len≈{avg_len:.1f}) ✓"
                    )
                else:
                    issues.append(
                        f"Low estimated entropy: {entropy_bits:.1f} bits — passwords may be too predictable"
                    )

        # ── Firmware string checks ──
        if fw_strings:
            sequential_found = self._search_strings(
                fw_strings, [p for p, _, in SEQUENTIAL_PASSWORD_PATTERNS]
            )
            if sequential_found:
                issues.append(
                    f"Firmware contains potential sequential password patterns: {sequential_found[:2]}"
                )
            else:
                evidence.append(
                    "No obvious sequential password patterns found in firmware strings ✓"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        if not gen_method and not sample_passwords and not fw_strings:
            result = "MANUAL"

        step(
            f"Password randomness analysis — gen_method='{gen_method or 'not provided'}', samples={len(sample_passwords)}",
            f"result={result}; issues={len(issues)}",
            result,
        )
        return {
            "provision": "5.1-2",
            "title": "Pre-loaded Password Generation Randomness",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Use a cryptographically secure PRNG (e.g., /dev/urandom, hardware RNG) for all pre-loaded passwords",
                "Ensure passwords are not derived from publicly available info (MAC, serial, SSID)",
                "Avoid sequential counters (password1, password2) or common base words",
                "Provide 10 sample passwords demonstrating randomness to assessor",
                "Minimum entropy: 40 bits (e.g., 8 chars from charset of 94 = ~52 bits)",
            ],
            "reference": "CCC SP-151-4 §5.1-2",
        }

    # ── 5.3-2  Anti-rollback + modified firmware rejection ────────────────────
    def _check_5_3_2(self, q: dict, fw_strings: list[str]) -> dict:
        """
        Verify device rejects older firmware versions (anti-rollback) and
        rejects modified/unsigned firmware images.
        """
        step_begin()
        issues = []
        evidence = []

        has_anti_rollback = q.get("has_anti_rollback", None)
        rollback_mechanism = q.get("rollback_mechanism", "").lower()
        rejects_modified_fw = q.get("rejects_modified_firmware", None)
        integrity_check_type = q.get("firmware_integrity_check", "").lower()
        manual_update_tested = q.get("manual_update_rejection_tested", None)

        # Anti-rollback
        if has_anti_rollback is True:
            evidence.append(
                "Developer declares anti-rollback protection is implemented ✓"
            )
            if rollback_mechanism:
                known_mechanisms = ANTI_ROLLBACK_KEYWORDS
                if any(kw in rollback_mechanism for kw in known_mechanisms):
                    evidence.append(
                        f"Rollback mechanism declared: '{rollback_mechanism}' — recognised pattern ✓"
                    )
                else:
                    evidence.append(
                        f"Rollback mechanism declared: '{rollback_mechanism}' — manual verification needed"
                    )
            else:
                issues.append(
                    "Anti-rollback declared but specific mechanism not described"
                )
        elif has_anti_rollback is False:
            issues.append(
                "Developer declares NO anti-rollback protection — violates CCC SP-151-4 §5.3-2"
            )
        else:
            issues.append("Anti-rollback capability not declared")

        # Modified firmware rejection
        if rejects_modified_fw is True:
            evidence.append("Developer declares modified firmware is rejected ✓")
            if integrity_check_type:
                if any(
                    kw in integrity_check_type
                    for kw in SIGNATURE_VERIFY_KEYWORDS + STRONG_SIGNATURE_KEYWORDS
                ):
                    evidence.append(
                        f"Integrity check method: '{integrity_check_type}' ✓"
                    )
                else:
                    issues.append(
                        f"Integrity check method '{integrity_check_type}' is not a recognised strong mechanism"
                    )
            else:
                issues.append("Firmware integrity check method not specified")
        elif rejects_modified_fw is False:
            issues.append(
                "Developer declares modified firmware is NOT rejected — critical violation of §5.3-2"
            )
        else:
            issues.append("Modified firmware rejection not declared")

        # Manual update test evidence
        if manual_update_tested is True:
            evidence.append(
                "Manual update rejection test performed (older + modified firmware) ✓"
            )
        elif manual_update_tested is False:
            issues.append(
                "Manual update rejection not tested — required evidence for §5.3-2"
            )

        # Firmware string analysis
        if fw_strings:
            rollback_found = [
                s
                for s in fw_strings
                if any(kw in s.lower() for kw in ANTI_ROLLBACK_KEYWORDS)
            ]
            if rollback_found:
                evidence.append(
                    f"Firmware strings contain anti-rollback references: {rollback_found[:3]} ✓"
                )
            sig_found = [
                s
                for s in fw_strings
                if any(kw in s.lower() for kw in SIGNATURE_VERIFY_KEYWORDS)
            ]
            if sig_found:
                evidence.append(
                    f"Firmware strings contain signature verification references: {sig_found[:3]} ✓"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")

        step(
            f"Questionnaire: has_anti_rollback={q.get('has_anti_rollback')}, rejects_modified_firmware={q.get('rejects_modified_firmware')}",
            f"result={result}; issues={len(issues)}",
            result,
        )
        return {
            "provision": "5.3-2",
            "title": "Secure Update Mechanism with Anti-Rollback",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Implement monotonic version counter (e.g., eFuse/OTP) to prevent rollback",
                "Reject firmware images with version number lower than current",
                "Verify firmware digital signature before installation — reject if invalid",
                "Test: attempt to flash older firmware version and confirm rejection",
                "Test: modify firmware binary and confirm installation is rejected",
            ],
            "reference": "CCC SP-151-4 §5.3-2",
        }

    # ── 5.3-10  Update authenticity via trust relationship ────────────────────
    def _check_5_3_10(self, q: dict, fw_strings: list[str]) -> dict:
        """
        Verify that each firmware update is authenticated via a trust relationship
        (digital signature, key-pair auth, SSL pinning).
        """
        step_begin()
        issues = []
        evidence = []

        trust_type = q.get("update_trust_relationship_type", "").lower()
        crypto_algo = q.get("update_crypto_algorithm", "").lower()
        hub_delegated = q.get("hub_verifies_update", None)
        manual_sig = q.get("manual_update_uses_digital_signature", None)

        # Trust relationship type
        if not trust_type:
            issues.append(
                "Trust relationship type for update verification not declared"
            )
        else:
            if any(kw in trust_type for kw in SIGNATURE_VERIFY_KEYWORDS):
                evidence.append(f"Update trust relationship declared: '{trust_type}' ✓")
            elif "ssl pinning" in trust_type or "certificate pinning" in trust_type:
                evidence.append(
                    f"SSL/certificate pinning declared for updates: '{trust_type}' ✓"
                )
            else:
                evidence.append(
                    f"Update trust type declared: '{trust_type}' — assessor should verify implementation"
                )

        # Cryptographic algorithm
        if not crypto_algo:
            issues.append(
                "Cryptographic algorithm for update verification not declared"
            )
        else:
            # Check against NIST SP 800-131A accepted algorithms
            deprecated = ["md5", "sha1", "sha-1", "rsa-1024", "dsa-1024", "des", "rc4"]
            if any(d in crypto_algo for d in deprecated):
                issues.append(
                    f"Deprecated/weak cryptographic algorithm declared: '{crypto_algo}' — violates NIST SP 800-131A"
                )
            elif any(kw in crypto_algo for kw in STRONG_SIGNATURE_KEYWORDS):
                evidence.append(
                    f"Strong cryptographic algorithm: '{crypto_algo}' — NIST SP 800-131A compliant ✓"
                )
            else:
                evidence.append(
                    f"Cryptographic algorithm declared: '{crypto_algo}' — manual verification recommended"
                )

        # Hub-delegated verification
        if hub_delegated is True:
            evidence.append(
                "Hub declared responsible for verifying update authenticity/integrity ✓"
            )
        elif hub_delegated is False:
            evidence.append(
                "Device directly verifies update authenticity (no hub delegation)"
            )

        # Manual update signature requirement
        if manual_sig is True:
            evidence.append("Manual updates verified via digital signature ✓")
        elif manual_sig is False:
            issues.append(
                "Manual updates do NOT use digital signature — required by §5.3-10"
            )

        # Firmware string analysis
        if fw_strings:
            sig_strings = [
                s
                for s in fw_strings
                if any(kw in s.lower() for kw in SIGNATURE_VERIFY_KEYWORDS)
            ]
            if sig_strings:
                evidence.append(
                    f"Firmware strings indicate update verification: {sig_strings[:3]} ✓"
                )
            else:
                evidence.append(
                    "No explicit signature verification strings found in firmware — manual code review recommended"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")

        step(
            f"Questionnaire: update_trust_relationship_type='{q.get('update_trust_relationship_type', '')}', algo='{q.get('update_crypto_algorithm', '')}'",
            f"result={result}; issues={len(issues)}",
            result,
        )
        return {
            "provision": "5.3-10",
            "title": "Update Authenticity and Integrity Verification",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Sign all firmware images with a strong digital signature (RSA-4096-SHA512 or ECDSA P-384)",
                "Device must verify signature before applying any update",
                "Manual updates must also use digital signature verification",
                "Use SSL/certificate pinning to authenticate the update server",
                "Declare cryptographic algorithm used — must comply with NIST SP 800-131A",
                "If updates delivered via hub, confirm hub performs verification",
            ],
            "reference": "CCC SP-151-4 §5.3-10 | NIST SP 800-131A",
        }

    # ── 5.4-1  Sensitive parameters securely stored ───────────────────────────
    def _check_5_4_1(
        self, q: dict, fw_strings: list[str], fw_findings: list[dict]
    ) -> dict:
        """
        Verify sensitive security parameters in persistent storage are encrypted
        or stored via a secure mechanism.
        """
        step_begin()
        issues = []
        evidence = []

        stores_admin_pw = q.get("stores_admin_password", None)
        stores_device_key = q.get("stores_device_private_key", None)
        stores_root_key = q.get("stores_root_encryption_key", None)
        storage_mechanism = q.get("sensitive_storage_mechanism", "").lower()
        hash_algorithm = q.get("password_hash_algorithm", "").lower()
        other_params = self._string_to_list(q.get("other_sensitive_parameters", ""))

        # Declared stored parameters
        param_list = []
        if stores_admin_pw:
            param_list.append("admin password")
        if stores_device_key:
            param_list.append("device private key")
        if stores_root_key:
            param_list.append("root encryption key")
        param_list.extend(other_params)

        if param_list:
            evidence.append(
                f"Declared sensitive parameters stored: {', '.join(param_list)}"
            )
        else:
            issues.append(
                "Developer has not declared which sensitive parameters are stored"
            )

        # Storage mechanism
        if not storage_mechanism:
            issues.append("Storage mechanism for sensitive parameters not declared")
        else:
            secure_mechanisms = TAMPER_RESISTANT_KEYWORDS + [
                "encrypted",
                "aes",
                "aes-256",
                "aes-128",
                "secure storage",
                "protected storage",
                "keystore",
            ]
            if any(kw in storage_mechanism for kw in secure_mechanisms):
                evidence.append(
                    f"Secure storage mechanism declared: '{storage_mechanism}' ✓"
                )
            else:
                issues.append(
                    f"Storage mechanism '{storage_mechanism}' does not appear to use secure/encrypted storage"
                )

        # Password hashing
        if stores_admin_pw:
            if not hash_algorithm:
                issues.append(
                    "Password hash algorithm not declared — stored passwords must be hashed per NIST SP 800-131A"
                )
            else:
                deprecated_hashes = [
                    "md5",
                    "sha1",
                    "sha-1",
                    "unsalted",
                    "plaintext",
                    "plain",
                ]
                strong_hashes = STRONG_HASH_KEYWORDS
                if any(d in hash_algorithm for d in deprecated_hashes):
                    issues.append(
                        f"Deprecated hash algorithm for stored passwords: '{hash_algorithm}' — violates NIST SP 800-131A"
                    )
                elif any(s in hash_algorithm for s in strong_hashes):
                    evidence.append(
                        f"Strong password hash algorithm: '{hash_algorithm}' ✓"
                    )
                else:
                    evidence.append(
                        f"Hash algorithm declared: '{hash_algorithm}' — manual verification against NIST SP 800-131A recommended"
                    )

        # Firmware binary analysis
        if fw_findings:
            secret_findings = [f for f in fw_findings if f.get("provision") == "5.4-1"]
            if secret_findings:
                for f in secret_findings:
                    issues.append(f"Firmware binary: {f['description']}")
            else:
                evidence.append(
                    "No plaintext credentials or keys found in firmware binary analysis ✓"
                )

        # Direct string search for plaintext credential indicators
        if fw_strings:
            plaintext_indicators = [
                r"(?i)etc/shadow",
                r"(?i)etc/passwd",
                r"(?i)\.pem",
                r"(?i)\.key",
                r"(?i)\.p12",
            ]
            found = self._search_strings(fw_strings, plaintext_indicators)
            if found:
                evidence.append(
                    f"Firmware references credential-related paths: {found[:3]} — verify files are properly protected"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")

        step(
            f"Questionnaire: storage_mechanism='{q.get('sensitive_storage_mechanism', '')}', hash_algo='{q.get('password_hash_algorithm', '')}'",
            f"result={result}; issues={len(issues)}",
            result,
        )
        return {
            "provision": "5.4-1",
            "title": "Sensitive Security Parameters Securely Stored",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Encrypt all sensitive parameters with AES-256 or equivalent (NIST SP 800-131A)",
                "Store encryption keys in a hardware-protected element (TPM, SE, TEE, HSM)",
                "Hash stored passwords with bcrypt, scrypt, Argon2, or PBKDF2 (never MD5/SHA-1)",
                "Use Android Keystore / Apple Secure Enclave for mobile companion app keys",
                "Provide /etc/shadow screenshot to demonstrate hashed password storage",
            ],
            "reference": "CCC SP-151-4 §5.4-1 | NIST SP 800-131A",
        }

    # ── 5.4-2  Hard-coded unique per-device identifiers resist tampering ───────
    def _check_5_4_2(self, q: dict, fw_strings: list[str]) -> dict:
        """
        Verify hard-coded unique per-device identifiers are implemented
        in tamper-resistant hardware (ROM, eFuse, etc.).
        """
        step_begin()
        issues = []
        evidence = []

        has_hardcoded_ids = q.get("has_hardcoded_unique_per_device_ids", None)
        id_types = self._string_to_list(q.get("hardcoded_id_types", ""))
        tamper_mechanism = q.get("hardcoded_id_tamper_mechanism", "").lower()

        if has_hardcoded_ids is False:
            step(
                "Questionnaire: has_hardcoded_unique_per_device_ids",
                "False — provision N/A",
                "PASS",
            )
            return {
                "provision": "5.4-2",
                "title": "Hard-coded Unique Per-Device Identifiers Resist Tampering",
                "cls_level": 2,
                "result": "PASS",
                "issues": [],
                "evidence": [
                    "Developer declares no hard-coded unique per-device identifiers are used — provision not applicable"
                ],
                "test_steps": step_end(),
                "remediation": [],
                "reference": "CCC SP-151-4 §5.4-2",
            }

        if has_hardcoded_ids is True:
            evidence.append(
                f"Developer declares hard-coded unique per-device identifiers are used: {id_types or 'types not specified'}"
            )
            if not tamper_mechanism:
                issues.append(
                    "Tamper-resistance mechanism for hard-coded identifiers not described"
                )
            else:
                if any(kw in tamper_mechanism for kw in TAMPER_RESISTANT_KEYWORDS):
                    evidence.append(
                        f"Tamper-resistance mechanism: '{tamper_mechanism}' — recognised secure implementation ✓"
                    )
                else:
                    issues.append(
                        f"Tamper-resistance mechanism '{tamper_mechanism}' not recognised — manual hardware review required"
                    )
        else:
            issues.append(
                "Developer has not declared whether hard-coded unique per-device identifiers exist"
            )

        # Firmware string search for ID-related patterns
        if fw_strings:
            id_patterns = [
                r"(?i)efuse",
                r"(?i)otp_?read",
                r"(?i)rom_?id",
                r"(?i)device_?uid",
                r"(?i)chip_?id",
            ]
            found = self._search_strings(fw_strings, id_patterns)
            if found:
                evidence.append(
                    f"Firmware references tamper-resistant ID storage: {found[:3]} ✓"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")

        step(
            f"Questionnaire: has_hardcoded_ids={has_hardcoded_ids}, tamper_mechanism='{tamper_mechanism}'",
            f"result={result}; issues={len(issues)}",
            result,
        )
        return {
            "provision": "5.4-2",
            "title": "Hard-coded Unique Per-Device Identifiers Resist Tampering",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Store hard-coded unique identifiers in ROM or OTP/eFuse (one-time programmable hardware)",
                "Do not store unique identifiers in writable flash memory",
                "Use a secure element (e.g., ATECC608, SE050) for unique identity storage",
                "Burn device unique ID during manufacturing using hardware programming tools",
                "Provide evidence of storage mechanism (datasheet, manufacturing process doc)",
            ],
            "reference": "CCC SP-151-4 §5.4-2",
        }

    # ── 5.4-3  No hard-coded critical security parameters in source code ───────
    def _check_5_4_3(
        self, q: dict, fw_strings: list[str], fw_findings: list[dict]
    ) -> dict:
        """
        Verify no hard-coded critical security parameters exist in device
        software source code, or that any that exist are not used operationally.
        """
        step_begin()
        issues = []
        evidence = []

        has_hardcoded_csp = q.get("has_hardcoded_critical_security_params", None)
        hardcoded_not_in_use = q.get("hardcoded_params_not_in_operational_use", None)

        # Developer declaration
        if has_hardcoded_csp is False:
            evidence.append(
                "Developer declares no hard-coded critical security parameters in source code ✓"
            )
        elif has_hardcoded_csp is True:
            if hardcoded_not_in_use is True:
                evidence.append(
                    "Developer declares hard-coded params exist but are replaced/not active in operational phase ✓"
                )
                issues.append(
                    "Hard-coded critical parameters found — verify they are truly inactive in production firmware"
                )
            else:
                issues.append(
                    "Developer declares hard-coded critical security parameters ARE in use — direct violation of §5.4-3"
                )
        else:
            issues.append(
                "Developer has not declared whether hard-coded critical security parameters exist"
            )

        # Firmware binary / string analysis
        if fw_findings:
            hardcoded_findings = [
                f for f in fw_findings if f.get("provision") == "5.4-3"
            ]
            for f in hardcoded_findings:
                issues.append(f"Binary analysis: {f['description']} [{f['severity']}]")
            if not hardcoded_findings:
                evidence.append(
                    "Binary analysis: no hard-coded private keys or obvious secrets detected ✓"
                )

        if fw_strings:
            # Search for PEM blocks and known secret patterns
            pem_found = [s for s in fw_strings if "BEGIN" in s and "PRIVATE" in s]
            if pem_found:
                issues.append(
                    f"Firmware binary contains PEM private key block(s) — {len(pem_found)} occurrence(s)"
                )
            aws_found = [s for s in fw_strings if re.search(r"AKIA[0-9A-Z]{16}", s)]
            if aws_found:
                issues.append(
                    f"Firmware binary contains what appears to be AWS access key ID(s)"
                )
            if not pem_found and not aws_found:
                evidence.append(
                    "No PEM private keys or cloud credentials found in firmware strings ✓"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")

        fw_finding_count = (
            len([f for f in fw_findings if f.get("provision") == "5.4-3"])
            if fw_findings
            else 0
        )
        step(
            f"Questionnaire: has_hardcoded_csp={q.get('has_hardcoded_critical_security_params')} | Firmware binary findings: {fw_finding_count}",
            f"result={result}; issues={len(issues)}",
            result,
        )
        return {
            "provision": "5.4-3",
            "title": "No Hard-coded Critical Security Parameters in Source Code",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Remove all hard-coded passwords, API keys, private keys from source code",
                "Use environment variables or secure provisioning services for runtime secrets",
                "Run SAST tool (e.g., Semgrep, TruffleHog, Gitleaks) to scan codebase before release",
                "If hard-coded params exist for factory bootstrap, ensure they are replaced before operational use",
                "Extract firmware and run 'strings' to verify no credentials remain in binary",
            ],
            "reference": "CCC SP-151-4 §5.4-3",
        }

    # ── 5.4-4  Critical security parameters unique per device ─────────────────
    def _check_5_4_4(self, q: dict, fw_strings: list[str]) -> dict:
        """
        Verify critical security parameters used for update integrity checks
        and service communication are unique per device and generated with
        a mechanism that resists automated class-level attacks.
        """
        step_begin()
        issues = []
        evidence = []

        unique_per_device = q.get("critical_params_unique_per_device", None)
        generation_method = q.get("critical_params_generation_method", "").lower()
        uses_shared_key = q.get("uses_shared_class_key", None)
        sample_key_hashes = self._string_to_list(
            q.get("sample_key_hashes", "")
        )  # hashes of keys from different units

        # Uniqueness declaration
        if unique_per_device is True:
            evidence.append(
                "Developer declares critical security parameters are unique per device ✓"
            )
        elif unique_per_device is False:
            issues.append(
                "Developer declares critical parameters are NOT unique per device — violates §5.4-4"
            )
        else:
            issues.append(
                "Uniqueness of critical security parameters per device not declared"
            )

        # Shared class key check
        if uses_shared_key is True:
            issues.append(
                "Device uses a shared class-level key — all devices of the same model share a key, enabling class-level attacks"
            )
        elif uses_shared_key is False:
            evidence.append("Developer confirms no shared class-level keys are used ✓")

        # Generation method
        if not generation_method:
            issues.append(
                "Generation method for critical security parameters not declared"
            )
        else:
            if any(
                kw in generation_method
                for kw in STRONG_PRNG_KEYWORDS
                + ["hsm", "hardware", "provisioning service", "pki"]
            ):
                evidence.append(
                    f"Strong generation method declared: '{generation_method}' ✓"
                )
            else:
                issues.append(
                    f"Generation method '{generation_method}' does not clearly use a secure mechanism"
                )

        # Sample key hash analysis (verify uniqueness across samples)
        if sample_key_hashes and len(sample_key_hashes) >= 2:
            unique_hashes = len(set(sample_key_hashes))
            if unique_hashes == len(sample_key_hashes):
                evidence.append(
                    f"All {len(sample_key_hashes)} sample key hashes are unique across devices ✓"
                )
            else:
                issues.append(
                    f"Duplicate key hashes found across {len(sample_key_hashes)} samples — keys may not be unique per device"
                )
        elif sample_key_hashes:
            evidence.append(
                "Sample key hash provided — provide hashes from multiple devices to demonstrate uniqueness"
            )
        else:
            issues.append(
                "No sample key hashes provided — cannot verify per-device uniqueness"
            )

        # Firmware string check
        if fw_strings:
            provisioning_keywords = [
                r"(?i)provisioning",
                r"(?i)device_key",
                r"(?i)per.device",
                r"(?i)unique_key",
                r"(?i)pki",
            ]
            found = self._search_strings(fw_strings, provisioning_keywords)
            if found:
                evidence.append(
                    f"Firmware references per-device key provisioning: {found[:3]} ✓"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")

        step(
            f"Questionnaire: unique_per_device={q.get('critical_params_unique_per_device')}, uses_shared_key={q.get('uses_shared_class_key')}, sample_hashes={len(q.get('sample_key_hashes', []))}",
            f"result={result}; issues={len(issues)}",
            result,
        )
        return {
            "provision": "5.4-4",
            "title": "Critical Security Parameters Unique Per Device",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Generate a unique key pair per device during manufacturing",
                "Use a PKI infrastructure or secure provisioning service (e.g., AWS IoT, Azure DPS)",
                "Store per-device private keys in hardware-protected storage (TPM, SE, HSM)",
                "Never use shared class/group keys for firmware signing or communication",
                "Provide key hashes from 5+ different device units to demonstrate uniqueness",
                "Use CSPRNG seeded from hardware entropy source for key generation",
            ],
            "reference": "CCC SP-151-4 §5.4-4 | NIST SP 800-131A",
        }

    # ── 5.8-2  Sensitive personal data transmission protected ─────────────────
    def _check_5_8_2(
        self, q: dict, fw_strings: list[str], fw_findings: list[dict]
    ) -> dict:
        """
        Verify confidentiality of sensitive personal data communicated between
        device and associated services is protected (TLS 1.2+ with NIST ciphers).
        """
        step_begin()
        issues = []
        evidence = []

        personal_data_types = self._string_to_list(
            q.get("personal_data_transmitted", "")
        )
        transmission_channels = self._string_to_list(
            q.get("personal_data_transmission_channels", "")
        )
        tls_used = q.get("personal_data_uses_tls", None)
        tls_version = q.get("personal_data_tls_version", "").lower()
        cipher_suite = q.get("personal_data_cipher_suite", "").lower()
        no_personal_data = q.get("device_transmits_no_personal_data", None)
        encryption_algorithm = q.get("personal_data_encryption_algorithm", "").lower()

        # Device may not transmit personal data at all
        if no_personal_data is True:
            step(
                "Questionnaire: device_transmits_no_personal_data",
                "True — provision N/A",
                "PASS",
            )
            return {
                "provision": "5.8-2",
                "title": "Sensitive Personal Data Transmission Protected",
                "cls_level": 2,
                "result": "PASS",
                "issues": [],
                "evidence": [
                    "Developer declares device does not transmit sensitive personal data — provision not applicable"
                ],
                "test_steps": step_end(),
                "remediation": [],
                "reference": "CCC SP-151-4 §5.8-2 | NIST SP 800-52",
            }

        # Personal data inventory
        if not personal_data_types:
            issues.append("Types of personal data transmitted by device not declared")
        else:
            evidence.append(
                f"Personal data types transmitted: {', '.join(personal_data_types)} — declared by developer ✓"
            )

        # Transmission channels
        if not transmission_channels:
            issues.append("Personal data transmission channels not declared")
        else:
            evidence.append(
                f"Transmission channels declared: {', '.join(transmission_channels)}"
            )

        # TLS usage
        if tls_used is True:
            evidence.append(
                "Developer declares TLS is used for personal data transmission ✓"
            )
            # Version check
            if tls_version:
                deprecated_tls = [
                    "tls 1.0",
                    "tls 1.1",
                    "tlsv1.0",
                    "tlsv1.1",
                    "ssl",
                    "sslv2",
                    "sslv3",
                ]
                if any(d in tls_version for d in deprecated_tls):
                    issues.append(
                        f"Deprecated TLS version for personal data: '{tls_version}' — must be TLS 1.2 or higher"
                    )
                elif any(
                    v in tls_version for v in ["1.2", "1.3", "tlsv1.2", "tlsv1.3"]
                ):
                    evidence.append(
                        f"TLS version for personal data: '{tls_version}' — compliant ✓"
                    )
                else:
                    evidence.append(
                        f"TLS version declared: '{tls_version}' — manual verification against NIST SP 800-52 required"
                    )
            else:
                issues.append(
                    "TLS version not specified — must be TLS 1.2 or higher per §5.8-2"
                )
            # Cipher suite check
            if cipher_suite:
                weak_ciphers = ["rc4", "des", "3des", "null", "export", "md5", "anon"]
                if any(w in cipher_suite for w in weak_ciphers):
                    issues.append(
                        f"Weak cipher suite for personal data: '{cipher_suite}' — violates NIST SP 800-52"
                    )
                else:
                    evidence.append(f"Cipher suite: '{cipher_suite}' — acceptable ✓")
            else:
                issues.append(
                    "Cipher suite for personal data transmission not declared"
                )
        elif tls_used is False:
            issues.append(
                "Developer declares TLS is NOT used for personal data transmission — critical violation of §5.8-2"
            )
        else:
            issues.append("TLS usage for personal data transmission not declared")

        # Additional encryption
        if encryption_algorithm:
            if any(
                kw in encryption_algorithm
                for kw in ["aes-256", "aes256", "aes-128", "chacha20"]
            ):
                evidence.append(
                    f"Additional encryption for personal data: '{encryption_algorithm}' ✓"
                )

        # Firmware string analysis for personal data patterns
        if fw_strings:
            pd_found = []
            for pattern, label in PERSONAL_DATA_PATTERNS:
                matches = [
                    s for s in fw_strings if re.search(pattern, s, re.IGNORECASE)
                ]
                if matches:
                    pd_found.append(label)
            if pd_found:
                evidence.append(
                    f"Firmware handles personal data types: {', '.join(pd_found)} — ensure all are transmitted over TLS"
                )
            # Check for plain HTTP transmission patterns
            http_plain = [
                s
                for s in fw_strings
                if re.search(r"http://", s, re.IGNORECASE)
                and not re.search(r"https://", s, re.IGNORECASE)
            ]
            if http_plain:
                issues.append(
                    f"Firmware contains plain HTTP URLs ({len(http_plain)} found) — personal data may be transmitted unencrypted"
                )

        # Firmware findings for crypto issues
        if fw_findings:
            crypto_issues = [
                f for f in fw_findings if f.get("provision") in ("5.8-2", "5.5-1")
            ]
            for f in crypto_issues:
                issues.append(f"Firmware: {f['description']}")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")

        step(
            f"Questionnaire: personal_data_uses_tls={tls_used}, tls_version='{tls_version}', cipher='{cipher_suite}'",
            f"result={result}; issues={len(issues)}",
            result,
        )
        return {
            "provision": "5.8-2",
            "title": "Sensitive Personal Data Transmission Protected",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Use TLS 1.2 or higher for ALL transmission of personal data",
                "Use only NIST SP 800-52 compliant cipher suites (ECDHE-RSA-AES256-GCM-SHA384, etc.)",
                "Declare all channels where personal data is transmitted (device→cloud, device→app, etc.)",
                "Provide Wireshark capture showing encrypted personal data transmission",
                "Ensure no plain HTTP URLs are used for personal data endpoints",
                "Encrypt personal data at rest using AES-256 or equivalent",
            ],
            "reference": "CCC SP-151-4 §5.8-2 | NIST SP 800-52 | NIST SP 800-131A",
        }

    # =========================================================================
    # FIRMWARE ANALYSIS ENGINE
    # =========================================================================

    def _analyse_firmware(self, path: str) -> tuple[list[str], list[dict]]:
        """
        Extract strings from a firmware binary or directory and run
        pattern matching for known security issues.

        Returns:
            (strings_list, findings_list)
        """
        strings_list: list[str] = []
        findings: list[dict] = []

        if os.path.isdir(path):
            strings_list = self._extract_strings_from_dir(path)
        else:
            strings_list = self._extract_strings_from_binary(path)

        # Run pattern checks against extracted strings
        findings += self._scan_hardcoded_secrets(strings_list, path)
        findings += self._scan_weak_crypto(strings_list, path)
        findings += self._scan_personal_data_http(strings_list, path)

        return strings_list, findings

    def _extract_strings_from_binary(self, path: str) -> list[str]:
        """Extract printable strings from a binary file (like GNU strings)."""
        strings = []
        try:
            # Try system 'strings' command first (faster, handles more formats)
            cmd = ["strings", "-n", "6", path]
            logger.debug("[CMD] %s", " ".join(cmd))
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if result.returncode == 0:
                strings = [
                    s.strip() for s in result.stdout.splitlines() if len(s.strip()) >= 6
                ]
                logger.info("strings command: %d strings from %s", len(strings), path)
                return strings[:50000]  # Cap at 50k strings
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        # Fallback: pure Python string extraction
        try:
            with open(path, "rb") as f:
                data = f.read(50 * 1024 * 1024)  # Read up to 50 MB
            current = []
            for byte in data:
                if 32 <= byte < 127:
                    current.append(chr(byte))
                else:
                    if len(current) >= 6:
                        strings.append("".join(current))
                    current = []
            if len(current) >= 6:
                strings.append("".join(current))
            logger.info(
                "Python string extraction: %d strings from %s", len(strings), path
            )
        except Exception as exc:
            logger.warning("Failed to extract strings from %s: %s", path, exc)

        return strings[:50000]

    def _extract_strings_from_dir(self, dirpath: str) -> list[str]:
        """Walk a directory (extracted filesystem) and extract strings from files."""
        all_strings: list[str] = []
        # File types to analyse
        text_exts = {
            ".conf",
            ".cfg",
            ".sh",
            ".py",
            ".js",
            ".lua",
            ".json",
            ".xml",
            ".ini",
            ".env",
            ".txt",
            ".pem",
            ".crt",
            ".key",
            ".config",
            ".yaml",
            ".yml",
        }
        binary_exts = {".bin", ".so", ".elf", "", ".ko", ".img"}

        count = 0
        for root, dirs, files in os.walk(dirpath):
            # Skip large/irrelevant dirs
            dirs[:] = [d for d in dirs if d not in {"proc", "sys", "dev"}]
            for fname in files:
                if count > 200:
                    break
                fpath = os.path.join(root, fname)
                ext = os.path.splitext(fname)[1].lower()
                try:
                    if ext in text_exts:
                        with open(fpath, "r", errors="ignore") as f:
                            lines = f.readlines()
                        all_strings.extend(
                            line.strip() for line in lines if line.strip()
                        )
                        count += 1
                    elif ext in binary_exts or not ext:
                        strings = self._extract_strings_from_binary(fpath)
                        all_strings.extend(strings)
                        count += 1
                except Exception:
                    pass
                if len(all_strings) > 50000:
                    break

        return all_strings[:50000]

    def _scan_hardcoded_secrets(self, strings: list[str], source: str) -> list[dict]:
        """Scan extracted strings for hard-coded secrets and credentials."""
        findings = []
        seen = set()
        for s in strings:
            for pattern, label, severity, provision in HARDCODED_SECRET_PATTERNS:
                if re.search(pattern, s, re.IGNORECASE):
                    key = (label, s[:40])
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        {
                            "provision": provision,
                            "source": os.path.basename(source),
                            "description": f"Hard-coded {label} found in firmware",
                            "severity": severity,
                            "evidence": s[:120] + ("…" if len(s) > 120 else ""),
                            "type": "HARDCODED_SECRET",
                        }
                    )
        return findings

    def _scan_weak_crypto(self, strings: list[str], source: str) -> list[dict]:
        """Scan for deprecated/weak cryptographic algorithm references."""
        findings = []
        seen = set()
        for s in strings:
            for pattern, label, severity in WEAK_CRYPTO_PATTERNS:
                if re.search(pattern, s):
                    key = label
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        {
                            "provision": "5.4-1",
                            "source": os.path.basename(source),
                            "description": f"Deprecated/weak cryptographic algorithm reference: {label}",
                            "severity": severity,
                            "evidence": s[:120] + ("…" if len(s) > 120 else ""),
                            "type": "WEAK_CRYPTO",
                        }
                    )
        return findings

    def _scan_personal_data_http(self, strings: list[str], source: str) -> list[dict]:
        """Detect plain HTTP URLs that may be used to transmit personal data."""
        findings = []
        http_urls = [
            s
            for s in strings
            if re.search(r"\bhttp://", s, re.IGNORECASE)
            and not re.search(r"\bhttps://", s, re.IGNORECASE)
            and len(s) < 300
        ]
        if http_urls:
            findings.append(
                {
                    "provision": "5.8-2",
                    "source": os.path.basename(source),
                    "description": f"Plain HTTP URL(s) found in firmware — personal data may be transmitted unencrypted ({len(http_urls)} instance(s))",
                    "severity": "HIGH",
                    "evidence": "; ".join(http_urls[:3]),
                    "type": "PLAINTEXT_TRANSMISSION",
                }
            )
        return findings

    # ── 5.1-4  Mechanism for user to change authentication value ────────────
    def _check_5_1_4(self, q: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        has_change_mechanism = q.get("has_password_change_mechanism", None)
        change_method = q.get("password_change_method", "")

        if has_change_mechanism is True:
            evidence.append(
                f"Password change mechanism declared: {change_method or 'yes'} ✓"
            )
        elif has_change_mechanism is False:
            issues.append(
                "Device does not provide a mechanism for users to change authentication values"
            )
        else:
            issues.append(
                "Password change mechanism not declared — manual verification required"
            )

        result = (
            "FAIL"
            if (has_change_mechanism is False)
            else ("PASS" if has_change_mechanism else "MANUAL")
        )
        step(
            f"Questionnaire: has_password_change_mechanism={has_change_mechanism}",
            f"result={result}",
            result,
        )
        return {
            "provision": "5.1-4",
            "title": "Mechanism to Change Authentication Value",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Provide a simple mechanism (e.g. web UI, app, CLI) for users to change passwords/credentials",
                "Mechanism must be accessible without specialised tools",
            ],
            "reference": "CCC SP-151-4 §5.1-4",
        }

    # ── 5.3-3  Updates shall not modify user-configured preferences ──────
    def _check_5_3_3(self, q: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        preserves_config = q.get("update_preserves_user_config", None)
        if preserves_config is True:
            evidence.append(
                "Developer declares updates preserve user-configured preferences ✓"
            )
        elif preserves_config is False:
            issues.append(
                "Updates may overwrite user-configured preferences without consent"
            )
        else:
            issues.append(
                "Not declared whether updates preserve user-configured preferences"
            )

        result = (
            "FAIL"
            if (preserves_config is False)
            else ("PASS" if preserves_config else "MANUAL")
        )
        step(
            f"Questionnaire: update_preserves_user_config={preserves_config}",
            f"result={result}",
            result,
        )
        return {
            "provision": "5.3-3",
            "title": "Updates Preserve User-Configured Preferences",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Ensure firmware/software updates do not reset or overwrite user-configured preferences",
                "If a reset is required, notify the user before applying the update",
            ],
            "reference": "CCC SP-151-4 §5.3-3",
        }

    # ── 5.3-8  Device checks update support period after initialisation ──
    def _check_5_3_8(self, q: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        checks_support = q.get("checks_update_support_period", None)
        notifies_user = q.get("notifies_end_of_support", None)

        if checks_support is True:
            evidence.append(
                "Device checks for update support period after initialisation ✓"
            )
        elif checks_support is False:
            issues.append("Device does not check update support period")
        else:
            issues.append("Update support period check not declared")

        if notifies_user is True:
            evidence.append(
                "Device notifies user when support period ends or changes ✓"
            )
        elif notifies_user is False:
            issues.append("No user notification when support period ends")

        result = (
            "FAIL"
            if (checks_support is False)
            else ("PASS" if (checks_support and notifies_user) else "MANUAL")
        )
        step(
            f"Questionnaire: checks_update_support_period={checks_support}, notifies_end_of_support={notifies_user}",
            f"result={result}",
            result,
        )
        return {
            "provision": "5.3-8",
            "title": "Update Support Period Check & User Notification",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Device should query support status after network initialisation",
                "Notify user clearly when the defined support period ends or changes",
            ],
            "reference": "CCC SP-151-4 §5.3-8",
        }

    # ── 5.3-13  Published end-of-life / support period ───────────────────
    def _check_5_3_13(self, q: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        published = q.get("support_period_published", None)
        support_url = q.get("support_period_url", "")

        if published is True:
            evidence.append("Support period is published ✓")
            if support_url:
                evidence.append(f"Support period URL: {support_url}")
        elif published is False:
            issues.append("Support / end-of-life period not publicly published")
        else:
            issues.append("Support period publication status not declared")

        result = "FAIL" if (published is False) else ("PASS" if published else "MANUAL")
        step(
            f"Questionnaire: support_period_published={published}, url='{support_url}'",
            f"result={result}",
            result,
        )
        return {
            "provision": "5.3-13",
            "title": "Published Support Period / End-of-Life Policy",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Publish the defined support period on the product page, packaging, or support site",
                "Include minimum duration of security updates and end-of-life date",
            ],
            "reference": "CCC SP-151-4 §5.3-13",
        }

    # ── 5.3-16  Model designation as recognisable element ────────────────
    def _check_5_3_16(self, q: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        has_model = q.get("has_model_designation", None)
        model_location = q.get("model_designation_location", "")

        if has_model is True:
            evidence.append(
                f"Model designation present: {model_location or 'confirmed'} ✓"
            )
        elif has_model is False:
            issues.append("No clearly identifiable model designation on the device")
        else:
            issues.append("Model designation not declared — verify physically")

        result = "FAIL" if (has_model is False) else ("PASS" if has_model else "MANUAL")
        step(
            f"Questionnaire: has_model_designation={has_model}, location='{model_location}'",
            f"result={result}",
            result,
        )
        return {
            "provision": "5.3-16",
            "title": "Model Designation as Recognisable Element",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Ensure the device has a clearly identifiable model designation (label, UI, or firmware version string)",
            ],
            "reference": "CCC SP-151-4 §5.3-16",
        }

    # ── 5.5-8  Secure management of security parameters over lifecycle ───
    def _check_5_5_8(self, q: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        secure_mgmt = q.get("secure_parameter_management", None)
        mgmt_method = q.get("parameter_management_method", "")

        if secure_mgmt is True:
            evidence.append(
                f"Secure parameter management declared: {mgmt_method or 'yes'} ✓"
            )
        elif secure_mgmt is False:
            issues.append(
                "Security parameters are not securely managed over the device lifecycle"
            )
        else:
            issues.append("Secure parameter lifecycle management not declared")

        result = (
            "FAIL" if (secure_mgmt is False) else ("PASS" if secure_mgmt else "MANUAL")
        )
        step(
            f"Questionnaire: secure_parameter_management={secure_mgmt}, method='{mgmt_method}'",
            f"result={result}",
            result,
        )
        return {
            "provision": "5.5-8",
            "title": "Secure Management of Security Parameters",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Implement secure provisioning, rotation, and revocation of security parameters",
                "Ensure parameters are protected during manufacture, deployment, and decommission",
            ],
            "reference": "CCC SP-151-4 §5.5-8",
        }

    # ── 5.8-3  Clear-text data transmission justification ────────────────
    def _check_5_8_3(self, q: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        has_cleartext = q.get("transmits_cleartext_data", None)
        justification = q.get("cleartext_justification", "")

        if has_cleartext is False:
            evidence.append("No clear-text personal data transmission declared ✓")
        elif has_cleartext is True:
            if justification:
                evidence.append(
                    f"Clear-text transmission justification provided: {justification}"
                )
            else:
                issues.append(
                    "Clear-text personal data transmission declared but no justification provided"
                )
        else:
            issues.append("Clear-text data transmission status not declared")

        result = (
            "PASS"
            if (has_cleartext is False)
            else ("WARNING" if justification else "MANUAL")
        )
        step(
            f"Questionnaire: transmits_cleartext_data={has_cleartext}, justification='{justification[:60] if justification else ''}'",
            f"result={result}",
            result,
        )
        return {
            "provision": "5.8-3",
            "title": "Clear-Text Personal Data Transmission Justification",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Encrypt all personal data in transit (TLS 1.2+ minimum)",
                "If clear-text is unavoidable, document the justification and risk mitigation",
            ],
            "reference": "CCC SP-151-4 §5.8-3",
        }

    # ── 5.11-1  Telemetry data necessary and proportionate ───────────────
    def _check_5_11_1(self, q: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        telemetry_declared = q.get("telemetry_data_declared", None)
        telemetry_justified = q.get("telemetry_justified", None)
        user_opt_out = q.get("telemetry_user_opt_out", None)

        if telemetry_declared is True:
            evidence.append("Telemetry data collection declared ✓")
            if telemetry_justified:
                evidence.append("Telemetry justified as necessary and proportionate ✓")
            else:
                issues.append(
                    "Telemetry collected but necessity/proportionality not justified"
                )
            if user_opt_out is True:
                evidence.append("User opt-out mechanism available ✓")
            elif user_opt_out is False:
                issues.append("No user opt-out mechanism for telemetry")
        elif telemetry_declared is False:
            evidence.append("No telemetry data collected ✓")
        else:
            issues.append(
                "Telemetry data collection not declared — manual verification required"
            )

        has_issues = any("not justified" in i or "No user opt-out" in i for i in issues)
        result = (
            "FAIL"
            if has_issues
            else ("PASS" if telemetry_declared is not None and not issues else "MANUAL")
        )
        step(
            f"Questionnaire: telemetry_declared={telemetry_declared}, justified={telemetry_justified}, user_opt_out={user_opt_out}",
            f"result={result}",
            result,
        )
        return {
            "provision": "5.11-1",
            "title": "Telemetry Data Necessary and Proportionate",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Document all telemetry data collected and justify its necessity",
                "Provide a user-accessible opt-out mechanism for non-essential telemetry",
                "Ensure telemetry data is proportionate to the service provided",
            ],
            "reference": "CCC SP-151-4 §5.11-1",
        }

    # =========================================================================
    # HELPERS
    # =========================================================================

    @staticmethod
    def _search_strings(strings: list[str], patterns: list[str]) -> list[str]:
        """Return strings that match any of the given regex patterns."""
        matched = []
        for s in strings:
            for pattern in patterns:
                if re.search(pattern, s, re.IGNORECASE):
                    matched.append(s[:80])
                    break
        return matched[:10]

    @staticmethod
    def _estimate_charset(passwords: list[str]) -> int:
        """Estimate effective charset size from sample passwords."""
        charset = 0
        combined = "".join(passwords)
        if re.search(r"[a-z]", combined):
            charset += 26
        if re.search(r"[A-Z]", combined):
            charset += 26
        if re.search(r"[0-9]", combined):
            charset += 10
        if re.search(r"[^a-zA-Z0-9]", combined):
            charset += 32
        return max(charset, 2)

    @staticmethod
    def _string_to_list(string: str) -> list[str]:
        return [item.strip() for item in string.split(",") if item.strip()]
