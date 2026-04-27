"""
MTS 2.4.3 — Firmware Integrity Verification (Signature Check)

Test ID: 2.4.3
MTS Reference: CLS SP-151-5 §2.4.3
Description:
    Verify that firmware integrity is validated before installation using a
    cryptographic signature or hash check. Scans update scripts and binaries
    in the extracted firmware for signature verification patterns (RSA, ECDSA,
    PKCS#7, SHA-256+, U-Boot FIT images, TPM usage). Flags if only weak
    integrity algorithms are present (MD5, SHA-1, CRC).

Dependencies: None. Optionally consumes firmware_dir from
    mts_2_3_1_firmware_retrieval.FirmwareRetrievalChecker.run_2_3_1.
"""

import os
import re
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

SIGNATURE_VERIFY_PATTERNS = [
    re.compile(r"verify.?signature", re.IGNORECASE),
    re.compile(r"signature.?verify", re.IGNORECASE),
    re.compile(r"rsa.?verify", re.IGNORECASE),
    re.compile(r"ecdsa.?verify", re.IGNORECASE),
    re.compile(r"pkcs.?7", re.IGNORECASE),
    re.compile(r"x509", re.IGNORECASE),
    re.compile(r"openssl.*verify", re.IGNORECASE),
    re.compile(r"sha256sum|sha384sum|sha512sum", re.IGNORECASE),
    re.compile(r"md5sum", re.IGNORECASE),
    re.compile(r"checksum", re.IGNORECASE),
    re.compile(r"hmac", re.IGNORECASE),
    re.compile(r"fit.?image", re.IGNORECASE),
    re.compile(r"secure.?boot", re.IGNORECASE),
    re.compile(r"trusted.?execution", re.IGNORECASE),
    re.compile(r"tpm", re.IGNORECASE),
]

WEAK_INTEGRITY_PATTERNS = [
    re.compile(r"\bmd5\b", re.IGNORECASE),
    re.compile(r"\bsha1\b", re.IGNORECASE),
    re.compile(r"\bcrc32\b", re.IGNORECASE),
    re.compile(r"\bcrc16\b", re.IGNORECASE),
]

FIRMWARE_UPDATE_SEARCH_PATHS = [
    "usr/sbin/fwupgrade",
    "usr/sbin/fw_update",
    "usr/sbin/upgrade",
    "usr/bin/fwupd",
    "usr/bin/rauc",
    "usr/bin/swupdate",
    "usr/lib/lua/luci/controller/admin/system.lua",
    "usr/lib/lua/luci/model/cbi/admin_system/upgrade.lua",
    "etc/init.d/fwupgrade",
    "etc/fw_update.sh",
    "bin/update",
    "sbin/update",
]


class SignatureVerifyChecker:
    """
    MTS 2.4.3 — Check that firmware integrity is cryptographically verified before installation.
    """

    def run_2_4_3(self, firmware_dir: str | None = None) -> dict:
        """
        Run firmware signature verification check.

        Args:
            firmware_dir: Root of the extracted firmware filesystem.
        """
        step_begin()
        if not firmware_dir or not os.path.isdir(firmware_dir):
            return self._manual_result(
                "firmware_dir not provided — static analysis requires extracted firmware"
            )

        issues = []
        evidence = []

        sig_patterns = self._scan_files(firmware_dir, SIGNATURE_VERIFY_PATTERNS)
        weak_patterns = self._scan_files(firmware_dir, WEAK_INTEGRITY_PATTERNS)

        if sig_patterns:
            for fpath, match in sig_patterns[:5]:
                evidence.append(f"Integrity check indicator in {fpath}: '{match}'")

            strong_found = any(
                not any(wp.search(match) for wp in WEAK_INTEGRITY_PATTERNS)
                for _, match in sig_patterns
            )
            if not strong_found and weak_patterns:
                issues.append(
                    "Only weak integrity checks found (MD5/SHA-1/CRC) — "
                    "firmware verification should use cryptographic signatures (RSA/ECDSA) "
                    "or at minimum SHA-256"
                )
            else:
                evidence.append("Cryptographic integrity verification appears present ✓")
        else:
            issues.append(
                "No firmware integrity verification indicators found — "
                "device may accept unsigned or tampered firmware"
            )

        for fpath, match in (sig_patterns[:3] if sig_patterns else []):
            step(
                f"Static scan — {fpath}",
                f"Pattern match: '{match}'",
                "Found integrity check",
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.4.3",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Firmware Integrity Verification",
            "cls_provision": "5.3-10",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Sign firmware images with RSA-2048+ or ECDSA-P256+ private key",
                "Verify signature in the bootloader before executing firmware",
                "Include a SHA-256 hash manifest for each component",
                "Reject firmware that fails signature or hash verification",
                "Use U-Boot FIT images with required-signature node for verified boot",
            ],
            "reference": "CCC SP-151-5 §2.4.3",
            "checked_at": datetime.now().isoformat(),
        }

    @staticmethod
    def _scan_files(firmware_dir: str, patterns: list) -> list[tuple[str, str]]:
        found = []
        for rel in FIRMWARE_UPDATE_SEARCH_PATHS:
            fpath = os.path.join(firmware_dir, rel)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", errors="ignore") as fh:
                    content = fh.read()
                for pat in patterns:
                    m = pat.search(content)
                    if m:
                        found.append((rel, m.group(0)))
            except Exception:
                pass

        for sdir in ["etc/init.d", "usr/sbin", "sbin", "bin", "usr/bin"]:
            search_dir = os.path.join(firmware_dir, sdir)
            if not os.path.isdir(search_dir):
                continue
            for fname in os.listdir(search_dir):
                if not any(
                    kw in fname.lower()
                    for kw in ["fw", "update", "upgrade", "flash", "firmware"]
                ):
                    continue
                fpath = os.path.join(search_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                rel = os.path.relpath(fpath, firmware_dir)
                try:
                    with open(fpath, "r", errors="ignore") as fh:
                        content = fh.read()
                    for pat in patterns:
                        m = pat.search(content)
                        if m:
                            found.append((rel, m.group(0)))
                            break
                except Exception:
                    pass

        return found

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.4.3",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Firmware Integrity Verification",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "remediation": [
                "Inspect update scripts and binaries for hash/signature verification",
                "Check if bootloader validates firmware hash before boot",
                "Attempt to install a modified firmware image via admin portal",
            ],
            "reference": "CCC SP-151-5 §2.4.3",
            "checked_at": datetime.now().isoformat(),
        }
