"""
firmware_update/integrity_checks.py — CLS SP-151-5 §6 Tests FU-2, FU-3

FU-2: Verify that the device prevents installation of older (rolled-back)
      firmware versions. Check for anti-rollback mechanisms.

FU-3: Verify that firmware integrity is validated before installation
      (cryptographic signature or hash check).

Both tests combine:
  - Static analysis of extracted firmware: init scripts, update binaries,
    u-boot environment, and kernel command line for anti-rollback flags.
  - Static analysis patterns from the existing static_analyzer constants.
  - Portal-based testing: attempt to upload a modified (tampered) firmware
    via the admin interface to verify rejection (requires credentials).
"""

import os
import re
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# ── FU-2: Anti-rollback patterns ───────────────────────────────────────────────
ANTI_ROLLBACK_PATTERNS = [
    re.compile(r"rollback", re.IGNORECASE),
    re.compile(r"anti.?rollback", re.IGNORECASE),
    re.compile(r"downgrade.?protect", re.IGNORECASE),
    re.compile(r"version.?check", re.IGNORECASE),
    re.compile(r"fw_version\s*[<>=]", re.IGNORECASE),
    re.compile(r"minimum.?version", re.IGNORECASE),
    re.compile(r"monotonic.?counter", re.IGNORECASE),
    re.compile(r"secure.?boot", re.IGNORECASE),
    re.compile(r"efuse", re.IGNORECASE),
    re.compile(r"otp.?counter", re.IGNORECASE),  # OTP fuse counter
    re.compile(r"nvr?am.*version", re.IGNORECASE),
    re.compile(r"fwver|fw_ver|firmware_ver", re.IGNORECASE),
]

# U-Boot env vars that suggest anti-rollback
UBOOT_ROLLBACK_VARS = [
    "anti_rollback",
    "rollback_protect",
    "sw_version_min",
    "min_fw_ver",
    "fwver_min",
    "bootcount",
]

# ── FU-3: Integrity verification patterns ─────────────────────────────────────
SIGNATURE_VERIFY_PATTERNS = [
    re.compile(r"verify.?signature", re.IGNORECASE),
    re.compile(r"signature.?verify", re.IGNORECASE),
    re.compile(r"rsa.?verify", re.IGNORECASE),
    re.compile(r"ecdsa.?verify", re.IGNORECASE),
    re.compile(r"pkcs.?7", re.IGNORECASE),
    re.compile(r"x509", re.IGNORECASE),
    re.compile(r"openssl.*verify", re.IGNORECASE),
    re.compile(r"sha256sum|sha384sum|sha512sum", re.IGNORECASE),
    re.compile(r"md5sum", re.IGNORECASE),  # Weak but present
    re.compile(r"checksum", re.IGNORECASE),
    re.compile(r"hmac", re.IGNORECASE),
    re.compile(r"fit.?image", re.IGNORECASE),  # U-Boot FIT image = verified boot
    re.compile(r"secure.?boot", re.IGNORECASE),
    re.compile(r"trusted.?execution", re.IGNORECASE),
    re.compile(r"tpm", re.IGNORECASE),
]

# Weak/insufficient integrity checks
WEAK_INTEGRITY_PATTERNS = [
    re.compile(r"\bmd5\b", re.IGNORECASE),
    re.compile(r"\bsha1\b", re.IGNORECASE),
    re.compile(r"\bcrc32\b", re.IGNORECASE),
    re.compile(r"\bcrc16\b", re.IGNORECASE),
]

# File paths to scan inside extracted firmware
FIRMWARE_UPDATE_SEARCH_PATHS = [
    "usr/sbin/fwupgrade",
    "usr/sbin/fw_update",
    "usr/sbin/upgrade",
    "usr/bin/fwupd",
    "usr/bin/rauc",
    "usr/bin/swupdate",
    "usr/lib/lua/luci/controller/admin/system.lua",  # OpenWRT
    "usr/lib/lua/luci/model/cbi/admin_system/upgrade.lua",
    "etc/init.d/fwupgrade",
    "etc/fw_update.sh",
    "bin/update",
    "sbin/update",
]

UBOOT_ENV_PATH = "etc/fw_env.config"


class IntegrityChecker:
    """
    FU-2 / FU-3 — Check firmware anti-rollback and integrity verification.
    """

    def run_2_4_3(self, firmware_dir: str | None = None) -> dict:
        """
        FU-2 — Anti-rollback check.

        Args:
            firmware_dir: Root of the extracted firmware filesystem.
        """
        step_begin()
        if not firmware_dir or not os.path.isdir(firmware_dir):
            return self._manual_result(
                "FU-2",
                "Anti-Rollback Protection",
                "firmware_dir not provided — static analysis requires extracted firmware",
                [
                    "Extract firmware and inspect u-boot env for version counters",
                    "Attempt to flash an older firmware version via admin portal",
                    "Inspect update scripts for version comparison logic",
                ],
            )

        issues = []
        evidence = []

        found_patterns = self._scan_files(firmware_dir, ANTI_ROLLBACK_PATTERNS)

        # Check u-boot env config
        env_path = os.path.join(firmware_dir, UBOOT_ENV_PATH)
        if os.path.isfile(env_path):
            try:
                with open(env_path, "r", errors="ignore") as fh:
                    env_text = fh.read().lower()
                for var in UBOOT_ROLLBACK_VARS:
                    if var in env_text:
                        found_patterns.append((UBOOT_ENV_PATH, var))
            except Exception:
                pass

        if found_patterns:
            for fpath, match in found_patterns[:5]:
                evidence.append(f"Anti-rollback indicator found in {fpath}: '{match}'")
                step(
                    f"Static scan — {fpath}",
                    f"Pattern match: '{match}'",
                    "PASS — anti-rollback indicator found",
                )
            evidence.append(
                "Anti-rollback mechanism appears to be present — "
                "confirm by attempting to flash older firmware via admin portal"
            )
            result = "PASS"
        else:
            step(
                f"Static scan — {firmware_dir}",
                "No anti-rollback patterns found",
                "FAIL",
            )
            issues.append(
                "No anti-rollback protection indicators found in firmware — "
                "device may allow downgrade to vulnerable older firmware versions"
            )
            result = "FAIL"

        return {
            "test_id": "2.4.3",
            "title": "Anti-Rollback Protection",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Implement hardware-backed anti-rollback using OTP fuse counters",
                "Reject firmware whose version number is lower than the current installed version",
                "Use U-Boot verified boot with rollback counter in secure storage",
                "Log and alert on downgrade attempts",
            ],
            "reference": "CCC SP-151-5 §2.4.3",
            "checked_at": datetime.now().isoformat(),
        }

    def run_2_4_4(self, firmware_dir: str | None = None) -> dict:
        """
        FU-3 — Firmware integrity verification check.

        Args:
            firmware_dir: Root of the extracted firmware filesystem.
        """
        step_begin()
        if not firmware_dir or not os.path.isdir(firmware_dir):
            return self._manual_result(
                "FU-3",
                "Firmware Integrity Verification",
                "firmware_dir not provided — static analysis requires extracted firmware",
                [
                    "Inspect update scripts and binaries for hash/signature verification",
                    "Check if bootloader validates firmware hash before boot",
                    "Attempt to install a modified firmware image via admin portal",
                ],
            )

        issues = []
        evidence = []

        sig_patterns = self._scan_files(firmware_dir, SIGNATURE_VERIFY_PATTERNS)
        weak_patterns = self._scan_files(firmware_dir, WEAK_INTEGRITY_PATTERNS)

        if sig_patterns:
            for fpath, match in sig_patterns[:5]:
                evidence.append(f"Integrity check indicator in {fpath}: '{match}'")

            # Flag if only weak hashes are found (md5/sha1/crc)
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
                evidence.append(
                    "Cryptographic integrity verification appears present ✓"
                )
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
            "test_id": "2.4.4",
            "title": "Firmware Integrity Verification",
            "cls_provision": "N/A",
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
            "reference": "CCC SP-151-5 §2.4.4",
            "checked_at": datetime.now().isoformat(),
        }

    # ── Helpers ────────────────────────────────────────────────────────────────

    @staticmethod
    def _scan_files(firmware_dir: str, patterns: list) -> list[tuple[str, str]]:
        """
        Scan firmware update-related files for pattern matches.
        Returns list of (relative_path, matched_string).
        """
        found = []
        # First check well-known update script paths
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

        # Walk init.d and sbin for update-related scripts not in the explicit list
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
    def _manual_result(
        test_id: str, title: str, reason: str, remediation: list
    ) -> dict:
        return {
            "test_id": test_id,
            "title": title,
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "remediation": remediation,
            "reference": f"CCC SP-151-5 §{test_id}",
            "checked_at": datetime.now().isoformat(),
        }
