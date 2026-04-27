"""
MTS 2.4.2 — Downgrade Protection

Test ID: 2.4.2
MTS Reference: CLS SP-151-5 §2.4.2
Description:
    Verify that the device prevents installation of older (rolled-back) firmware
    versions. Scans extracted firmware for anti-rollback indicators such as
    version comparison logic in update scripts, U-Boot environment variables
    that enforce a minimum firmware version, and OTP/eFuse counter references.
    A PASS indicates anti-rollback indicators were found; confirmation by
    attempting an actual downgrade via the admin portal is recommended.

Dependencies: None. Optionally consumes firmware_dir from
    mts_2_3_1_firmware_retrieval.FirmwareRetrievalChecker.run_2_3_1.
"""

import os
import re
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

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
    re.compile(r"otp.?counter", re.IGNORECASE),
    re.compile(r"nvr?am.*version", re.IGNORECASE),
    re.compile(r"fwver|fw_ver|firmware_ver", re.IGNORECASE),
]

UBOOT_ROLLBACK_VARS = [
    "anti_rollback",
    "rollback_protect",
    "sw_version_min",
    "min_fw_ver",
    "fwver_min",
    "bootcount",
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

UBOOT_ENV_PATH = "etc/fw_env.config"


class DowngradeProtectionChecker:
    """
    MTS 2.4.2 — Check that device prevents firmware downgrade.
    """

    def run_2_4_2(self, firmware_dir: str | None = None) -> dict:
        """
        Run downgrade protection check.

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

        found_patterns = self._scan_files(firmware_dir, ANTI_ROLLBACK_PATTERNS)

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
            "test_id": "2.4.2",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Downgrade Protection",
            "cls_provision": "5.3-2",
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
            "reference": "CCC SP-151-5 §2.4.2",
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
            "test_id": "2.4.2",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Downgrade Protection",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "remediation": [
                "Extract firmware and inspect u-boot env for version counters",
                "Attempt to flash an older firmware version via admin portal",
                "Inspect update scripts for version comparison logic",
            ],
            "reference": "CCC SP-151-5 §2.4.2",
            "checked_at": datetime.now().isoformat(),
        }
