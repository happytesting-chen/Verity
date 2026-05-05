"""
checks.firmware_update.mts_2_4_2_downgrade_protection
==================================================
MTS-2-4-2  ·  Downgrade Protection

Input  : CONTEXT — firmware_dir (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import os
import re
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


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


class DowngradeProtectionCheck(AuditCheck):
    check_id = "MTS-2-4-2"
    title = "Downgrade Protection"
    description = (
        "Verify that the device prevents installation of older (rolled-back) firmware versions. "
        "Scans extracted firmware for anti-rollback indicators such as version comparison logic, "
        "U-Boot environment variables, and OTP/eFuse counter references."
    )
    section = "2.4"
    section_label = "Firmware Update"
    category = "FirmwareUpdate"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.4.2"]

    input_specs = [
        InputSpec(
            name="firmware_dir",
            kind=InputKind.CONTEXT,
            description="Root of the extracted firmware filesystem",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        firmware_dir: str | None = inputs.get("firmware_dir")

        if not firmware_dir or not os.path.isdir(firmware_dir):
            outcome.add_evidence(
                "no_dir",
                "firmware_dir not provided — static analysis requires extracted firmware",
                source=self.check_id,
            )
            outcome.add_test_step("Downgrade protection", "firmware_dir not available", "MANUAL")
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Extract firmware using binwalk -e <firmware.bin>",
                "Attempt to flash an older firmware version via admin portal",
                "Inspect update scripts for version comparison logic",
            ]:
                outcome.add_remediation(rem)
            return outcome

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
                outcome.add_evidence("rollback_indicator", f"Anti-rollback indicator found in {fpath}: '{match}'", source="fs")
                outcome.add_test_step(f"Static scan — {fpath}", f"Pattern match: '{match}'", "PASS — anti-rollback indicator found")
            outcome.add_evidence(
                "rollback_confirm",
                "Anti-rollback mechanism appears to be present — confirm by attempting to flash older firmware via admin portal",
                source=self.check_id,
            )
            outcome.result = CheckResult.PASS
        else:
            outcome.add_test_step(f"Static scan — {firmware_dir}", "No anti-rollback patterns found", "FAIL")
            outcome.add_issue(
                "No anti-rollback protection indicators found in firmware — "
                "device may allow downgrade to vulnerable older firmware versions"
            )
            outcome.result = CheckResult.FAIL

        for rem in [
            "Implement hardware-backed anti-rollback using OTP fuse counters",
            "Reject firmware whose version number is lower than the current installed version",
            "Use U-Boot verified boot with rollback counter in secure storage",
            "Log and alert on downgrade attempts",
        ]:
            outcome.add_remediation(rem)

        return outcome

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
                if not any(kw in fname.lower() for kw in ["fw", "update", "upgrade", "flash", "firmware"]):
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
