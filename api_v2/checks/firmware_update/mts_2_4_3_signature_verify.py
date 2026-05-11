"""
checks.firmware_update.mts_2_4_3_signature_verify
==================================================
MTS-2-4-3  ·  Firmware Integrity Verification (Signature Check)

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


class SignatureVerifyCheck(AuditCheck):
    check_id = "MTS-2-4-3"
    title = "Firmware Integrity Verification"
    description = (
        "Verify that firmware integrity is validated before installation using a cryptographic "
        "signature or hash check. Scans update scripts and binaries for signature verification "
        "patterns (RSA, ECDSA, PKCS#7, SHA-256+, U-Boot FIT images, TPM). Flags if only weak "
        "integrity algorithms are present (MD5, SHA-1, CRC)."
    )
    section = "2.4"
    section_label = "Firmware Update"
    category = "FirmwareUpdate"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.4.3"]

    input_specs = [
        InputSpec(
            name="firmware_dir",
            kind=InputKind.CONTEXT,
            description="Path to the unsigned firmware file",
            required=True,
        ),
        InputSpec(
            name="firmware_upload_url",
            kind=InputKind.TOOL_OUTPUT,
            description="URL of the firmware upload page, discovered by TOOL-PORTAL-EXPLORER.",
            required=True,
        ),
        InputSpec(
            name="firmware_upload_click_path",
            kind=InputKind.TOOL_OUTPUT,
            description="Click path to reach the firmware upload page, produced by TOOL-PORTAL-EXPLORER.",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        firmware_dir: str | None = inputs.get("firmware_dir")
        firmware_upload_url: str | None = inputs.get("firmware_upload_url")
        firmware_upload_click_path = inputs.get("firmware_upload_click_path")

        if not firmware_dir or not os.path.isdir(firmware_dir):
            outcome.add_evidence(
                "no_dir",
                "firmware_dir not provided — static analysis requires extracted firmware",
                source=self.check_id,
            )
            outcome.add_test_step(
                "Signature verify", "firmware_dir not available", "MANUAL"
            )
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Inspect update scripts and binaries for hash/signature verification",
                "Check if bootloader validates firmware hash before boot",
                "Attempt to install a modified firmware image via admin portal",
            ]:
                outcome.add_remediation(rem)
            return outcome

        sig_patterns = self._scan_files(firmware_dir, SIGNATURE_VERIFY_PATTERNS)
        weak_patterns = self._scan_files(firmware_dir, WEAK_INTEGRITY_PATTERNS)

        if sig_patterns:
            for fpath, match in sig_patterns[:5]:
                outcome.add_evidence(
                    "sig_indicator",
                    f"Integrity check indicator in {fpath}: '{match}'",
                    source="fs",
                )

            strong_found = any(
                not any(wp.search(match) for wp in WEAK_INTEGRITY_PATTERNS)
                for _, match in sig_patterns
            )
            if not strong_found and weak_patterns:
                outcome.add_issue(
                    "Only weak integrity checks found (MD5/SHA-1/CRC) — "
                    "firmware verification should use cryptographic signatures (RSA/ECDSA) or at minimum SHA-256"
                )
            else:
                outcome.add_evidence(
                    "sig_strong",
                    "Cryptographic integrity verification appears present ✓",
                    source="fs",
                )

            if firmware_upload_url:
                steps = (
                    f" ({len(firmware_upload_click_path)} navigation steps recorded)"
                    if firmware_upload_click_path
                    else ""
                )
                outcome.add_evidence(
                    "portal_confirm",
                    f"Confirm by uploading a modified/unsigned firmware image via {firmware_upload_url}{steps}",
                    source=self.check_id,
                )
            else:
                outcome.add_evidence(
                    "portal_confirm",
                    "Confirm by uploading a modified/unsigned firmware image via the admin portal "
                    "(provide firmware_upload_url to link directly to the upgrade page)",
                    source=self.check_id,
                )

        else:
            outcome.add_issue(
                "No firmware integrity verification indicators found — "
                "device may accept unsigned or tampered firmware"
            )

        for fpath, match in (sig_patterns[:3] if sig_patterns else []):
            outcome.add_test_step(
                f"Static scan — {fpath}",
                f"Pattern match: '{match}'",
                "Found integrity check",
            )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Sign firmware images with RSA-2048+ or ECDSA-P256+ private key",
            "Verify signature in the bootloader before executing firmware",
            "Include a SHA-256 hash manifest for each component",
            "Reject firmware that fails signature or hash verification",
            "Use U-Boot FIT images with required-signature node for verified boot",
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
