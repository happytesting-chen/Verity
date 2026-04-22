"""
MTS 2.4.5 (supplementary) — Hardcoded Key Extraction

Test ID: 2.4.5 (key extraction)
MTS Reference: CLS SP-151-5 §2.4.5
Description:
    STUB. If the firmware is not encrypted (as determined by
    mts_2_4_5_firmware_encryption), attempt to locate hardcoded decryption
    keys, certificates, or credentials embedded in the firmware binary or
    extracted filesystem. Automated extraction is not yet implemented —
    manual analysis with tools such as binwalk, strings, and entropy
    scanners is required.

Dependencies: mts_2_4_5_firmware_encryption.FirmwareEncryptionChecker.run_2_4_5
    — only meaningful when is_encrypted is False or None.
"""

from datetime import datetime

from api.core.evidence import step_begin, step_end


class KeyExtractionChecker:
    """
    MTS 2.4.5 (supplementary) — Hardcoded key extraction (STUB).
    """

    def run_2_4_5_keys(
        self,
        firmware_path: str | None = None,
        firmware_dir: str | None = None,
        is_encrypted: bool | None = None,
    ) -> dict:
        """
        Run hardcoded key extraction check (stub).

        Args:
            firmware_path:  Path to raw firmware binary.
            firmware_dir:   Root of the extracted firmware filesystem.
            is_encrypted:   Result from FirmwareEncryptionChecker.run_2_4_5.
                            If True, this check is skipped.
        """
        step_begin()

        if is_encrypted is True:
            return {
                "test_id": "2.4.5-keys",
                "title": "Hardcoded Key Extraction",
                "cls_provision": "N/A",
                "result": "SKIP",
                "issues": [],
                "evidence": ["Firmware appears encrypted — key extraction not applicable"],
                "test_steps": step_end(),
                "remediation": [],
                "reference": "CCC SP-151-5 §2.4.5",
                "checked_at": datetime.now().isoformat(),
            }

        return {
            "test_id": "2.4.5-keys",
            "title": "Hardcoded Key Extraction",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [
                "Automated key extraction not implemented — manual analysis required",
                f"Firmware path: {firmware_path or 'not provided'}",
                f"Firmware dir: {firmware_dir or 'not provided'}",
            ],
            "test_steps": step_end(),
            "remediation": [
                "Run: strings firmware.bin | grep -E '(key|secret|password|AES|RSA|BEGIN)' -i",
                "Use binwalk --dd='.*' to extract embedded certificates and keys",
                "Search extracted filesystem: grep -r 'BEGIN PRIVATE KEY' <firmware_dir>",
                "Scan for AES key candidates using entropy-based key detection tools",
                "Remove any hardcoded keys; use secure key storage (TPM, secure element)",
            ],
            "reference": "CCC SP-151-5 §2.4.5",
            "checked_at": datetime.now().isoformat(),
        }
