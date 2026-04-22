"""
MTS 2.3.1 — Firmware Retrieval

Test ID: 2.3.1
MTS Reference: CLS SP-151-5 §2.3.1
Description:
    Retrieve the firmware image from the device or the vendor's distribution
    channel for subsequent static analysis. Methods include: extracting via
    UART/JTAG, downloading from the vendor's update server, or pulling from
    the device's firmware upgrade admin page. This test is a STUB — automated
    retrieval is not yet implemented.

Dependencies: None. Produces a firmware binary path consumed by
    mts_2_4_5_firmware_encryption.FirmwareEncryptionChecker.run_2_4_5 and
    (after extraction) by mts_2_3_2_account_audit and mts_2_3_3_process_audit.
"""

from datetime import datetime

from api.core.evidence import step_begin, step_end


class FirmwareRetrievalChecker:
    """
    MTS 2.3.1 — Firmware retrieval (STUB).
    """

    def run_2_3_1(
        self,
        firmware_path: str | None = None,
        update_url: str | None = None,
    ) -> dict:
        """
        Firmware retrieval check. Accepts a pre-downloaded firmware_path or
        an update_url to attempt download. Currently returns MANUAL as
        automated retrieval is not implemented.

        Args:
            firmware_path: Path to a locally available firmware binary.
            update_url:    URL to the vendor's firmware update endpoint.
        """
        step_begin()
        evidence = []

        if firmware_path:
            evidence.append(f"Firmware binary provided at: {firmware_path}")
        elif update_url:
            evidence.append(
                f"Firmware update URL provided: {update_url} — "
                "automated download not yet implemented; download manually"
            )
        else:
            evidence.append(
                "No firmware source provided — manual retrieval required. "
                "Options: UART/JTAG extraction, vendor download portal, "
                "or network capture during OTA update."
            )

        evidence.append(
            "Manual retrieval steps: (1) Connect to device via UART/JTAG. "
            "(2) Download firmware from vendor support page or update URL. "
            "(3) Pass the .bin file path to firmware_path for subsequent analysis."
        )

        return {
            "test_id": "2.3.1",
            "title": "Firmware Retrieval",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": evidence,
            "test_steps": step_end(),
            "firmware_path": firmware_path,
            "remediation": [
                "Use UART or JTAG to extract firmware from device flash memory",
                "Download firmware from vendor update server if publicly available",
                "Capture firmware update traffic with Wireshark during OTA update",
            ],
            "reference": "CCC SP-151-5 §2.3.1",
            "checked_at": datetime.now().isoformat(),
        }
