"""
MTS 2.11.2 — Smart Home Hub: Privacy Interfaces

Test ID: 2.11.2
MTS Reference: CLS SP-151-5 §2.11.2
Description:
    STUB. Verify that the smart home hub exposes privacy controls to the user:
      - Users can view and delete data collected from connected end devices.
      - Data deletion requests are honoured within a reasonable time.
      - The hub does not retain sensitive telemetry after user deletion.
      - Data minimisation: only data necessary for function is collected.

    Automated testing is not yet implemented. Manual verification through the
    hub's management interface and telemetry capture is required.

Dependencies: None. Specific to smart home hub device category.
    Optionally consumes external_connections from
    mts_2_5_4_telemetry.TelemetryChecker.run_2_5_4 to identify what data
    the hub transmits externally.
"""

from datetime import datetime

from api.core.evidence import step_begin, step_end


class PrivacyInterfacesChecker:
    """
    MTS 2.11.2 — Smart home hub privacy interfaces (STUB).
    """

    def run_2_11_2(
        self,
        hub_url: str | None = None,
        external_connections: list | None = None,
    ) -> dict:
        """
        Run privacy interfaces check (stub).

        Args:
            hub_url:              Base URL of the hub management interface (if any).
            external_connections: Telemetry connections from 2.5.4 checker,
                                  used to note what data is transmitted.
        """
        step_begin()
        evidence = [
            "Automated privacy interface testing not implemented — manual testing required",
            f"Hub URL: {hub_url or 'not provided'}",
        ]

        if external_connections:
            evidence.append(
                f"External connections detected by telemetry check: "
                f"{len(external_connections)} connection(s) — "
                "verify user can view and delete associated data"
            )

        return {
            "test_id": "2.11.2",
            "section": "2.11",
            "section_label": "Hub / Smart Home Gateway",
            "title": "Smart Home Hub: Privacy Interfaces",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Provide a user-accessible interface (app or portal) to view collected data",
                "Implement a delete-my-data function that removes stored sensor data",
                "Honour deletion requests within 30 days (align with applicable data protection law)",
                "Collect only data necessary for the hub's core functionality (data minimisation)",
                "Publish a clear privacy notice describing what data is collected and why",
            ],
            "reference": "CCC SP-151-5 §2.11.2",
            "checked_at": datetime.now().isoformat(),
        }
