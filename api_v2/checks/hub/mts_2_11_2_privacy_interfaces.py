"""
checks.hub.mts_2_11_2_privacy_interfaces
==================================================
MTS-2-11-2  ·  Smart Home Hub: Privacy Interfaces (STUB)

Input  : CONTEXT — hub_url (optional), external_connections (optional)
Result : MANUAL (automated testing not implemented)
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


class PrivacyInterfacesCheck(AuditCheck):
    check_id = "MTS-2-11-2"
    title = "Smart Home Hub: Privacy Interfaces"
    description = (
        "To ensure that the device do not have privacy issues (e.g., interfaces such as camera, "
        "microphone, etc. do not suffer from vulnerabilities that would leak to a compromise of "
        "the user's privacy)."
    )
    section = "2.11"
    section_label = "Hub / Smart Home Gateway"
    category = "Smart Home Hubs"
    cls_level = 4
    severity = Severity.MEDIUM
    references = ["CCC SP-151-5 §2.11.2"]

    input_specs = [
        InputSpec(
            name="hub_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the hub management interface",
            required=False,
        ),
        InputSpec(
            name="external_connections",
            kind=InputKind.CONTEXT,
            description="External connections from MTS-2-5-4 telemetry check",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        hub_url = inputs.get("hub_url")
        external_connections = inputs.get("external_connections")

        outcome.add_evidence(
            "status",
            "Automated privacy interface testing not implemented — manual testing required",
            source=self.check_id,
        )
        outcome.add_evidence(
            "hub_url",
            f"Hub URL: {hub_url or 'not provided'}",
            source=self.check_id,
        )

        if external_connections:
            count = (
                len(external_connections)
                if isinstance(external_connections, list)
                else 0
            )
            outcome.add_evidence(
                "external_connections",
                f"External connections detected by telemetry check: {count} connection(s) — "
                "verify user can view and delete associated data",
                source=self.check_id,
            )

        for rem in [
            "Provide a user-accessible interface (app or portal) to view collected data",
            "Implement a delete-my-data function that removes stored sensor data",
            "Honour deletion requests within 30 days (align with applicable data protection law)",
            "Collect only data necessary for the hub's core functionality (data minimisation)",
            "Publish a clear privacy notice describing what data is collected and why",
        ]:
            outcome.add_remediation(rem)
        outcome.result = CheckResult.MANUAL
        return outcome
