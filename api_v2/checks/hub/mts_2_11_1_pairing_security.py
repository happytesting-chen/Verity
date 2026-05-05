"""
checks.hub.mts_2_11_1_pairing_security
==================================================
MTS-2-11-1  ·  Smart Home Hub: Device Pairing Security (STUB)

Input  : CONTEXT — hub_url (optional), hub_ip (optional)
Result : MANUAL (automated testing not implemented)
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


class PairingSecurityCheck(AuditCheck):
    check_id = "MTS-2-11-1"
    title = "Smart Home Hub: Device Pairing Security"
    description = (
        "Verify that the smart home hub enforces secure device pairing: "
        "authenticated pairing, unauthenticated devices cannot be added, "
        "time-limited single-use sessions, and explicit user approval. "
        "Automated testing is not yet implemented."
    )
    section = "2.11"
    section_label = "Hub / Smart Home Gateway"
    category = "Hub"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.11.1"]

    input_specs = [
        InputSpec(
            name="hub_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the hub management interface",
            required=False,
        ),
        InputSpec(
            name="hub_ip",
            kind=InputKind.CONTEXT,
            description="IP address of the smart home hub",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        hub_url = inputs.get("hub_url")
        hub_ip = inputs.get("hub_ip")

        outcome.add_evidence(
            "status",
            "Automated pairing security testing not implemented — manual testing required",
            source=self.check_id,
        )
        outcome.add_evidence(
            "hub",
            f"Hub: {hub_url or hub_ip or 'not provided'}",
            source=self.check_id,
        )
        for rem in [
            "Require user-initiated pairing (physical button press or app approval)",
            "Use time-limited, single-use pairing tokens — invalidate after one successful pair",
            "Reject devices that have not completed authenticated pairing",
            "Log all pairing attempts with timestamp, device ID, and outcome",
            "Implement proximity checks (RSSI threshold) for initial pairing where possible",
        ]:
            outcome.add_remediation(rem)
        outcome.result = CheckResult.MANUAL
        return outcome
