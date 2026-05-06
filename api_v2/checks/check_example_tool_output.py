"""
checks.iam.iam_002_mfa_enrollment
==================================================
IAM-002  ·  MFA enrolled for all privileged accounts.

Input    : tool output — list of privileged accounts with MFA status
Depends  : IAM-001 (optional — annotates outcome if base policy also failed)
Result   : PASS | FAIL
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


#class ToolOutputTestCheck(AuditCheck):
class ToolOutputTestCheck():
    check_id = "TEST-003"
    title = "Test if network scanning result is accessible"
    description = "N.A."
    category = "TEST"
    cls_level = 3
    severity = Severity.CRITICAL
    references = [
        "CLS(IoT) CCC SP-151-4 v1.2 (2025)",
        "CLS(IoT) CCC SP-151-5 v1.1 (2021)",
    ]

    input_specs = [
        InputSpec(
            name="scan",
            kind=InputKind.TOOL_OUTPUT,
            description="Network scan results",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        scan: dict[str, Any] = inputs["scan"]

        if scan:
            outcome.result = CheckResult.PASS
            outcome.add_evidence("scan_keys", list(scan.keys()), source=self.check_id)
        else:
            outcome.result = CheckResult.FAIL

        return outcome
