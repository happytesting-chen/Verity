"""
checks.iam.iam_001_password_policy
===================================================
IAM-001  ·  Password policy meets minimum requirements.

Input    : tool output — password policy query result
Depends  : (none)
Result   : PASS | FAIL
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


#class ContextTestCheck(AuditCheck):
class ContextTestCheck():
    check_id = "TEST-001"
    title = "Test if context value is accessible"
    description = "N.A."
    category = "TEST"
    cls_level = 1
    severity = Severity.CRITICAL
    references = [
        "CLS(IoT) CCC SP-151-4 v1.2 (2025)",
        "CLS(IoT) CCC SP-151-5 v1.1 (2021)",
    ]

    input_specs = [
        InputSpec(
            name="target",
            kind=InputKind.CONTEXT,
            description=("Test if target is supplied and accessible"),
        ),
        InputSpec(
            name="firmware_bin_file_id",
            kind=InputKind.CONTEXT,
            description=("Test if firmware_bin_file_id is supplied and accessible"),
        ),
        InputSpec(
            name="does_not_exist",
            kind=InputKind.CONTEXT,
            description=("Test optional does_not_exist field"),
            required=False,  # OPTIONAL
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        target = inputs["target"]
        firmware_bin_file_id = inputs["firmware_bin_file_id"]
        does_not_exist = inputs.get("does_not_exist", "DOES NOT EXIST")

        if target:
            outcome.add_evidence("target_snapshot", target, source="TEST-001")
            outcome.add_evidence(
                "firmware_bin_file_id_snapshot",
                firmware_bin_file_id,
                source=self.check_id,
            )
            outcome.add_evidence(
                "does_not_exist_snapshot", does_not_exist, source=self.check_id
            )
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.FAIL

        return outcome
