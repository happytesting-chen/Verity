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
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec


class PasswordPolicyCheck(AuditCheck):
    """
    Verify the system password policy satisfies minimum security requirements:

    * ``min_length``   ≥ 12
    * ``complexity``   enforced
    * ``max_age_days`` ≤ 90
    """

    check_id = "IAM-001"
    title = "Password policy meets minimum requirements"
    description = (
        "Checks that the enforced password policy requires a minimum length of 12, "
        "complexity rules, and a maximum age of 90 days."
    )
    category = "IAM"
    severity = "high"
    references = ["CIS Control 5.2", "NIST SP 800-63B"]

    input_specs = [
        InputSpec(
            name="password_policy",
            kind=InputKind.TOOL_OUTPUT,
            description=(
                "Dict with keys: min_length (int), complexity (bool), "
                "max_age_days (int)."
            ),
        )
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        policy = inputs["password_policy"]
        issues: list[str] = []

        if policy.get("min_length", 0) < 12:
            issues.append(f"min_length={policy['min_length']} (required ≥ 12)")
        if not policy.get("complexity", False):
            issues.append("complexity not enforced")
        if policy.get("max_age_days", 999) > 90:
            issues.append(f"max_age_days={policy['max_age_days']} (required ≤ 90)")

        outcome.add_evidence("password_policy_snapshot", policy, source="iam-tool")

        if issues:
            outcome.result = CheckResult.FAIL
            outcome.add_evidence("policy_violations", issues, source="iam-tool")
            outcome.notes = "; ".join(issues)
        else:
            outcome.result = CheckResult.PASS

        return outcome
