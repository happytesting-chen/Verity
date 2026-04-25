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
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec


class MFAEnrollmentCheck(AuditCheck):
    """
    Ensure every account with elevated privileges has MFA configured.

    Optionally cross-references the IAM-001 outcome: if the base password
    policy already failed, that fact is surfaced in the notes so an auditor
    can see the full IAM posture at a glance.
    """

    check_id = "IAM-002"
    title = "MFA enrolled for all privileged accounts"
    description = "Ensures every account with elevated privileges has MFA configured."
    category = "IAM"
    severity = "critical"
    references = ["CIS Control 6.3"]

    input_specs = [
        InputSpec(
            name="privileged_accounts",
            kind=InputKind.TOOL_OUTPUT,
            description="List of dicts: {username: str, mfa_enrolled: bool}.",
        ),
        InputSpec(
            name="password_policy_outcome",
            kind=InputKind.DEPENDENCY,
            description=(
                "Outcome of IAM-001.  Used only to annotate notes when the base "
                "policy also fails; this check still runs if IAM-001 was skipped."
            ),
            dependency_check_id="IAM-001",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)

        # Surface upstream policy failure as a contextual annotation
        upstream: CheckOutcome | None = inputs.get("password_policy_outcome")
        if upstream and upstream.result == CheckResult.FAIL:
            outcome.notes = "NOTE: Password policy (IAM-001) also failed."

        accounts = inputs["privileged_accounts"]
        without_mfa = [a["username"] for a in accounts if not a.get("mfa_enrolled")]
        outcome.add_evidence("privileged_accounts", accounts, source="iam-tool")

        if without_mfa:
            outcome.result = CheckResult.FAIL
            outcome.add_evidence("accounts_without_mfa", without_mfa, source="iam-tool")
        else:
            outcome.result = CheckResult.PASS

        return outcome
