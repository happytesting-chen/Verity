"""
checks.governance.gov_001_data_classification
=============================================================
GOV-001  ·  Data classification policy documented and approved.

Input    : (none — pure manual check)
Depends  : (none)
Result   : MANUAL (always)
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult
from core.models import CheckOutcome


class DataClassificationPolicyCheck(AuditCheck):
    """
    Verify that a data classification policy exists, is formally approved,
    and has been communicated to all staff.

    This check cannot be automated.  The runner will record it as MANUAL and
    populate ``notes`` with step-by-step instructions for the auditor.
    """

    check_id = "GOV-001"
    title = "Data classification policy documented and approved"
    description = (
        "Verifies that a data classification policy exists, is formally approved, "
        "and has been communicated to all staff."
    )
    category = "Governance"
    severity = "medium"
    references = ["ISO 27001 A.8.2", "NIST SP 800-60"]
    input_specs = []  # No automated input — always produces MANUAL

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        outcome.result = CheckResult.MANUAL
        outcome.notes = (
            "1. Retrieve the data classification policy document from the policy repository.\n"
            "2. Confirm it bears an approver signature dated within the last 12 months.\n"
            "3. Verify training records show all staff have acknowledged the policy."
        )
        return outcome
