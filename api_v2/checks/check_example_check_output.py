from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


#class SampleCheck(AuditCheck):
class SampleCheck():
    check_id = "TEST-004"
    title = "Test if check outcome is accessible"
    description = "N.A."
    category = "TEST"
    cls_level = 4
    severity = Severity.CRITICAL
    references = [
        "CLS(IoT) CCC SP-151-4 v1.2 (2025)",
        "CLS(IoT) CCC SP-151-5 v1.1 (2021)",
    ]

    input_specs = [
        InputSpec(
            name="test_001_outcome",
            kind=InputKind.DEPENDENCY,
            description=("Snapshots of context"),
            dependency_check_id="TEST-001",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        test_001_outcome: CheckOutcome = inputs["test_001_outcome"]

        outcome.result = CheckResult.FAIL
        if test_001_outcome:
            evidences = test_001_outcome.evidence
            if evidences:
                outcome.add_evidence(
                    "test_001_evidence_snapshot", evidences, source=self.check_id
                )
                outcome.result = CheckResult.PASS

        return outcome
