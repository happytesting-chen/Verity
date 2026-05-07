from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_8_3(AuditCheck):
    check_id = "5.8-3"
    title = "Clear-text data transmission justification"
    description = (
        "All external sensing capabilities of the device shall be documented in an "
        "accessible way that is clear and transparent for the user."
    )
    category = "Provisions"
    cls_level = 2
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.8-3"]

    input_specs = [
        InputSpec(
            name="questionnaire",
            kind=InputKind.CONTEXT,
            description=("Developer-declaration questionnaire must be completed"),
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        questionnaire: Questionnaire = inputs["questionnaire"]

        has_cleartext = questionnaire.get("transmits_cleartext_data", None)
        justification = questionnaire.get("cleartext_justification", "")

        if has_cleartext is False:
            outcome.add_evidence(
                "has_cleartext", "No clear-text personal data transmission declared"
            )
            outcome.result = CheckResult.PASS
        elif has_cleartext is True:
            if justification:
                outcome.add_evidence(
                    "has_cleartext",
                    f"Clear-text transmission justification provided: {justification}",
                )
                outcome.result = CheckResult.PARTIAL
            else:
                outcome.add_issue(
                    "Clear-text personal data transmission declared but no justification provided"
                )
                outcome.result = CheckResult.FAIL
        else:
            outcome.add_issue("Clear-text data transmission status not declared")
            outcome.result = CheckResult.MANUAL

        outcome.add_remediation(
            "Encrypt all personal data in transit (TLS 1.2+ minimum)"
        )
        outcome.add_remediation(
            "If clear-text is unavoidable, document the justification and risk mitigation"
        )

        outcome.add_test_step(
            f"Questionnaire: transmits_cleartext_data={has_cleartext}, justification='{justification}'",
            f"result={outcome.result}",
            outcome.result,
        )

        return outcome
