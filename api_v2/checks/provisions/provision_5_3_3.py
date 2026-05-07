from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_3_3(AuditCheck):
    check_id = "5.3-3"
    title = "Updates shall not modify user-configured preferences"
    description = "An update shall be simple for the user to apply."
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.3-3"]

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

        preserves_config = questionnaire.get("update_preserves_user_config", None)

        if preserves_config is True:
            outcome.add_evidence(
                "preserves_config",
                "Developer declares updates preserve user-configured preferences ✓",
            )
            outcome.result = CheckResult.PASS
        elif preserves_config is False:
            outcome.add_issue(
                "Updates may overwrite user-configured preferences without consent"
            )
            outcome.result = CheckResult.FAIL
        else:
            outcome.add_issue(
                "Not declared whether updates preserve user-configured preferences"
            )
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: update_preserves_user_config={preserves_config}",
            f"result={outcome.result}",
            outcome.result,
        )

        outcome.add_remediation(
            "Ensure firmware/software updates do not reset or overwrite user-configured preferences"
        )
        outcome.add_remediation(
            "If a reset is required, notify the user before applying the update"
        )

        return outcome
