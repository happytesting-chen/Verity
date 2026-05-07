from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_3_8(AuditCheck):
    check_id = "5.3-8"
    title = "Device checks update support period after init"
    description = "Secure updates shall be timely."
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.3-8"]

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

        checks_support = questionnaire.get("checks_update_support_period", None)
        notifies_user = questionnaire.get("notifies_end_of_support", None)

        if checks_support is True:
            outcome.add_evidence(
                "checks_support",
                "Device checks for update support period after initialisation",
            )
        elif checks_support is False:
            outcome.add_issue("Device does not check update support period")
        else:
            outcome.add_issue("Update support period check not declared")

        if notifies_user is True:
            outcome.add_evidence(
                "notifies_user"
                "Device notifies user when support period ends or changes"
            )
        elif notifies_user is False:
            outcome.add_issue("No user notification when support period ends")

        outcome.result = (
            CheckResult.FAIL
            if (checks_support is False)
            else (
                CheckResult.PASS
                if (checks_support and notifies_user)
                else CheckResult.MANUAL
            )
        )

        outcome.add_test_step(
            f"Questionnaire: checks_update_support_period={checks_support}, notifies_end_of_support={notifies_user}",
            f"result={outcome.result}",
            outcome.result,
        )

        outcome.add_remediation(
            "Device should query support status after network initialisation"
        )
        outcome.add_remediation(
            "Notify user clearly when the defined support period ends or changes"
        )

        return outcome
