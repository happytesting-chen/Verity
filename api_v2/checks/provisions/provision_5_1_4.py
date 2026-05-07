from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_1_4(AuditCheck):
    check_id = "5.1-4"
    title = "Mechanism for user to change authentication value"
    description = (
        "When a user can authenticate against a device, the device shall provide to the "
        "user or an administrator a simple mechanism to change the authentication value "
        "used."
    )
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.1-4"]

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

        has_change_mechanism = questionnaire.get("has_password_change_mechanism", None)
        change_method = questionnaire.get("password_change_method", "")

        if has_change_mechanism is True:
            outcome.add_evidence(
                "has_change_mechanism",
                f"Password change mechanism declared: {change_method or 'yes'}",
            )
            outcome.result = CheckResult.PASS
        elif has_change_mechanism is False:
            outcome.add_issue(
                "Device does not provide a mechanism for users to change authentication values"
            )
            outcome.result = CheckResult.FAIL
        else:
            outcome.add_issue(
                "Password change mechanism not declared — manual verification required"
            )
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: has_password_change_mechanism={has_change_mechanism}",
            f"result={outcome.result}",
            outcome.result,
        )

        outcome.add_remediation(
            "Provide a simple mechanism (e.g. web UI, app, CLI) for users to change passwords/credentials"
        )
        outcome.add_remediation(
            "Mechanism must be accessible without specialised tools"
        )

        return outcome
