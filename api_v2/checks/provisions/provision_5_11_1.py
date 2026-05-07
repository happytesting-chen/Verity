from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_11_1(AuditCheck):
    check_id = "5.11-1"
    title = "Telemetry data necessary and proportionate"
    description = (
        "The user shall be provided with functionality such that user data can be erased "
        "from the device in a simple manner."
    )
    category = "Provisions"
    cls_level = 2
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.11-1"]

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

        telemetry_declared = questionnaire.get("telemetry_data_declared", None)
        telemetry_justified = questionnaire.get("telemetry_justified", None)
        user_opt_out = questionnaire.get("telemetry_user_opt_out", None)

        if telemetry_declared is True:
            outcome.add_evidence(
                "telemetry_declared", "Telemetry data collection declared"
            )
            if telemetry_justified:
                outcome.add_evidence(
                    "telemetry_justified",
                    "Telemetry justified as necessary and proportionate",
                )
            else:
                outcome.add_issue(
                    "Telemetry collected but necessity/proportionality not justified"
                )
            if user_opt_out is True:
                outcome.add_evidence("user_opt_out", "User opt-out mechanism available")
            elif user_opt_out is False:
                outcome.add_issue("No user opt-out mechanism for telemetry")
        elif telemetry_declared is False:
            outcome.add_evidence("telemetry_declared", "No telemetry data collected")
        else:
            outcome.add_issue(
                "Telemetry data collection not declared — manual verification required"
            )

        has_issues = any(
            "not justified" in i or "No user opt-out" in i for i in outcome.issues
        )
        outcome.result = (
            CheckResult.FAIL
            if has_issues
            else (
                CheckResult.PASS
                if telemetry_declared is not None and not outcome.issues
                else CheckResult.MANUAL
            )
        )

        outcome.add_remediation(
            "Document all telemetry data collected and justify its necessity"
        )
        outcome.add_remediation(
            "Provide a user-accessible opt-out mechanism for non-essential telemetry"
        )
        outcome.add_remediation(
            "Ensure telemetry data is proportionate to the service provided"
        )

        outcome.add_test_step(
            f"Questionnaire: telemetry_declared={telemetry_declared}, justified={telemetry_justified}, user_opt_out={user_opt_out}",
            f"result={outcome.result}",
            outcome.result,
        )

        return outcome
