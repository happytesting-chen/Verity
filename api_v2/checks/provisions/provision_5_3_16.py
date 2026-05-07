from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_3_16(AuditCheck):
    check_id = "5.3-16"
    title = "Model designation as recognisable element"
    description = (
        "The model designation of the consumer IoT device shall be clearly recognisable, "
        "either by labelling on the device or via a physical interface."
    )
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.3-16"]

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

        has_model = questionnaire.get("has_model_designation", None)
        model_location = questionnaire.get("model_designation_location", "")

        if has_model is True:
            outcome.add_evidence(
                "has_model",
                f"Model designation present: {model_location or 'confirmed'}",
            )
            outcome.result = CheckResult.PASS
        elif has_model is False:
            outcome.add_issue("No clearly identifiable model designation on the device")
            outcome.result = CheckResult.FAIL
        else:
            outcome.add_issue("Model designation not declared — verify physically")
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: has_model_designation={has_model}, location='{model_location}'",
            f"result={outcome.result}",
            outcome.result,
        )

        outcome.add_remediation(
            "Ensure the device has a clearly identifiable model designation (label, UI, or firmware version string)"
        )

        return outcome
