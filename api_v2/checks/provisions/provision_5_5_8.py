from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_5_8(AuditCheck):
    check_id = "5.5-8"
    title = "Secure management of security parameters over lifecycle"
    description = (
        "The manufacturer shall follow secure management processes for critical security "
        "parameters that relate to the device."
    )
    category = "Provisions"
    cls_level = 2
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.5-8"]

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

        secure_mgmt = questionnaire.get("secure_parameter_management", None)
        mgmt_method = questionnaire.get("parameter_management_method", "")

        if secure_mgmt is True:
            outcome.add_evidence(
                "secure_mgmt",
                f"Secure parameter management declared: {mgmt_method or 'yes'}",
            )
            outcome.result = CheckResult.PASS
        elif secure_mgmt is False:
            outcome.add_issue(
                "Security parameters are not securely managed over the device lifecycle"
            )
            outcome.result = CheckResult.FAIL
        else:
            outcome.add_issue("Secure parameter lifecycle management not declared")
            outcome.result = CheckResult.MANUAL

        outcome.add_remediation(
            "Implement secure provisioning, rotation, and revocation of security parameters"
        )
        outcome.add_remediation(
            "Ensure parameters are protected during manufacture, deployment, and decommission"
        )

        outcome.add_test_step(
            f"Questionnaire: secure_parameter_management={secure_mgmt}, method='{mgmt_method}'",
            f"result={outcome.result}",
            outcome.result,
        )

        return outcome
