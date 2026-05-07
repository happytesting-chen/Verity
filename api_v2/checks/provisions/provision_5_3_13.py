from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_3_13(AuditCheck):
    check_id = "5.3-13"
    title = "Published end-of-life / support period"
    description = (
        "The manufacturer shall publish, in an accessible way that is clear and transparent "
        "to the user, the defined support period."
    )
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.3-13"]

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

        published = questionnaire.get("support_period_published", None)
        support_url = questionnaire.get("support_period_url", "")

        if published is True:
            outcome.add_evidence(
                "support_period_published", "Support period is published"
            )
            if support_url:
                outcome.add_evidence(
                    "support_url", f"Support period URL: {support_url}"
                )
            outcome.result = CheckResult.PASS
        elif published is False:
            outcome.add_issue("Support / end-of-life period not publicly published")
            outcome.result = CheckResult.FAIL
        else:
            outcome.add_issue("Support period publication status not declared")
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: support_period_published={published}, url='{support_url}'",
            f"result={outcome.result}",
            outcome.result,
        )

        outcome.add_remediation(
            "Publish the defined support period on the product page, packaging, or support site"
        )
        outcome.add_remediation(
            "Include minimum duration of security updates and end-of-life date"
        )

        return outcome
