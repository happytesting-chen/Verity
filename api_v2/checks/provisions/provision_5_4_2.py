from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire

from .constants import TAMPER_RESISTANT_KEYWORDS
from .helpers import search_strings, string_to_list


class Provision_5_4_2(AuditCheck):
    check_id = "5.4-2"
    title = "Hard-coded unique per-device identifiers resist tampering"
    description = (
        "Where a hard-coded unique per device identity is used in a device for security "
        "purposes, it shall be implemented in such a way that it resists tampering by means "
        "such as physical, electrical or software."
    )
    category = "Provisions"
    cls_level = 2
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.4-2"]

    input_specs = [
        InputSpec(
            name="questionnaire",
            kind=InputKind.CONTEXT,
            description=("Developer-declaration questionnaire must be completed"),
        ),
        InputSpec(
            name="fw_strings",
            kind=InputKind.TOOL_OUTPUT,
            description="Extracted firmware strings",
            required=False,  # Optional
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        questionnaire: Questionnaire = inputs["questionnaire"]
        fw_strings = inputs.get("fw_strings", None)

        has_hardcoded_ids = questionnaire.get(
            "has_hardcoded_unique_per_device_ids", None
        )
        id_types = string_to_list(questionnaire.get("hardcoded_id_types", ""))
        tamper_mechanism = questionnaire.get(
            "hardcoded_id_tamper_mechanism", ""
        ).lower()

        if has_hardcoded_ids is False:
            outcome.add_evidence(
                "has_hardcoded_ids",
                "Developer declares no hard-coded unique per-device identifiers are used — provision not applicable",
            )
            outcome.add_test_step(
                "Questionnaire: has_hardcoded_unique_per_device_ids",
                "False — provision N/A",
                "PASS",
            )
            outcome.result = CheckResult.PASS
            return outcome

        if has_hardcoded_ids is True:
            outcome.add_evidence(
                "has_hardcoded_ids",
                f"Developer declares hard-coded unique per-device identifiers are used: {id_types or 'types not specified'}",
            )
            if not tamper_mechanism:
                outcome.add_issue(
                    "Tamper-resistance mechanism for hard-coded identifiers not described"
                )
            else:
                if any(kw in tamper_mechanism for kw in TAMPER_RESISTANT_KEYWORDS):
                    outcome.add_evidence(
                        "tamper_mechanism",
                        f"Tamper-resistance mechanism: '{tamper_mechanism}' — recognised secure implementation",
                    )
                else:
                    outcome.add_issue(
                        f"Tamper-resistance mechanism '{tamper_mechanism}' not recognised — manual hardware review required"
                    )
        else:
            outcome.add_issue(
                "Developer has not declared whether hard-coded unique per-device identifiers exist"
            )

        # Firmware string search for ID-related patterns
        if fw_strings:
            id_patterns = [
                r"(?i)efuse",
                r"(?i)otp_?read",
                r"(?i)rom_?id",
                r"(?i)device_?uid",
                r"(?i)chip_?id",
            ]
            found = search_strings(fw_strings, id_patterns)
            if found:
                outcome.add_evidence(
                    "fw_strings",
                    f"Firmware references tamper-resistant ID storage: {found}",
                )

        outcome.add_remediation(
            "Store hard-coded unique identifiers in ROM or OTP/eFuse (one-time programmable hardware)"
        )
        outcome.add_remediation(
            "Do not store unique identifiers in writable flash memory"
        )
        outcome.add_remediation(
            "Use a secure element (e.g., ATECC608, SE050) for unique identity storage"
        )
        outcome.add_remediation(
            "Burn device unique ID during manufacturing using hardware programming tools"
        )
        outcome.add_remediation(
            "Provide evidence of storage mechanism (datasheet, manufacturing process doc)"
        )

        if len(outcome.issues) > 0:
            outcome.result = CheckResult.FAIL
        elif len(outcome.evidence) > 0:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: has_hardcoded_ids={has_hardcoded_ids}, tamper_mechanism='{tamper_mechanism}'",
            f"result={outcome.result}; issues={len(outcome.issues)}",
            outcome.result,
        )

        return outcome
