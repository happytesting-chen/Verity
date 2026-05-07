from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire

from .constants import (
    ANTI_ROLLBACK_KEYWORDS,
    SIGNATURE_VERIFY_KEYWORDS,
    STRONG_SIGNATURE_KEYWORDS,
)


class Provision_5_3_2(AuditCheck):
    check_id = "5.3-2"
    title = "Anti-rollback and modified-firmware rejection"
    description = (
        "When the device is not a constrained device, it shall have an update mechanism "
        "for the secure installation of updates."
    )
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.3-2"]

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

        has_anti_rollback = questionnaire.get("has_anti_rollback", None)
        rollback_mechanism = questionnaire.get("rollback_mechanism", "").lower()
        rejects_modified_fw = questionnaire.get("rejects_modified_firmware", None)
        integrity_check_type = questionnaire.get("firmware_integrity_check", "").lower()
        manual_update_tested = questionnaire.get("manual_update_rejection_tested", None)

        # Anti-rollback
        if has_anti_rollback is True:
            outcome.add_evidence(
                "has_anti_rollback",
                "Developer declares anti-rollback protection is implemented",
            )
            if rollback_mechanism:
                known_mechanisms = ANTI_ROLLBACK_KEYWORDS
                if any(kw in rollback_mechanism for kw in known_mechanisms):
                    outcome.add_evidence(
                        "rollback_mechanism",
                        f"Rollback mechanism declared: '{rollback_mechanism}' — recognised pattern",
                    )
                else:
                    outcome.add_evidence(
                        "rollback_mechanism",
                        f"Rollback mechanism declared: '{rollback_mechanism}' — manual verification needed",
                    )
            else:
                outcome.add_issue(
                    "Anti-rollback declared but specific mechanism not described"
                )
        elif has_anti_rollback is False:
            outcome.add_issue(
                "Developer declares NO anti-rollback protection — violates CCC SP-151-4 §5.3-2"
            )
        else:
            outcome.add_issue("Anti-rollback capability not declared")

        # Modified firmware rejection
        if rejects_modified_fw is True:
            outcome.add_evidence(
                "rejects_modified_fw",
                "Developer declares modified firmware is rejected",
            )
            if integrity_check_type:
                if any(
                    kw in integrity_check_type
                    for kw in SIGNATURE_VERIFY_KEYWORDS + STRONG_SIGNATURE_KEYWORDS
                ):
                    outcome.add_evidence(
                        "integrity_check_type",
                        f"Integrity check method: '{integrity_check_type}'",
                    )
                else:
                    outcome.add_issue(
                        f"Integrity check method '{integrity_check_type}' is not a recognised strong mechanism"
                    )
            else:
                outcome.add_issue("Firmware integrity check method not specified")
        elif rejects_modified_fw is False:
            outcome.add_issue(
                "Developer declares modified firmware is NOT rejected — critical violation of §5.3-2"
            )
        else:
            outcome.add_issue("Modified firmware rejection not declared")

        # Manual update test evidence
        if manual_update_tested is True:
            outcome.add_evidence(
                "manual_update_tested",
                "Manual update rejection test performed (older + modified firmware)",
            )
        elif manual_update_tested is False:
            outcome.add_issue(
                "Manual update rejection not tested — required evidence for §5.3-2"
            )

        # Firmware string analysis
        if fw_strings:
            rollback_found = [
                s
                for s in fw_strings
                if any(kw in s.lower() for kw in ANTI_ROLLBACK_KEYWORDS)
            ]
            if rollback_found:
                outcome.add_evidence(
                    "rollback_found",
                    f"Firmware strings contain anti-rollback references: {rollback_found}",
                )
            sig_found = [
                s
                for s in fw_strings
                if any(kw in s.lower() for kw in SIGNATURE_VERIFY_KEYWORDS)
            ]
            if sig_found:
                outcome.add_evidence(
                    f"Firmware strings contain signature verification references: {sig_found}"
                )

        if len(outcome.issues) > 0:
            outcome.result = CheckResult.FAIL
        elif len(outcome.evidence) > 0:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: has_anti_rollback={has_anti_rollback}, rejects_modified_firmware={rejects_modified_fw}",
            f"result={outcome.result}; issues={len(outcome.issues)}",
            outcome.result,
        )

        outcome.add_remediation(
            "Implement monotonic version counter (e.g., eFuse/OTP) to prevent rollback"
        )
        outcome.add_remediation(
            "Reject firmware images with version number lower than current"
        )
        outcome.add_remediation(
            "Verify firmware digital signature before installation — reject if invalid"
        )
        outcome.add_remediation(
            "Test: attempt to flash older firmware version and confirm rejection"
        )
        outcome.add_remediation(
            "Test: modify firmware binary and confirm installation is rejected"
        )

        return outcome
