from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire

from .constants import STRONG_PRNG_KEYWORDS
from .helpers import string_to_list


class Provision_5_4_4(AuditCheck):
    check_id = "5.4-4"
    title = "Critical security parameters unique per device, resist automation"
    description = (
        "Any critical security parameters used for integrity and authenticity checks of "
        "software updates and for protection of communication with associated services in "
        "device software shall be unique per device and shall be produced with a "
        "mechanism that reduces the risk of automated attacks against classes of devices."
    )
    category = "Provisions"
    cls_level = 2
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.4-4", "NIST SP 800-131A"]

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

        unique_per_device = questionnaire.get("critical_params_unique_per_device", None)
        generation_method = questionnaire.get(
            "critical_params_generation_method", ""
        ).lower()
        uses_shared_key = questionnaire.get("uses_shared_class_key", None)
        sample_key_hashes = string_to_list(
            questionnaire.get("sample_key_hashes", "")
        )  # hashes of keys from different units

        # Uniqueness declaration
        if unique_per_device is True:
            outcome.add_evidence(
                "unique_per_device",
                "Developer declares critical security parameters are unique per device",
            )
        elif unique_per_device is False:
            outcome.add_issue(
                "Developer declares critical parameters are NOT unique per device — violates §5.4-4"
            )
        else:
            outcome.add_issue(
                "Uniqueness of critical security parameters per device not declared"
            )

        # Shared class key check
        if uses_shared_key is True:
            outcome.add_issue(
                "Device uses a shared class-level key — all devices of the same model share a key, enabling class-level attacks"
            )
        elif uses_shared_key is False:
            outcome.add_evidence(
                "uses_shared_key",
                "Developer confirms no shared class-level keys are used",
            )

        # Generation method
        if not generation_method:
            outcome.add_issue(
                "Generation method for critical security parameters not declared"
            )
        else:
            if any(
                kw in generation_method
                for kw in STRONG_PRNG_KEYWORDS
                + ["hsm", "hardware", "provisioning service", "pki"]
            ):
                outcome.add_evidence(
                    "generation_method",
                    f"Strong generation method declared: '{generation_method}'",
                )
            else:
                outcome.add_issue(
                    f"Generation method '{generation_method}' does not clearly use a secure mechanism"
                )

        # Sample key hash analysis (verify uniqueness across samples)
        if sample_key_hashes and len(sample_key_hashes) >= 2:
            unique_hashes = len(set(sample_key_hashes))
            if unique_hashes == len(sample_key_hashes):
                outcome.add_evidence(
                    "sample_key_hashes",
                    f"All {len(sample_key_hashes)} sample key hashes are unique across devices",
                )
            else:
                outcome.add_issue(
                    f"Duplicate key hashes found across {len(sample_key_hashes)} samples — keys may not be unique per device"
                )
        elif sample_key_hashes:
            outcome.add_evidence(
                "sample_key_hashes",
                "Sample key hash provided — provide hashes from multiple devices to demonstrate uniqueness",
            )
        else:
            outcome.add_issue(
                "No sample key hashes provided — cannot verify per-device uniqueness"
            )

        # Firmware string check
        if fw_strings:
            provisioning_keywords = [
                r"(?i)provisioning",
                r"(?i)device_key",
                r"(?i)per.device",
                r"(?i)unique_key",
                r"(?i)pki",
            ]
            found = self._search_strings(fw_strings, provisioning_keywords)
            if found:
                outcome.add_evidence(
                    "fw_strings",
                    f"Firmware references per-device key provisioning: {found}",
                )

        outcome.add_remediation(
            "Generate a unique key pair per device during manufacturing"
        )
        outcome.add_remediation(
            "Use a PKI infrastructure or secure provisioning service (e.g., AWS IoT, Azure DPS)"
        )
        outcome.add_remediation(
            "Store per-device private keys in hardware-protected storage (TPM, SE, HSM)"
        )
        outcome.add_remediation(
            "Never use shared class/group keys for firmware signing or communication"
        )
        outcome.add_remediation(
            "Provide key hashes from 5+ different device units to demonstrate uniqueness"
        )
        outcome.add_remediation(
            "Use CSPRNG seeded from hardware entropy source for key generation"
        )

        if len(outcome.issues) > 0:
            outcome.result = CheckResult.FAIL
        elif len(outcome.evidence) > 0:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: unique_per_device={unique_per_device}, uses_shared_key={uses_shared_key}, sample_hashes={len(sample_key_hashes)}",
            f"result={outcome.result}; issues={len(outcome.issues)}",
            outcome.result,
        )

        return outcome
