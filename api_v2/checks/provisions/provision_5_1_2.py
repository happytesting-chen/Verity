from __future__ import annotations

import re
import math
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire

from .constants import SEQUENTIAL_PASSWORD_PATTERNS, STRONG_PRNG_KEYWORDS
from .helpers import estimate_charset, search_strings, string_to_list


class Provision_5_1_2(AuditCheck):
    check_id = "5.1-2"
    title = "Password generation randomness / resistance to automated attacks"
    description = (
        "Where pre-installed unique per device passwords are used, these shall be "
        "generated with a mechanism that reduces the risk of automated attacks against "
        "a class or type of device."
    )
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.1-2"]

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

        generation_method = questionnaire.get("password_generation_method", "").lower()
        generation_location = questionnaire.get(
            "password_generation_location", ""
        ).lower()
        force_change_on_init = questionnaire.get("force_password_change_on_init", None)
        sample_passwords: list[str] = string_to_list(
            questionnaire.get("sample_passwords", "")
        )

        # If device forces user to set password, this provision is N/A
        if force_change_on_init:
            outcome.add_evidence(
                "force_change_on_init",
                "Device forces user to define password on initialisation — provision not applicable",
            )
            outcome.add_test_step(
                "Questionnaire: force_password_change_on_init",
                "True — provision N/A",
                "PASS",
            )
            outcome.result = CheckResult.PASS
            return outcome

        # Check generation method
        if not generation_method:
            outcome.add_issue("Password generation method not declared by developer")
        else:
            strong_prng_found = any(
                kw in generation_method for kw in STRONG_PRNG_KEYWORDS
            )
            if strong_prng_found:
                outcome.add_evidence(
                    "generation_method", f"Strong PRNG declared: '{generation_method}'"
                )
            else:
                outcome.add_issue(
                    f"Password generation method '{generation_method}' does not appear to use a cryptographically secure PRNG"
                )

        # Check generation location
        if generation_location:
            if any(
                kw in generation_location
                for kw in ["factory", "manufacturing", "provisioning", "boot"]
            ):
                outcome.add_evidence(
                    "generation_location",
                    f"Password generation location: '{generation_location}'",
                )
            else:
                outcome.add_evidence(
                    "generation_location",
                    f"Password generation location declared: '{generation_location}'",
                )

        # ── Sample password analysis ──
        if not sample_passwords:
            outcome.add_issue(
                "10 sample pre-loaded passwords not provided — cannot assess randomness"
            )
        else:
            if len(sample_passwords) < 10:
                outcome.add_issue(
                    f"Only {len(sample_passwords)} sample passwords provided — at least 10 samples required"
                )

            # Check each sample for weak patterns
            weak_samples = []
            for pw in sample_passwords:
                for pattern, label in SEQUENTIAL_PASSWORD_PATTERNS:
                    if re.search(pattern, pw, re.IGNORECASE):
                        weak_samples.append(f"'{pw[:4]}***': {label}")
                        break

            if weak_samples:
                outcome.add_issue(
                    f"Weak password patterns detected in samples: {'; '.join(weak_samples)}"
                )
            elif sample_passwords:
                outcome.add_evidence(
                    "no obvious sequential patterns",
                    f"Reviewed {len(sample_passwords)} sample passwords — no obvious sequential patterns",
                )

            # Check for relatability to known public info (MAC, serial patterns)
            public_info_refs = self._string_to_list(
                questionnaire.get("public_info_references", "")
            )  # e.g. ["MAC", "serial_number"]
            for pw in sample_passwords:
                for ref in public_info_refs:
                    if str(ref).lower() in pw.lower():
                        outcome.add_issue(
                            f"Sample password appears related to public info ({ref}): '{pw[:6]}***'"
                        )

            # Entropy estimation
            if sample_passwords:
                avg_len = sum(len(p) for p in sample_passwords) / len(sample_passwords)
                charset = estimate_charset(sample_passwords)
                entropy_bits = avg_len * math.log2(charset) if charset > 1 else 0
                if entropy_bits >= 40:
                    outcome.add_evidence(
                        "password entropy",
                        f"Estimated password entropy: {entropy_bits:.1f} bits (charset≈{charset}, avg_len≈{avg_len:.1f}) ✓",
                    )
                else:
                    outcome.add_issue(
                        f"Low estimated entropy: {entropy_bits:.1f} bits — passwords may be too predictable"
                    )

        # ── Firmware string checks ──
        if fw_strings:
            sequential_found = search_strings(
                fw_strings, [p for p, _, in SEQUENTIAL_PASSWORD_PATTERNS]
            )
            if sequential_found:
                outcome.add_issue(
                    f"Firmware contains potential sequential password patterns: {sequential_found}"
                )
            else:
                outcome.add_evidence(
                    "sequential_password",
                    "No obvious sequential password patterns found in firmware strings",
                )

        outcome.add_remediation(
            "Use a cryptographically secure PRNG (e.g., /dev/urandom, hardware RNG) for all pre-loaded passwords"
        )
        outcome.add_remediation(
            "Ensure passwords are not derived from publicly available info (MAC, serial, SSID)"
        )
        outcome.add_remediation(
            "Avoid sequential counters (password1, password2) or common base words"
        )
        outcome.add_remediation(
            "Provide 10 sample passwords demonstrating randomness to assessor"
        )
        outcome.add_remediation(
            "Minimum entropy: 40 bits (e.g., 8 chars from charset of 94 = ~52 bits)"
        )

        if len(outcome.issues) > 0:
            outcome.result = CheckResult.FAIL
        elif len(outcome.evidence) > 0:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        if not generation_method and not sample_passwords and not fw_strings:
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Password randomness analysis — gen_method='{generation_method or 'not provided'}', samples={len(sample_passwords)}",
            f"result={outcome.result}; issues={len(outcome.issues)}",
            outcome.result,
        )

        return outcome
