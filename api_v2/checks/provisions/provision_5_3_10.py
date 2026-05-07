from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire

from .constants import (
    SIGNATURE_VERIFY_KEYWORDS,
    STRONG_SIGNATURE_KEYWORDS,
    WEAK_CRYPTOGRAPHIC_ALGORITHM,
)


class Provision_5_3_10(AuditCheck):
    check_id = "5.3-10"
    title = "Update authenticity / integrity via trust relationship (digital sig)"
    description = (
        "Where updates are delivered over a network interface, the device shall verify the "
        "authenticity and integrity of each update via a trust relationship."
    )
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.3-10", "NIST SP 800-131A"]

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

        trust_type = questionnaire.get("update_trust_relationship_type", "").lower()
        crypto_algo = questionnaire.get("update_crypto_algorithm", "").lower()
        hub_delegated = questionnaire.get("hub_verifies_update", None)
        manual_sig = questionnaire.get("manual_update_uses_digital_signature", None)

        # Trust relationship type
        if not trust_type:
            outcome.add_issue(
                "Trust relationship type for update verification not declared"
            )
        else:
            if any(kw in trust_type for kw in SIGNATURE_VERIFY_KEYWORDS):
                outcome.add_evidence(
                    "trust_type", f"Update trust relationship declared: '{trust_type}'"
                )
            elif "ssl pinning" in trust_type or "certificate pinning" in trust_type:
                outcome.add_evidence(
                    "trust_type",
                    f"SSL/certificate pinning declared for updates: '{trust_type}'",
                )
            else:
                outcome.add_evidence(
                    "trust_type",
                    f"Update trust type declared: '{trust_type}' — assessor should verify implementation",
                )

        # Cryptographic algorithm
        if not crypto_algo:
            outcome.add_issue(
                "Cryptographic algorithm for update verification not declared"
            )
        else:
            # Check against NIST SP 800-131A accepted algorithms
            if any(d in crypto_algo for d in WEAK_CRYPTOGRAPHIC_ALGORITHM):
                outcome.add_issue(
                    f"Deprecated/weak cryptographic algorithm declared: '{crypto_algo}' — violates NIST SP 800-131A"
                )
            elif any(kw in crypto_algo for kw in STRONG_SIGNATURE_KEYWORDS):
                outcome.add_evidence(
                    "crypto_algo",
                    f"Strong cryptographic algorithm: '{crypto_algo}' — NIST SP 800-131A compliant",
                )
            else:
                outcome.add_evidence(
                    "crypto_algo",
                    f"Cryptographic algorithm declared: '{crypto_algo}' — manual verification recommended",
                )

        # Hub-delegated verification
        if hub_delegated is True:
            outcome.add_evidence(
                "hub_delegated",
                "Hub declared responsible for verifying update authenticity/integrity",
            )
        elif hub_delegated is False:
            outcome.add_evidence(
                "hub_delegated",
                "Device directly verifies update authenticity (no hub delegation)",
            )

        # Manual update signature requirement
        if manual_sig is True:
            outcome.add_evidence(
                "manual_sig", "Manual updates verified via digital signature"
            )
        elif manual_sig is False:
            outcome.add_issue(
                "Manual updates do NOT use digital signature — required by §5.3-10"
            )

        # Firmware string analysis
        if fw_strings:
            sig_strings = [
                s
                for s in fw_strings
                if any(kw in s.lower() for kw in SIGNATURE_VERIFY_KEYWORDS)
            ]
            if sig_strings:
                outcome.add_evidence(
                    "sig_strings",
                    f"Firmware strings indicate update verification: {sig_strings}",
                )
            else:
                outcome.add_evidence(
                    "sig_strings",
                    "No explicit signature verification strings found in firmware — manual code review recommended",
                )

        if len(outcome.issues) > 0:
            outcome.result = CheckResult.FAIL
        elif len(outcome.evidence) > 0:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: update_trust_relationship_type='{trust_type}', algo='{crypto_algo}'",
            f"result={outcome.result}; issues={len(outcome.issues)}",
            outcome.result,
        )

        outcome.add_remediation(
            "Sign all firmware images with a strong digital signature (RSA-4096-SHA512 or ECDSA P-384)"
        )
        outcome.add_remediation(
            "Device must verify signature before applying any update"
        )
        outcome.add_remediation(
            "Manual updates must also use digital signature verification"
        )
        outcome.add_remediation(
            "Use SSL/certificate pinning to authenticate the update server"
        )
        outcome.add_remediation(
            "Declare cryptographic algorithm used — must comply with NIST SP 800-131A"
        )
        outcome.add_remediation(
            "If updates delivered via hub, confirm hub performs verification"
        )

        return outcome
