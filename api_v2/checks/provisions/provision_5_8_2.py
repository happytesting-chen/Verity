from __future__ import annotations

import re
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire

from .constants import PERSONAL_DATA_PATTERNS
from .helpers import string_to_list


class Provision_5_8_2(AuditCheck):
    check_id = "5.8-2"
    title = "Sensitive personal data transmission protected"
    description = (
        "The confidentiality of sensitive personal data communicated (transmitted) "
        "between the device and associated services shall be protected, with cryptography "
        "appropriate to the properties of the technology and usage."
    )
    category = "Provisions"
    cls_level = 2
    references = [
        "CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.8-2",
        "NIST SP 800-52",
        "NIST SP 800-131A",
    ]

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
        InputSpec(
            name="fw_findings",
            kind=InputKind.TOOL_OUTPUT,
            description="Firmware findings",
            required=False,  # Optional
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        questionnaire: Questionnaire = inputs["questionnaire"]
        fw_strings = inputs.get("fw_strings", None)
        fw_findings = inputs.get("fw_findings", None)

        personal_data_types = string_to_list(
            questionnaire.get("personal_data_transmitted", "")
        )
        transmission_channels = string_to_list(
            questionnaire.get("personal_data_transmission_channels", "")
        )
        tls_used = questionnaire.get("personal_data_uses_tls", None)
        tls_version = questionnaire.get("personal_data_tls_version", "").lower()
        cipher_suite = questionnaire.get("personal_data_cipher_suite", "").lower()
        no_personal_data = questionnaire.get("device_transmits_no_personal_data", None)
        encryption_algorithm = questionnaire.get(
            "personal_data_encryption_algorithm", ""
        ).lower()

        # Device may not transmit personal data at all
        if no_personal_data is True:
            outcome.add_test_step(
                "Questionnaire: device_transmits_no_personal_data",
                "True — provision N/A",
                "PASS",
            )
            outcome.add_evidence(
                "no_personal_data",
                "Developer declares device does not transmit sensitive personal data — provision not applicable",
            )
            outcome.result = CheckResult.PASS
            return outcome

        # Personal data inventory
        if not personal_data_types:
            outcome.add_issue(
                "Types of personal data transmitted by device not declared"
            )
        else:
            outcome.add_evidence(
                "personal_data_types",
                f"Personal data types transmitted: {', '.join(personal_data_types)} — declared by developer",
            )

        # Transmission channels
        if not transmission_channels:
            outcome.add_issue("Personal data transmission channels not declared")
        else:
            outcome.add_evidence(
                "transmission_channels",
                f"Transmission channels declared: {', '.join(transmission_channels)}",
            )

        # TLS usage
        if tls_used is True:
            outcome.add_evidence(
                "tls_used",
                "Developer declares TLS is used for personal data transmission",
            )
            # Version check
            if tls_version:
                deprecated_tls = [
                    "tls 1.0",
                    "tls 1.1",
                    "tlsv1.0",
                    "tlsv1.1",
                    "ssl",
                    "sslv2",
                    "sslv3",
                ]
                if any(d in tls_version for d in deprecated_tls):
                    outcome.add_issue(
                        f"Deprecated TLS version for personal data: '{tls_version}' — must be TLS 1.2 or higher"
                    )
                elif any(
                    v in tls_version for v in ["1.2", "1.3", "tlsv1.2", "tlsv1.3"]
                ):
                    outcome.add_evidence(
                        "tls_version",
                        f"TLS version for personal data: '{tls_version}' — compliant",
                    )
                else:
                    outcome.add_evidence(
                        "tls_version",
                        f"TLS version declared: '{tls_version}' — manual verification against NIST SP 800-52 required",
                    )
            else:
                outcome.add_issue(
                    "TLS version not specified — must be TLS 1.2 or higher per §5.8-2"
                )

            # Cipher suite check
            if cipher_suite:
                weak_ciphers = ["rc4", "des", "3des", "null", "export", "md5", "anon"]
                if any(w in cipher_suite for w in weak_ciphers):
                    outcome.add_issue(
                        f"Weak cipher suite for personal data: '{cipher_suite}' — violates NIST SP 800-52"
                    )
                else:
                    outcome.add_evidence(
                        "cipher_suite", f"Cipher suite: '{cipher_suite}' — acceptable"
                    )
            else:
                outcome.add_issue(
                    "Cipher suite for personal data transmission not declared"
                )
        elif tls_used is False:
            outcome.add_issue(
                "Developer declares TLS is NOT used for personal data transmission — critical violation of §5.8-2"
            )
        else:
            outcome.add_issue("TLS usage for personal data transmission not declared")

        # Additional encryption
        if encryption_algorithm:
            if any(
                kw in encryption_algorithm
                for kw in ["aes-256", "aes256", "aes-128", "chacha20"]
            ):
                outcome.add_evidence(
                    "encryption_algorithm",
                    f"Additional encryption for personal data: '{encryption_algorithm}'",
                )

        # Firmware string analysis for personal data patterns
        if fw_strings:
            pd_found = []
            for pattern, label in PERSONAL_DATA_PATTERNS:
                matches = [
                    s for s in fw_strings if re.search(pattern, s, re.IGNORECASE)
                ]
                if matches:
                    pd_found.append(label)
            if pd_found:
                outcome.add_evidence(
                    "pd_found",
                    f"Firmware handles personal data types: {', '.join(pd_found)} — ensure all are transmitted over TLS",
                )

            # Check for plain HTTP transmission patterns
            http_plain = [
                s
                for s in fw_strings
                if re.search(r"http://", s, re.IGNORECASE)
                and not re.search(r"https://", s, re.IGNORECASE)
            ]
            if http_plain:
                outcome.add_issue(
                    f"Firmware contains plain HTTP URLs ({len(http_plain)} found) — personal data may be transmitted unencrypted"
                )

        # Firmware findings for crypto issues
        if fw_findings:
            crypto_issues = [
                f for f in fw_findings if f.get("provision") in ("5.8-2", "5.5-1")
            ]
            for f in crypto_issues:
                outcome.add_issue(f"Firmware: {f['description']}")

        outcome.add_remediation(
            "Use TLS 1.2 or higher for ALL transmission of personal data"
        )
        outcome.add_remediation(
            "Use only NIST SP 800-52 compliant cipher suites (ECDHE-RSA-AES256-GCM-SHA384, etc.)"
        )
        outcome.add_remediation(
            "Declare all channels where personal data is transmitted (device→cloud, device→app, etc.)"
        )
        outcome.add_remediation(
            "Provide Wireshark capture showing encrypted personal data transmission"
        )
        outcome.add_remediation(
            "Ensure no plain HTTP URLs are used for personal data endpoints"
        )
        outcome.add_remediation(
            "Encrypt personal data at rest using AES-256 or equivalent"
        )

        if len(outcome.issues) > 0:
            outcome.result = CheckResult.FAIL
        elif len(outcome.evidence) > 0:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: personal_data_uses_tls={tls_used}, tls_version='{tls_version}', cipher='{cipher_suite}'",
            f"result={outcome.result}; issues={len(outcome.issues)}",
            outcome.result,
        )

        return outcome
