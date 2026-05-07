from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire

from .constants import (
    DEPRECATED_HASH_ALGORITHM,
    STRONG_HASH_KEYWORDS,
    TAMPER_RESISTANT_KEYWORDS,
)
from .helpers import search_strings, string_to_list


class Provision_5_4_1(AuditCheck):
    check_id = "5.4-1"
    title = "Sensitive security parameters encrypted in persistent storage"
    description = "Sensitive security parameters in persistent storage shall be stored secure by the device."
    category = "Provisions"
    cls_level = 2
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.4-1"]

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

        stores_admin_pw = questionnaire.get("stores_admin_password", None)
        stores_device_key = questionnaire.get("stores_device_private_key", None)
        stores_root_key = questionnaire.get("stores_root_encryption_key", None)
        storage_mechanism = questionnaire.get("sensitive_storage_mechanism", "").lower()
        hash_algorithm = questionnaire.get("password_hash_algorithm", "").lower()
        other_params = string_to_list(
            questionnaire.get("other_sensitive_parameters", "")
        )

        # Declared stored parameters
        param_list = []
        if stores_admin_pw:
            param_list.append("admin password")
        if stores_device_key:
            param_list.append("device private key")
        if stores_root_key:
            param_list.append("root encryption key")
        param_list.extend(other_params)

        if param_list:
            outcome.add_evidence(
                "param_list",
                f"Declared sensitive parameters stored: {', '.join(param_list)}",
            )
        else:
            outcome.add_issue(
                "Developer has not declared which sensitive parameters are stored"
            )

        # Storage mechanism
        if not storage_mechanism:
            outcome.add_issue("Storage mechanism for sensitive parameters not declared")
        else:
            secure_mechanisms = TAMPER_RESISTANT_KEYWORDS + [
                "encrypted",
                "aes",
                "aes-256",
                "aes-128",
                "secure storage",
                "protected storage",
                "keystore",
            ]
            if any(kw in storage_mechanism for kw in secure_mechanisms):
                outcome.add_evidence(
                    "storage_mechanism",
                    f"Secure storage mechanism declared: '{storage_mechanism}'",
                )
            else:
                outcome.add_issue(
                    f"Storage mechanism '{storage_mechanism}' does not appear to use secure/encrypted storage"
                )

        # Password hashing
        if stores_admin_pw:
            if not hash_algorithm:
                outcome.add_issue(
                    "Password hash algorithm not declared — stored passwords must be hashed per NIST SP 800-131A"
                )
            else:
                strong_hashes = STRONG_HASH_KEYWORDS
                if any(d in hash_algorithm for d in DEPRECATED_HASH_ALGORITHM):
                    outcome.add_issue(
                        f"Deprecated hash algorithm for stored passwords: '{hash_algorithm}' — violates NIST SP 800-131A"
                    )
                elif any(s in hash_algorithm for s in strong_hashes):
                    outcome.add_evidence(
                        "hash_algorithm",
                        f"Strong password hash algorithm: '{hash_algorithm}'",
                    )
                else:
                    outcome.add_evidence(
                        "hash_algorithm",
                        f"Hash algorithm declared: '{hash_algorithm}' — manual verification against NIST SP 800-131A recommended",
                    )

        # Firmware binary analysis
        if fw_findings:
            secret_findings = [f for f in fw_findings if f.get("provision") == "5.4-1"]
            if secret_findings:
                for f in secret_findings:
                    outcome.add_issue(f"Firmware binary: {f['description']}")
            else:
                outcome.add_evidence(
                    "secret_findings",
                    "No plaintext credentials or keys found in firmware binary analysis",
                )

        # Direct string search for plaintext credential indicators
        if fw_strings:
            plaintext_indicators = [
                r"(?i)etc/shadow",
                r"(?i)etc/passwd",
                r"(?i)\.pem",
                r"(?i)\.key",
                r"(?i)\.p12",
            ]
            found = search_strings(fw_strings, plaintext_indicators)
            if found:
                outcome.add_evidence(
                    "indicators",
                    f"Firmware references credential-related paths: {found} — verify files are properly protected",
                )

        outcome.add_remediation(
            "Encrypt all sensitive parameters with AES-256 or equivalent (NIST SP 800-131A)"
        )
        outcome.add_remediation(
            "Store encryption keys in a hardware-protected element (TPM, SE, TEE, HSM)"
        )
        outcome.add_remediation(
            "Hash stored passwords with bcrypt, scrypt, Argon2, or PBKDF2 (never MD5/SHA-1)"
        )
        outcome.add_remediation(
            "Use Android Keystore / Apple Secure Enclave for mobile companion app keys"
        )
        outcome.add_remediation(
            "Provide /etc/shadow screenshot to demonstrate hashed password storage"
        )

        if len(outcome.issues) > 0:
            outcome.result = CheckResult.FAIL
        elif len(outcome.evidence) > 0:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: storage_mechanism='{storage_mechanism}', hash_algo='{hash_algorithm}'",
            f"result={outcome.result}; issues={len(outcome.issues)}",
            outcome.result,
        )

        return outcome
