from __future__ import annotations

import re
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec
from core.requests import Questionnaire


class Provision_5_4_3(AuditCheck):
    check_id = "5.4-3"
    title = "No hard-coded critical security parameters in source code"
    description = (
        "Hard-coded critical security parameters in device software source code shall not "
        "be used."
    )
    category = "Provisions"
    cls_level = 2
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.4-3"]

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

        has_hardcoded_csp = questionnaire.get(
            "has_hardcoded_critical_security_params", None
        )
        hardcoded_not_in_use = questionnaire.get(
            "hardcoded_params_not_in_operational_use", None
        )

        # Developer declaration
        if has_hardcoded_csp is False:
            outcome.add_evidence(
                "has_hardcoded_csp",
                "Developer declares no hard-coded critical security parameters in source code",
            )
        elif has_hardcoded_csp is True:
            if hardcoded_not_in_use is True:
                outcome.add_evidence(
                    "hardcoded_not_in_use",
                    "Developer declares hard-coded params exist but are replaced/not active in operational phase",
                )
                outcome.add_issue(
                    "Hard-coded critical parameters found — verify they are truly inactive in production firmware"
                )
            else:
                outcome.add_issue(
                    "Developer declares hard-coded critical security parameters ARE in use — direct violation of §5.4-3"
                )
        else:
            outcome.add_issue(
                "Developer has not declared whether hard-coded critical security parameters exist"
            )

        # Firmware binary / string analysis
        fw_finding_count = 0
        if fw_findings:
            hardcoded_findings = [
                f for f in fw_findings if f.get("provision") == "5.4-3"
            ]
            fw_finding_count = len(hardcoded_findings)
            for f in hardcoded_findings:
                outcome.add_issue(
                    f"Binary analysis: {f['description']} [{f['severity']}]"
                )
            if not hardcoded_findings:
                outcome.add_evidence(
                    "hardcoded_findings",
                    "Binary analysis: no hard-coded private keys or obvious secrets detected",
                )

        if fw_strings:
            # Search for PEM blocks and known secret patterns
            pem_found = [s for s in fw_strings if "BEGIN" in s and "PRIVATE" in s]
            if pem_found:
                outcome.add_issue(
                    f"Firmware binary contains PEM private key block(s) — {len(pem_found)} occurrence(s)"
                )
            aws_found = [s for s in fw_strings if re.search(r"AKIA[0-9A-Z]{16}", s)]
            if aws_found:
                outcome.add_issue(
                    f"Firmware binary contains what appears to be AWS access key ID(s)"
                )
            if not pem_found and not aws_found:
                outcome.add_evidence(
                    "pem_or_aws_found",
                    "No PEM private keys or cloud credentials found in firmware strings",
                )

        outcome.add_remediation(
            "Remove all hard-coded passwords, API keys, private keys from source code"
        )
        outcome.add_remediation(
            "Use environment variables or secure provisioning services for runtime secrets"
        )
        outcome.add_remediation(
            "Run SAST tool (e.g., Semgrep, TruffleHog, Gitleaks) to scan codebase before release"
        )
        outcome.add_remediation(
            "If hard-coded params exist for factory bootstrap, ensure they are replaced before operational use"
        )
        outcome.add_remediation(
            "Extract firmware and run 'strings' to verify no credentials remain in binary"
        )

        if len(outcome.issues) > 0:
            outcome.result = CheckResult.FAIL
        elif len(outcome.evidence) > 0:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        outcome.add_test_step(
            f"Questionnaire: has_hardcoded_csp={has_hardcoded_csp} | Firmware binary findings: {fw_finding_count}",
            f"result={outcome.result}; issues={len(outcome.issues)}",
            outcome.result,
        )

        return outcome
