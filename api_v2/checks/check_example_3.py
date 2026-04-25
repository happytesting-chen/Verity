"""
checks.network.net_001_firewall_rules
=====================================================
NET-001  ·  Firewall ruleset review.

Input    : file upload — exported firewall ruleset (parsed list of rule dicts)
Depends  : (none)
Result   : PARTIAL (always — automated flags + mandatory manual justification review)
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec


class FirewallRuleReviewCheck(AuditCheck):
    """
    Automated + manual hybrid review of a firewall ruleset.

    Automated phase
    ---------------
    * Flag any-to-any rules (source == "any" AND dest == "any").
    * Flag rules where logging is disabled.

    Manual phase (always required)
    --------------------------------
    * Reviewer must confirm a valid business justification exists for every
      remaining rule not flagged by the automated phase.

    This check always returns PARTIAL because the manual justification review
    cannot be automated.
    """

    check_id = "NET-001"
    title = "Firewall ruleset review"
    description = (
        "Automated checks flag any-to-any rules and disabled logging. "
        "Business justification for remaining rules requires manual review."
    )
    category = "Network"
    severity = "high"
    references = ["CIS Control 12.4", "NIST SP 800-41"]

    input_specs = [
        InputSpec(
            name="firewall_export",
            kind=InputKind.FILE_UPLOAD,
            description=(
                "Exported firewall ruleset as a parsed list of rule dicts, each "
                "containing at minimum: id, source, dest, logging_enabled."
            ),
        )
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        rules = inputs["firewall_export"]

        any_to_any = [
            r for r in rules if r.get("source") == "any" and r.get("dest") == "any"
        ]
        logging_off = [r for r in rules if not r.get("logging_enabled", True)]

        outcome.add_evidence("total_rules", len(rules), source="firewall_export")

        if any_to_any:
            outcome.add_evidence(
                "any_to_any_rules", any_to_any, source="firewall_export"
            )
        if logging_off:
            outcome.add_evidence(
                "logging_disabled_rules", logging_off, source="firewall_export"
            )

        automated_issues = bool(any_to_any or logging_off)
        outcome.result = CheckResult.PARTIAL
        outcome.notes = (
            "Automated issues found. Manual review required for business "
            "justification of all remaining rules."
            if automated_issues
            else "No automated issues found; manual justification review still required."
        )

        return outcome
