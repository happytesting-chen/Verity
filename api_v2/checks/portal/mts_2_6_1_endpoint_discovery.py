"""
checks.portal.mts_2_6_1_endpoint_discovery
==================================================
MTS-2-6-1  ·  Web Management Interface Endpoint Discovery

Input  : CONTEXT    — portal_url (required)
         TOOL_OUTPUT — exploration_report from TOOL-PORTAL-EXPLORER (required)
Result : PASS | FAIL | MANUAL

Uses EndpointDiscoveryAgent (Claude + ffuf) to brute-force the portal with the
authenticated session from the exploration report. Any path that responds but
was not in the explorer's page list is flagged as a hidden endpoint.

Requires ffuf on PATH: go install github.com/ffuf/ffuf/v2@latest
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


class EndpointDiscoveryCheck(AuditCheck):
    check_id = "MTS-2-6-1"
    title = "Web Management Interface Endpoint Discovery"
    description = (
        "Discover hidden web management interface endpoints not found by the portal explorer. "
        "Uses EndpointDiscoveryAgent (Claude + ffuf) with the authenticated session and SecLists "
        "wordlists to brute-force the portal. Any path that responds but was absent from the "
        "explorer's page map is flagged as a hidden endpoint and the check result is FAIL."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.MEDIUM
    references = ["CCC SP-151-5 §2.6.1"]

    input_specs = [
        InputSpec(
            name="portal_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the device admin portal",
            required=True,
        ),
        InputSpec(
            name="exploration_report",
            kind=InputKind.TOOL_OUTPUT,
            description="ExplorationReport from TOOL-PORTAL-EXPLORER providing known pages and session cookies.",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs["portal_url"]
        raw = inputs["exploration_report"]

        # Unwrap CheckOutcome injected by the dependency mechanism.
        try:
            from core.models import CheckOutcome as CO

            if isinstance(raw, CO):
                raw = raw.outputs.get("exploration_report")
        except ImportError:
            pass

        if raw is None:
            outcome.add_evidence(
                "no_report",
                "No exploration_report available — cannot run endpoint discovery",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        try:
            from portal.models import ExplorationReport

            report = (
                raw
                if isinstance(raw, ExplorationReport)
                else ExplorationReport.from_dict(raw)
            )
        except Exception as exc:
            outcome.add_evidence(
                "deserialize_error",
                f"Could not deserialise exploration_report: {exc}",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        outcome.add_evidence(
            "known_pages",
            f"Portal explorer discovered {len(report.pages_visited)} pages — running ffuf against authenticated session",
            source="agent",
        )

        try:
            from portal.agent_endpoint_discovery import EndpointDiscoveryAgent

            hidden = EndpointDiscoveryAgent().discover(
                portal_url, report, outcome=outcome
            )
        except Exception as exc:
            outcome.add_evidence(
                "agent_error",
                f"EndpointDiscoveryAgent failed: {exc}",
                source="agent",
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        outcome.add_evidence(
            "ffuf_summary",
            f"ffuf scan complete — {len(hidden)} hidden endpoint(s) found",
            source="ffuf",
        )

        for entry in hidden:
            outcome.add_issue(
                f"Hidden endpoint found by ffuf (not discovered by portal explorer): {entry['url']} "
                f"[HTTP {entry['status']}, {entry['size']} bytes]"
            )

        if not hidden:
            outcome.add_evidence(
                "no_hidden",
                "No hidden endpoints found — all ffuf results already known to portal explorer ✓",
                source="ffuf",
            )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Remove or restrict access to admin endpoints not linked from the main UI",
            "Require authentication on all management interface paths",
            "Disable debug and diagnostic pages (/debug, /shell, /cgi-bin/debug.cgi) in production firmware",
            "Apply a whitelist of permitted URL paths in the web server configuration",
        ]:
            outcome.add_remediation(rem)
