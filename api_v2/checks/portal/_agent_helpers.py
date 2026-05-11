"""
api_v2/checks/portal/_agent_helpers.py
==================================================
Shared helpers used by portal checks that support the agent pipeline.

_resolve_exploration_report — returns a live ExplorationReport or None.
_run_agent_test             — runs VulnTestingAgent and maps findings to a CheckOutcome.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

logger = logging.getLogger(__name__)


def _resolve_exploration_report(
    raw,
    portal_url: str,
    password: str | None,
    username: str | None,
    outcome,
):
    """
    Return an ExplorationReport ready for VulnTestingAgent, or None.

    Priority:
      1. raw is already an ExplorationReport object  → use directly.
      2. raw is a dict (serialised report)           → deserialise.
      3. raw is None and password is provided        → run ExplorationAgent.
      4. anthropic not installed                     → return None (fall through to PortalCrawler).
    """
    from core.enums import CheckResult

    # Case 1, 2 & 3: caller already provided a report (or a CheckOutcome from MTS-2-6-1).
    if raw is not None:
        # Unwrap CheckOutcome injected by the DEPENDENCY mechanism.
        try:
            from core.models import CheckOutcome

            if isinstance(raw, CheckOutcome):
                raw = raw.outputs.get("exploration_report")
        except ImportError:
            pass

        if raw is None:
            # Upstream check ran but produced no exploration_report (e.g. login failed).
            return None

        try:
            from portal.models import ExplorationReport

            if isinstance(raw, ExplorationReport):
                return raw
            if isinstance(raw, dict):
                return ExplorationReport.from_dict(raw)
        except Exception as exc:
            outcome.add_evidence(
                "report_deserialize_error",
                f"Could not deserialise exploration_report input: {exc} — falling back to PortalCrawler",
                source="agent",
            )
        return None

    # Case 3: run ExplorationAgent.
    if password is None:
        return None

    try:
        import anthropic  # noqa: F401 — just checking availability
    except ImportError:
        return None

    try:
        from portal.agent_explorer import ExplorationAgent

        outcome.add_evidence(
            "agent_exploring",
            f"Running ExplorationAgent on {portal_url} — this may take up to 2 minutes",
            source="agent",
        )
        report = ExplorationAgent().explore(
            portal_url, password, username, outcome=outcome
        )
        if report is None:
            outcome.add_evidence(
                "agent_login_failed",
                "ExplorationAgent: login failed — falling back to PortalCrawler",
                source="agent",
            )
            return None
        outcome.add_evidence(
            "agent_explored",
            f"ExplorationAgent discovered {len(report.fields)} fields across {len(report.pages_visited)} pages",
            source="agent",
        )
        return report
    except Exception as exc:
        outcome.add_evidence(
            "agent_error",
            f"ExplorationAgent failed: {exc} — falling back to PortalCrawler",
            source="agent",
        )
        return None


def _run_agent_test(
    report,
    vuln_type: str,
    portal_url: str,
    outcome,
    add_remediation: Callable,
) -> Any:
    """
    Run VulnTestingAgent with *report* and map findings into *outcome*.

    Returns the populated outcome so the check can return it immediately.
    """
    from core.enums import CheckResult

    try:
        from portal.agent_vuln_tester import VulnTestingAgent

        findings = VulnTestingAgent().test(
            report, vuln_type=vuln_type, portal_url=portal_url, outcome=outcome
        )
    except Exception as exc:
        outcome.add_evidence(
            "agent_test_error",
            f"VulnTestingAgent failed: {exc} — result is inconclusive",
            source="agent",
        )
        outcome.result = CheckResult.MANUAL
        add_remediation(outcome)
        return outcome

    for finding in findings:
        step_label = f"[{vuln_type.upper()}] {finding.field.label or finding.field.name}: {finding.payload_used!r}"
        verification_note = (
            f"\nVerification: {finding.verification_method}"
            if finding.verification_method
            else ""
        )
        if finding.verdict == "FAIL":
            outcome.add_issue(
                f"{vuln_type.upper()} in {finding.field.label!r} ({finding.field.context}): {finding.evidence}"
            )
            outcome.add_test_step(
                step_label, finding.response_excerpt[:400] + verification_note, "FAIL"
            )
        elif finding.verdict == "PARTIAL":
            outcome.add_issue(
                f"{vuln_type.upper()} (partial) in {finding.field.label!r}: {finding.evidence} — manual verification required"
            )
            outcome.add_test_step(
                step_label,
                finding.response_excerpt[:400] + verification_note,
                "PARTIAL — verify manually",
            )
        else:
            outcome.add_evidence(
                f"{vuln_type}_pass_{finding.field.name}",
                f"No {vuln_type} in {finding.field.label!r}: {finding.reasoning}",
                source="agent",
            )
            outcome.add_test_step(step_label, finding.response_excerpt[:200], "PASS")

    if not findings:
        outcome.add_evidence(
            f"{vuln_type}_no_targets",
            f"Agent found no fields relevant for {vuln_type} testing in this portal",
            source="agent",
        )

    if outcome.issues:
        outcome.result = CheckResult.FAIL
    elif outcome.evidence:
        outcome.result = CheckResult.PASS
    else:
        outcome.result = CheckResult.MANUAL

    add_remediation(outcome)
    return outcome
