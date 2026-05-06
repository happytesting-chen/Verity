"""
core.reports
==========================================
ToolReport  — aggregated, read-only view of a completed tool-orchestration run.

AuditReport — aggregates all CheckOutcome objects from a completed run and
              exposes filtering, statistics, and formatted output helpers.

This module has no side effects and no dependencies on the runner or checks;
it is a pure read model over a completed set of outcomes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from core.base import AuditTool, AuditCheck
from core.enums import ToolStatus, CheckResult
from core.models import ToolResult, CheckOutcome, Evidence


@dataclass
class ToolReport:
    """
    Aggregated result of a ``ToolOrchestrator`` run.

    Parameters
    ----------
    results : dict[str, ToolResult]
        One entry per executed tool (keyed by tool_id).
    tools : dict[str, AuditTool]
        Reference to the registered tool instances for metadata look-ups.
    started_at : datetime
        UTC timestamp when ``ToolOrchestrator.run()`` was called.
    """

    results: dict[str, ToolResult]
    tools: dict[str, AuditTool]
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # ---- Filtered views ----------------------------------------------------

    def by_status(self, status: ToolStatus) -> list[ToolResult]:
        """Return all ToolResults matching *status*."""
        return [r for r in self.results.values() if r.status == status]

    @property
    def succeeded(self) -> list[ToolResult]:
        return self.by_status(ToolStatus.SUCCESS)

    @property
    def failed(self) -> list[ToolResult]:
        return self.by_status(ToolStatus.FAILED)

    @property
    def skipped(self) -> list[ToolResult]:
        return self.by_status(ToolStatus.SKIPPED)

    # ---- Statistics --------------------------------------------------------

    @property
    def stats(self) -> dict[str, int]:
        return {s.value: len(self.by_status(s)) for s in ToolStatus}

    @property
    def all_succeeded(self) -> bool:
        """``True`` iff every tool completed with SUCCESS."""
        return all(r.status == ToolStatus.SUCCESS for r in self.results.values())

    # ---- Formatted output --------------------------------------------------

    def summary(self) -> str:
        """
        Return a multi-line human-readable tool execution report.

        Sections
        --------
        * Header with counts by status.
        * Detail for FAILED and SKIPPED tools, including prerequisite verdicts.
        * SUCCESS tools are listed briefly (title only) to keep output concise.
        """
        s = self.stats
        lines = [
            "=" * 60,
            f"  TOOL REPORT  —  {self.started_at.strftime('%Y-%m-%d %H:%M UTC')}",
            "=" * 60,
            f"  Total tools : {len(self.results)}",
            f"  SUCCESS     : {s.get('success', 0)}",
            f"  FAILED      : {s.get('failed',  0)}",
            f"  SKIPPED     : {s.get('skipped', 0)}",
            "=" * 60,
        ]

        # Detail sections for non-successful tools
        for status_label, tool_results in [
            ("FAILED", self.failed),
            ("SKIPPED", self.skipped),
        ]:
            if not tool_results:
                continue
            lines.append(f"\n  {status_label} TOOLS")
            lines.append("  " + "-" * 40)
            for r in tool_results:
                tool = self.tools[r.tool_id]
                lines.append(f"  [{r.tool_id}] {tool.title}")
                if r.error:
                    lines.append(f"       Error: {r.error}")
                for p in r.prerequisite_outcomes:
                    mark = "✓" if p.satisfied else "✗"
                    detail = f"  — {p.detail}" if p.detail else ""
                    lines.append(f"       {mark} prerequisite [{p.spec.name}]{detail}")

        # Brief success list
        if self.succeeded:
            lines.append("\n  SUCCEEDED TOOLS")
            lines.append("  " + "-" * 40)
            for r in self.succeeded:
                tool = self.tools[r.tool_id]
                keys = ", ".join(r.outputs.keys()) or "(no outputs)"
                lines.append(f"  [{r.tool_id}] {tool.title}  →  {keys}")
                for p in r.prerequisite_outcomes:
                    lines.append(f"       ✓ prerequisite [{p.spec.name}]")

        return "\n".join(lines)

    def __repr__(self) -> str:
        s = self.stats
        return (
            f"ToolReport(success={s.get('success',0)}, "
            f"failed={s.get('failed',0)}, skipped={s.get('skipped',0)})"
        )


@dataclass
class AuditReport:
    """
    Aggregated, read-only view of a completed audit run.

    Parameters
    ----------
    outcomes : dict[str, CheckOutcome]
        Mapping of ``check_id`` → outcome for every executed check.
    checks : dict[str, AuditCheck]
        Mapping of ``check_id`` → check instance (for metadata look-ups).
    started_at : datetime
        UTC timestamp when ``AuditRunner.run()`` was called.

    Filtered views
    --------------
    ``report.passed``   — list of PASS outcomes
    ``report.failed``   — list of FAIL outcomes
    ``report.partial``  — list of PARTIAL outcomes
    ``report.manual``   — list of MANUAL outcomes
    ``report.skipped``  — list of SKIPPED outcomes
    ``report.by_category(name)``  — outcomes whose check belongs to *name*

    Statistics
    ----------
    ``report.stats``    — dict mapping result value → count

    Evidence access
    ---------------
    ``report.evidence_for(check_id)``  — list of Evidence for one check
    """

    outcomes: dict[str, CheckOutcome]
    checks: dict[str, AuditCheck]
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # ---- Filtered views ----------------------------------------------------

    def by_result(self, result: CheckResult) -> list[CheckOutcome]:
        """Return all outcomes matching *result*."""
        return [o for o in self.outcomes.values() if o.result == result]

    @property
    def passed(self) -> list[CheckOutcome]:
        return self.by_result(CheckResult.PASS)

    @property
    def failed(self) -> list[CheckOutcome]:
        return self.by_result(CheckResult.FAIL)

    @property
    def partial(self) -> list[CheckOutcome]:
        return self.by_result(CheckResult.PARTIAL)

    @property
    def manual(self) -> list[CheckOutcome]:
        return self.by_result(CheckResult.MANUAL)

    @property
    def skipped(self) -> list[CheckOutcome]:
        return self.by_result(CheckResult.SKIPPED)

    def by_category(self, category: str) -> list[CheckOutcome]:
        """Return all outcomes whose originating check belongs to *category*."""
        return [
            o
            for cid, o in self.outcomes.items()
            if self.checks[cid].category == category
        ]

    # ---- Statistics --------------------------------------------------------

    @property
    def stats(self) -> dict[str, int]:
        """Return a dict mapping each ``CheckResult`` value → outcome count."""
        return {r.value: len(self.by_result(r)) for r in CheckResult}

    # ---- Evidence access ---------------------------------------------------

    def evidence_for(self, check_id: str) -> list[Evidence]:
        """
        Return all ``Evidence`` items captured for *check_id*.

        Returns an empty list if the check was not executed or not found.
        """
        outcome = self.outcomes.get(check_id)
        return outcome.evidence if outcome else []

    # ---- Formatted output --------------------------------------------------

    def summary(self) -> str:
        """
        Return a multi-line human-readable report.

        Sections
        --------
        * Header with counts by result.
        * Per-result sections (FAILED, PARTIAL, MANUAL, SKIPPED) listing
          each check title, notes, and evidence source labels.
        * Passing checks are omitted from detail to keep the report concise.
        """
        s = self.stats
        lines = [
            "=" * 60,
            f"  AUDIT REPORT  —  {self.started_at.strftime('%Y-%m-%d %H:%M UTC')}",
            "=" * 60,
            f"  Total checks : {len(self.outcomes)}",
            f"  PASS         : {s['pass']}",
            f"  FAIL         : {s['fail']}",
            f"  PARTIAL      : {s['partial']}",
            f"  MANUAL       : {s['manual']}",
            f"  SKIPPED      : {s['skipped']}",
            "=" * 60,
        ]

        sections = [
            ("FAILED", self.failed),
            ("PARTIAL", self.partial),
            ("MANUAL", self.manual),
            ("SKIPPED", self.skipped),
        ]
        for label, outcomes in sections:
            if not outcomes:
                continue
            lines.append(f"\n  {label} CHECKS")
            lines.append("  " + "-" * 40)
            for o in outcomes:
                check = self.checks[o.check_id]
                lines.append(f"  [{o.check_id}] {check.title}")
                if o.notes:
                    lines.append(f"       Note: {o.notes}")
                for issue in o.issues:
                    lines.append(f"       Issue: {issue}")
                for ev in o.evidence:
                    lines.append(f"       Evidence [{ev.label}]: {ev.source}")

        return "\n".join(lines)

    def __repr__(self) -> str:
        s = self.stats
        return (
            f"AuditReport(pass={s['pass']}, fail={s['fail']}, "
            f"partial={s['partial']}, manual={s['manual']}, skipped={s['skipped']})"
        )
