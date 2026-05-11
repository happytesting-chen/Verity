"""
serializers.reports
=======================
Convert ToolReport and AuditReport framework objects into their Pydantic
response counterparts.
"""

from __future__ import annotations

from constants import ISO_FMT
from core.reports import AuditReport, ToolReport

from core.responses import (
    AuditReportResponse,
    CheckOutcomeResponse,
    EvidenceResponse,
    PrerequisiteOutcomeResponse,
    ToolReportResponse,
    ToolResultResponse,
)


def _iso(dt) -> str:
    return dt.strftime(ISO_FMT) if dt else ""


# ---------------------------------------------------------------------------
# ToolReport
# ---------------------------------------------------------------------------


def serialise_tool_report(report: ToolReport) -> ToolReportResponse:
    tools_out: list[ToolResultResponse] = []

    for result in report.results.values():
        tool = report.tools[result.tool_id]

        prereqs = [
            PrerequisiteOutcomeResponse(
                name=p.spec.name,
                description=p.spec.description,
                required=p.spec.required,
                status=p.status.value,
                detail=p.detail,
            )
            for p in result.prerequisite_outcomes
        ]

        tools_out.append(
            ToolResultResponse(
                tool_id=result.tool_id,
                title=tool.title,
                category=tool.category,
                status=result.status.value,
                outputs_keys=list(result.outputs.keys()),
                outputs=result.outputs,
                prerequisite_outcomes=prereqs,
                error=result.error,
                executed_at=_iso(result.executed_at),
            )
        )

    stats = report.stats
    return ToolReportResponse(
        started_at=_iso(report.started_at),
        total=len(report.results),
        success=stats.get("success", 0),
        failed=stats.get("failed", 0),
        skipped=stats.get("skipped", 0),
        tools=tools_out,
    )


# ---------------------------------------------------------------------------
# AuditReport
# ---------------------------------------------------------------------------


def serialise_audit_report(report: AuditReport) -> AuditReportResponse:
    outcomes_out: list[CheckOutcomeResponse] = []

    for outcome in report.outcomes.values():
        check = report.checks[outcome.check_id]

        evidence = [
            EvidenceResponse(
                label=ev.label,
                value=ev.value,
                source=ev.source,
                captured_at=_iso(ev.captured_at),
            )
            for ev in outcome.evidence
        ]

        outcomes_out.append(
            CheckOutcomeResponse(
                check_id=outcome.check_id,
                title=check.title,
                category=check.category,
                cls_level=check.cls_level,
                section=check.section,
                section_label=check.section_label,
                severity=check.severity,
                result=outcome.result.value,
                notes=outcome.notes,
                issues=outcome.issues,
                evidence=evidence,
                test_steps=outcome.test_steps,
                remediation=outcome.remediation,
                references=check.references,
                executed_at=_iso(outcome.executed_at),
            )
        )

    return AuditReportResponse(
        started_at=_iso(report.started_at),
        stats=report.stats,
        outcomes=outcomes_out,
    )
