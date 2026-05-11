"""
serializers.run
===================
Convert RunRecord store objects into their Pydantic response counterparts.
"""

from __future__ import annotations

from constants import ISO_FMT
from store.models import RunRecord
from core.responses import (
    AuditRunSummaryResponse,
    FullRunResponse,
    RunLogEntryResponse,
)
from serialisers.reports import serialise_audit_report, serialise_tool_report


def _iso(dt) -> str | None:
    return dt.strftime(ISO_FMT) if dt else None


def serialise_run_summary(record: RunRecord) -> AuditRunSummaryResponse:
    """Convert a RunRecord to a lightweight list-entry response."""
    tool_stats = record.tool_report.stats if record.tool_report else None
    check_stats = record.audit_report.stats if record.audit_report else None

    return AuditRunSummaryResponse(
        run_id=record.run_id,
        status=record.status,
        initiated_by=record.initiated_by,
        created_at=_iso(record.created_at),
        completed_at=_iso(record.completed_at),
        duration_s=record.duration_s,
        context_snapshot=record.context_snapshot,
        tool_stats=tool_stats,
        check_stats=check_stats,
    )


def serialise_full_run(record: RunRecord) -> FullRunResponse:
    """Convert a RunRecord to the full report response (includes all outcomes)."""
    return FullRunResponse(
        run_id=record.run_id,
        status=record.status,
        initiated_by=record.initiated_by,
        created_at=_iso(record.created_at),
        completed_at=_iso(record.completed_at),
        duration_s=record.duration_s,
        context_snapshot=record.context_snapshot,
        tool_report=(
            serialise_tool_report(record.tool_report) if record.tool_report else None
        ),
        audit_report=(
            serialise_audit_report(record.audit_report) if record.audit_report else None
        ),
        analysis_result=record.analysis_result,
        error=record.error,
        logs=[
            RunLogEntryResponse(
                run_id=e.run_id,
                stage=e.stage,
                message=e.message,
                progress=e.progress,
                timestamp=_iso(e.timestamp),
            )
            for e in record.logs
        ],
    )
