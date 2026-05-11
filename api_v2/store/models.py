"""
store.models
================
``RunRecord`` — the persisted state of one audit run.

This is the single source of truth for a run's lifecycle.  It is created
immediately when a run is requested (status=QUEUED), mutated in-place as
the pipeline executes, and read by all GET endpoints.

Credentials are never stored here.  Only the redacted context snapshot is
persisted (tokens replaced with "***").
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from core.enums import RunStatus
from core.models import AnalysisResult
from core.reports import ToolReport, AuditReport


@dataclass
class RunLogEntry:
    """Event logs captured during a run, stored for persistence."""

    run_id: str
    stage: str
    message: str
    progress: int
    timestamp: datetime


@dataclass
class RunRecord:
    """
    Mutable run lifecycle record.

    Fields
    ------
    run_id : str
        UUID-4 assigned at creation.
    status : RunStatus
        One of RunStatus constants.
    initiated_by : str | None
        Identity string from the request, if supplied.
    created_at : datetime
        UTC timestamp when the record was first created.
    started_at : datetime | None
        UTC timestamp when pipeline execution began.
    completed_at : datetime | None
        UTC timestamp when execution finished (success or failure).
    context_snapshot : dict[str, Any]
        Redacted copy of the runtime context (no credentials).
    tool_report : ToolReport | None
        Populated on successful Layer-1 completion.
    audit_report : AuditReport | None
        Populated on successful Layer-2 completion.
    analysis_result : AnalysisResult | None
        AI analysis result.
    error : str | None
        Top-level error message if the run itself raised an unhandled exception.
    """

    run_id: str
    status: RunStatus = RunStatus.QUEUED
    initiated_by: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: datetime | None = None
    completed_at: datetime | None = None
    context_snapshot: dict[str, Any] = field(default_factory=dict)
    tool_report: ToolReport | None = None
    audit_report: AuditReport | None = None
    analysis_result: AnalysisResult | None = None
    error: str | None = None
    logs: list[RunLogEntry] = field(default_factory=list)

    @property
    def duration_s(self) -> float | None:
        """Wall-clock seconds from start to completion, or None if not finished."""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None
