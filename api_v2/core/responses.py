"""
core.responses
====================
Pydantic schemas for all API response bodies.

Design principles
-----------------
* Every timestamp is ISO-8601 UTC string — no timezone-naive datetimes.
* Enum values are serialised as their string .value (e.g. "pass", "fail").
* Credential fields are never present in any response schema.
* Evidence ``value`` is typed ``Any`` because tools can return dicts, lists,
  strings, ints, etc.  Consumers should treat it as opaque JSON.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field

from core.enums import Severity
from core.models import AnalysisResult, TestStep

# ---------------------------------------------------------------------------
# Atomic / leaf response models
# ---------------------------------------------------------------------------


class EvidenceResponse(BaseModel):
    label: str
    value: Any
    source: str
    captured_at: str  # ISO-8601 UTC


class PrerequisiteOutcomeResponse(BaseModel):
    name: str
    description: str
    required: bool
    status: str  # "satisfied" | "unsatisfied"
    detail: str


class ToolResultResponse(BaseModel):
    tool_id: str
    title: str
    category: str
    status: str  # "success" | "failed" | "skipped" | "pending"
    outputs_keys: list[str]  # key names only
    outputs: dict[str, Any]  # key names and raw outputs data
    prerequisite_outcomes: list[PrerequisiteOutcomeResponse]
    error: str
    executed_at: str  # ISO-8601 UTC


class CheckOutcomeResponse(BaseModel):
    check_id: str
    title: str
    category: str
    cls_level: int
    section: str
    section_label: str
    severity: Severity
    result: str  # "pass" | "fail" | "partial" | "manual" | "skipped" | "pending"
    notes: str
    issues: list[str]
    evidence: list[EvidenceResponse]
    test_steps: list[TestStep]
    remediation: list[str]
    references: list[str]
    executed_at: str  # ISO-8601 UTC


# ---------------------------------------------------------------------------
# Aggregate report models
# ---------------------------------------------------------------------------


class ToolReportResponse(BaseModel):
    started_at: str
    total: int
    success: int
    failed: int
    skipped: int
    tools: list[ToolResultResponse]


class AuditReportResponse(BaseModel):
    started_at: str
    stats: dict[str, int]  # {"pass": N, "fail": N, ...}
    outcomes: list[CheckOutcomeResponse]


# ---------------------------------------------------------------------------
# Run-level response models
# ---------------------------------------------------------------------------


class AuditRunCreatedResponse(BaseModel):
    """Returned immediately after ``POST /runs`` — before execution completes."""

    run_id: str
    target: str
    status: str  # always "queued" at creation
    initiated_by: str | None
    created_at: str  # ISO-8601 UTC
    links: dict[str, str] = Field(
        description="HATEOAS-style links to related resources.",
        examples=[{"self": "/runs/abc123", "report": "/runs/abc123/report"}],
    )


class AuditRunSummaryResponse(BaseModel):
    """One entry in the run list — headline fields only, no per-check detail."""

    run_id: str
    status: str
    initiated_by: str | None
    created_at: str
    completed_at: str | None
    duration_s: float | None = Field(
        description="Wall-clock seconds from run start to completion.",
    )
    context_snapshot: dict[str, Any] = Field(
        description="Redacted context used for this run (credentials masked).",
    )
    tool_stats: dict[str, int] | None = Field(
        default=None,
        description="Count of tool results by status, if run completed.",
    )
    check_stats: dict[str, int] | None = Field(
        default=None,
        description="Count of check outcomes by result, if run completed.",
    )


class AuditRunListResponse(BaseModel):
    total: int
    offset: int
    limit: int
    runs: list[AuditRunSummaryResponse]


class FullRunResponse(BaseModel):
    """
    Complete run record including both the tool report and the audit report.
    Returned by ``GET /runs/{run_id}/report``.
    """

    run_id: str
    status: str
    initiated_by: str | None
    created_at: str
    completed_at: str | None
    duration_s: float | None
    context_snapshot: dict[str, Any]
    tool_report: ToolReportResponse | None
    audit_report: AuditReportResponse | None
    analysis_result: AnalysisResult | None
    error: str | None = Field(
        default=None,
        description="Top-level error message if the run itself failed (not a check failure).",
    )


# ---------------------------------------------------------------------------
# File upload response model
# ---------------------------------------------------------------------------


class UploadResponse(BaseModel):
    file_id: str
    filename: str
    size: int
