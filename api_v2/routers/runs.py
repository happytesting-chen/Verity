"""
routers.runs
======================
All endpoints related to audit run lifecycle.

Endpoints
---------
POST   /runs                    Trigger a new audit run (async background task)
GET    /runs                    List runs with optional status filter + pagination
GET    /runs/{run_id}           Retrieve a run summary (status, stats, context)
GET    /runs/{run_id}/report    Retrieve the full run report (all outcomes + evidence)
GET    /runs/{run_id}/checks    Retrieve check outcomes for a run (filterable)
GET    /runs/{run_id}/tools     Retrieve tool results for a run
DELETE /runs/{run_id}           Delete a run record

Background execution
--------------------
POST /runs returns 202 Accepted immediately and launches the pipeline in a
FastAPI BackgroundTask.  The run's status field transitions:

    queued → running → completed | failed

Poll GET /runs/{run_id} or GET /runs/{run_id}/report to check progress.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import JSONResponse

from core.models import AnalysisResult
from core.requests import AuditRunRequest
from core.responses import (
    AuditRunCreatedResponse,
    AuditRunListResponse,
    AuditRunSummaryResponse,
    CheckOutcomeResponse,
    FullRunResponse,
    ToolReportResponse,
)
from ai_services import ServiceManager
from store.models import RunRecord
from store.base import RunStore
from core.enums import RunStatus as RS
from pipeline.executor import run_pipeline
from serialisers.reports import serialise_audit_report, serialise_tool_report
from serialisers.run import serialise_full_run, serialise_run_summary
from sio import emit_from_thread
from prompts import AI_ANALYSIS_PROMPT

router = APIRouter(prefix="/runs", tags=["Audit Runs"])


# ---------------------------------------------------------------------------
# Store provider — injected by api.py at startup via set_store()
# ---------------------------------------------------------------------------

_store: RunStore | None = None


def set_store(store: RunStore) -> None:
    """Called once by create_app() to bind the store to this router."""
    global _store
    _store = store


def get_store() -> RunStore:
    if _store is None:
        raise RuntimeError("Run store has not been initialised.")
    return _store


# ---------------------------------------------------------------------------
# Agent Manager — injected by api.py at startup via set_manager()
# ---------------------------------------------------------------------------

_manager: ServiceManager | None = None


def set_manager(manager: ServiceManager) -> None:
    global _manager
    _manager = manager


def get_manager() -> ServiceManager:
    if _manager is None:
        raise RuntimeError("Agent Manager has not been initialised.")
    return _manager


# ---------------------------------------------------------------------------
# Background task
# ---------------------------------------------------------------------------


def _execute_run(run_id: str, context: dict, store: RunStore) -> None:
    """
    Background task: execute the full audit pipeline and update the RunRecord.

    Runs in a worker thread spawned by FastAPI BackgroundTasks.
    All mutations go through the store so concurrent reads stay consistent.
    Socket.IO progress events are pushed via emit_from_thread.
    """
    record = store.get(run_id)
    if record is None:
        return  # race condition — record deleted before task started

    record.status = RS.RUNNING
    record.started_at = datetime.now(timezone.utc)
    store.update(record)

    emit_from_thread(
        "progress",
        {
            "run_id": run_id,
            "stage": "started",
            "message": "Audit pipeline started",
            "progress": 0,
            "timestamp": record.started_at.isoformat(),
        },
    )

    def _on_progress(stage: str, message: str, progress: int) -> None:
        emit_from_thread(
            "progress",
            {
                "run_id": run_id,
                "stage": stage,
                "message": message,
                "progress": progress,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )

    try:
        tool_report, audit_report = run_pipeline(context, on_progress=_on_progress)
        record.tool_report = tool_report
        record.audit_report = audit_report

        _on_progress("analysis", "Running AI analysis on the audit report…", 92)
        ai_manager = get_manager()
        if ai_manager.is_available:
            prompt = AI_ANALYSIS_PROMPT.format(
                audit_summary=audit_report.summary(),
            )
            ai_response = ai_manager.chat(prompt)
            record.analysis_result = AnalysisResult(
                provider=ai_response.provider,
                model=ai_response.model,
                response=ai_response.content,
            )
        else:
            record.analysis_result = AnalysisResult(
                error="AI Agent is not available.",
            )
        _on_progress("analysis", "AI analysis complete", 95)

        record.status = RS.COMPLETED
        record.completed_at = datetime.now(timezone.utc)
        store.update(record)

        emit_from_thread(
            "progress",
            {
                "run_id": run_id,
                "stage": "done",
                "message": "Run Completed!",
                "progress": 100,
                "timestamp": record.completed_at.isoformat(),
            },
        )

        emit_from_thread(
            "run_complete",
            {
                "run_id": run_id,
                "status": str(RS.COMPLETED),
                "completed_at": record.completed_at.isoformat(),
            },
        )

    except Exception as exc:  # noqa: BLE001
        record.status = RS.FAILED
        record.completed_at = datetime.now(timezone.utc)
        record.error = f"{type(exc).__name__}: {exc}"
        store.update(record)
        # TODO log error
        emit_from_thread(
            "run_error",
            {
                "run_id": run_id,
                "error": record.error,
                "timestamp": record.completed_at.isoformat(),
            },
        )


# ---------------------------------------------------------------------------
# Shared helper
# ---------------------------------------------------------------------------


def _get_run_or_404(run_id: str, store: RunStore) -> RunRecord:
    record = store.get(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
    return record


# ---------------------------------------------------------------------------
# POST /runs
# ---------------------------------------------------------------------------


@router.post(
    "",
    status_code=202,
    response_model=AuditRunCreatedResponse,
    summary="Trigger a new audit run",
    description=(
        "Accepts target host details and credentials, creates a run record, "
        "and immediately launches the pipeline in a background task. "
        "Returns 202 with the run_id — poll GET /runs/{run_id} for status."
    ),
)
def create_run(
    request: AuditRunRequest,
    background_tasks: BackgroundTasks,
    store: Annotated[RunStore, Depends(get_store)],
) -> AuditRunCreatedResponse:
    run_id = str(uuid.uuid4())

    record = RunRecord(
        run_id=run_id,
        status=RS.QUEUED,
        initiated_by=request.initiated_by,
        context_snapshot=request.to_redacted_context(),
    )
    store.create(record)

    # Live context carries credentials — passed only to the background task.
    live_context = request.to_context()
    background_tasks.add_task(_execute_run, run_id, live_context, store)

    return AuditRunCreatedResponse(
        run_id=run_id,
        target=live_context.get("target"),
        status=RS.QUEUED,
        initiated_by=request.initiated_by,
        created_at=record.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        links={
            "self": f"/runs/{run_id}",
            "report": f"/runs/{run_id}/report",
            "checks": f"/runs/{run_id}/checks",
            "tools": f"/runs/{run_id}/tools",
        },
    )


# ---------------------------------------------------------------------------
# GET /runs
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=AuditRunListResponse,
    summary="List audit runs",
    description=(
        "Paginated list of audit runs, newest first. "
        "Filter by status: queued / running / completed / failed."
    ),
)
def list_runs(
    store: Annotated[RunStore, Depends(get_store)],
    offset: int = Query(default=0, ge=0, description="Records to skip."),
    limit: int = Query(default=100, ge=1, le=100, description="Page size (max 100)."),
    status: str | None = Query(default=None, description="Filter by run status."),
) -> AuditRunListResponse:
    total, page = store.list_runs(offset=offset, limit=limit, status=status)
    return AuditRunListResponse(
        total=total,
        offset=offset,
        limit=limit,
        runs=[serialise_run_summary(r) for r in page],
    )


# ---------------------------------------------------------------------------
# GET /runs/{run_id}
# ---------------------------------------------------------------------------


@router.get(
    "/{run_id}",
    response_model=AuditRunSummaryResponse,
    summary="Get run summary",
    description=(
        "Returns the run's current status, headline stats, and redacted context. "
        "Does not include per-check detail — use /report for that."
    ),
)
def get_run(
    run_id: str,
    store: Annotated[RunStore, Depends(get_store)],
) -> AuditRunSummaryResponse:
    return serialise_run_summary(_get_run_or_404(run_id, store))


# ---------------------------------------------------------------------------
# GET /runs/{run_id}/report
# ---------------------------------------------------------------------------


@router.get(
    "/{run_id}/report",
    response_model=FullRunResponse,
    summary="Get full run report",
    description=(
        "Complete run record: all tool results with prerequisite verdicts, "
        "and all check outcomes with evidence. "
        "Returns 202 if the run is still queued or in progress."
    ),
)
def get_report(
    run_id: str,
    store: Annotated[RunStore, Depends(get_store)],
):
    record = _get_run_or_404(run_id, store)
    response_body = serialise_full_run(record)

    if record.status in (RS.QUEUED, RS.RUNNING):
        return JSONResponse(status_code=202, content=response_body.model_dump())

    return response_body


# ---------------------------------------------------------------------------
# GET /runs/{run_id}/checks
# ---------------------------------------------------------------------------


@router.get(
    "/{run_id}/checks",
    response_model=list[CheckOutcomeResponse],
    summary="Get check outcomes for a run",
    description=(
        "Per-check outcomes. Filter by result (pass/fail/partial/manual/skipped) "
        "or category (IAM / Network / Governance / …)."
    ),
)
def get_check_outcomes(
    run_id: str,
    store: Annotated[RunStore, Depends(get_store)],
    result: str | None = Query(
        default=None, description="Filter by CheckResult value."
    ),
    category: str | None = Query(default=None, description="Filter by check category."),
) -> list[CheckOutcomeResponse]:
    record = _get_run_or_404(run_id, store)

    if record.audit_report is None:
        raise HTTPException(
            status_code=404,
            detail=f"Run '{run_id}' has no audit report yet (status={record.status}).",
        )

    outcomes = serialise_audit_report(record.audit_report).outcomes

    if result:
        outcomes = [o for o in outcomes if o.result == result]
    if category:
        outcomes = [o for o in outcomes if o.category.lower() == category.lower()]

    return outcomes


# ---------------------------------------------------------------------------
# GET /runs/{run_id}/tools
# ---------------------------------------------------------------------------


@router.get(
    "/{run_id}/tools",
    response_model=ToolReportResponse,
    summary="Get tool results for a run",
    description=(
        "Per-tool execution results: prerequisite verdicts and output keys produced."
    ),
)
def get_tool_results(
    run_id: str,
    store: Annotated[RunStore, Depends(get_store)],
) -> ToolReportResponse:
    record = _get_run_or_404(run_id, store)

    if record.tool_report is None:
        raise HTTPException(
            status_code=404,
            detail=f"Run '{run_id}' has no tool report yet (status={record.status}).",
        )

    return serialise_tool_report(record.tool_report)


# ---------------------------------------------------------------------------
# DELETE /runs/{run_id}
# ---------------------------------------------------------------------------


@router.delete(
    "/{run_id}",
    status_code=204,
    summary="Delete a run record",
    description=(
        "Permanently deletes the run record and all reports. "
        "Returns 409 if the run is currently in progress."
    ),
)
def delete_run(
    run_id: str,
    store: Annotated[RunStore, Depends(get_store)],
) -> None:
    record = _get_run_or_404(run_id, store)

    if record.status == RS.RUNNING:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Run '{run_id}' is currently running. "
                "Wait for it to complete before deleting."
            ),
        )

    store.delete(run_id)
