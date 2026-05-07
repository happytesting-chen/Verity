"""
routers.ai
==========
AI analysis endpoints.

Endpoints
---------
GET  /agent/status              Is the AI agent available, and which provider is active?
POST /agent/query               Ask a free-form question with optional audit context
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from store.base import RunStore
from store.models import RunRecord
from ai_services import ServiceManager

router = APIRouter(prefix="/agent", tags=["AI Agent"])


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
# Request / response schemas
# ---------------------------------------------------------------------------


class AIStatusResponse(BaseModel):
    available: bool
    provider: str | None


class QueryRequest(BaseModel):
    run_id: str
    question: str


# ---------------------------------------------------------------------------
# Shared helper
# ---------------------------------------------------------------------------


def _get_run_or_404(run_id: str, store: RunStore) -> RunRecord:
    record = store.get(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
    return record


# ---------------------------------------------------------------------------
# GET /agent/status
# ---------------------------------------------------------------------------


@router.get(
    "/status",
    response_model=AIStatusResponse,
    summary="AI engine status",
    description="Reports whether the AI engine is available and which provider is active.",
)
def get_status() -> AIStatusResponse:
    manager = get_manager()
    return AIStatusResponse(
        available=manager.is_available,
        provider=manager.active_provider if manager.is_available else None,
    )


# ---------------------------------------------------------------------------
# POST /agent/query
# ---------------------------------------------------------------------------


@router.post(
    "/query",
    summary="Ad-hoc AI query",
    description=(
        "Ask the AI engine a free-form question. "
        "Optionally supply an audit context dict to anchor the answer. "
        "Streams the response as plain text."
    ),
)
def query(
    request: QueryRequest,
    store: Annotated[RunStore, Depends(get_store)],
) -> StreamingResponse:
    manager = get_manager()
    if not manager.is_available:
        raise HTTPException(
            status_code=503,
            detail="AI Agent is not available. Configure an AI provider to enable AI chat.",
        )

    record = _get_run_or_404(request.run_id, store)
    audit_report = record.audit_report
    context = ""
    if audit_report is not None:
        context = "\n" + audit_report.summary()

    def generate():
        try:
            yield from manager.stream(request.question + context)
        except Exception as exc:
            yield f"AI Agent ({manager.active_provider}) query failed: {exc}"

    return StreamingResponse(generate(), media_type="text/plain")
