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

from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ai_services import ServiceManager

router = APIRouter(prefix="/agent", tags=["AI Agent"])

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
    question: str
    context: dict[str, Any] | None = None


class QueryResponse(BaseModel):
    answer: str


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
def query(request: QueryRequest) -> StreamingResponse:
    manager = get_manager()
    if not manager.is_available:
        raise HTTPException(
            status_code=503,
            detail="AI Agent is not available. Configure an AI provider to enable AI chat.",
        )

    # TODO FIXME update context (refer to old API)
    ctx_str = ""
    if request.context:
        vulns = request.context.get("vulnerabilities", {})
        ctx_str = (
            f"\n\nContext — Target: {request.context.get('target')}, "
            f"Findings: {vulns.get('total', 0)} "
            f"(Critical: {vulns.get('critical', 0)})"
        )

    def generate():
        try:
            yield from manager.stream(request.question + ctx_str)
        except Exception as exc:
            yield f"AI Agent ({manager.active_provider}) query failed: {exc}"

    return StreamingResponse(generate(), media_type="text/plain")
