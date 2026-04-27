"""
routers.ai
==========
AI analysis endpoints.

Endpoints
---------
GET  /agent/status              Is the AI agent available, and which provider is active?
POST /agent/analyse             Run full AI analysis over a completed audit result dict
POST /agent/query               Ask a free-form question with optional audit context
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ai_services import ServiceManager
from prompts import AI_ANALYSIS_PROMPT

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


class AnalyseRequest(BaseModel):
    audit_results: dict[str, Any]


class AnalyseResponse(BaseModel):
    provider: str | None
    model: str | None
    raw_response: str | None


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
# POST /agent/analyse
# ---------------------------------------------------------------------------


@router.post(
    "/analyse",
    response_model=AnalyseResponse,
    summary="Analyse audit results",
    description=(
        "Runs a full AI-powered audit analysis over the supplied "
        "audit result dict. Returns executive summary, top findings, attack "
        "chain analysis, remediation roadmap, OWASP IoT mapping, and risk score."
    ),
)
def analyse(request: AnalyseRequest) -> AnalyseResponse:
    manager = get_manager()
    if not manager.is_available:
        raise HTTPException(
            status_code=503,
            detail="AI Agent is not available. Configure an AI provider to enable AI analysis.",
        )

    # TODO FIXME refer to old api approach and prompt
    audit_results = request.audit_results
    vulns = audit_results.get("vulnerabilities", {})
    scan = audit_results.get("scan", {})
    findings = vulns.get("findings", [])
    target = audit_results.get("target", "unknown")

    if not manager.is_available or not findings:
        return AnalyseResponse()

    # Construct compact prompt
    findings_text = "\n".join(
        f"- [{f['severity']}] {f.get('cve_id','MISC')} | {f['description']} "
        f"(CVSS {f.get('cvss', 'N/A')})"
        for f in findings[:20]
    )
    services = []
    for host in scan.get("hosts", []):
        for port_info in host.get("ports", []):
            services.append(
                {
                    "service": port_info.get("service", ""),
                    "port": port_info["port"],
                }
            )
    services_text = ", ".join(f"{s['service']}:{s['port']}" for s in services)
    host_count = len(scan.get("hosts", []))
    os_info = (
        ", ".join(
            h.get("os", {}).get("name", "unknown")
            for h in scan.get("hosts", [])
            if h.get("os")
        )
        or "unknown"
    )

    prompt = AI_ANALYSIS_PROMPT.format(
        target=target,
        host_count=host_count,
        os_info=os_info,
        services_text=services_text,
        findings_text=findings_text,
    )
    try:
        ai_response = manager.chat(prompt)
        return AnalyseResponse(
            provider=ai_response.provider,
            model=ai_response.model,
            raw_response=ai_response.content,
        )
    except Exception as exc:
        # logger.error(f"AI service provider ({manager.active_provider}) call failed: {exc}")
        return AnalyseResponse()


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
