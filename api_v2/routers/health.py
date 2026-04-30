"""
routers.health
========================
Operational probes for load balancers, container orchestrators, and monitors.

Endpoints
---------
GET /health/live    Liveness  — is the process alive?
GET /health/ready   Readiness — is the store reachable?
GET /health/info    Build / version metadata
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from constants import APP_TITLE, VERSION
from store.memory import RunStore

router = APIRouter(prefix="/health", tags=["Health"])

_BOOT_TIME: datetime = datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Store provider
# ---------------------------------------------------------------------------

_store: RunStore | None = None


def set_store(store: RunStore) -> None:
    global _store
    _store = store


def get_store() -> RunStore:
    if _store is None:
        raise RuntimeError("Run store has not been initialised.")
    return _store


# ---------------------------------------------------------------------------
# Response schemas
# ---------------------------------------------------------------------------


class LivenessResponse(BaseModel):
    status: str


class ReadinessResponse(BaseModel):
    status: str
    store_ok: bool
    run_count: int


class InfoResponse(BaseModel):
    app: str
    version: str
    uptime_s: float
    booted_at: str


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/live", response_model=LivenessResponse, summary="Liveness probe")
def liveness() -> LivenessResponse:
    return LivenessResponse(status="ok")


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Readiness probe",
    description="Returns 200 when the store is reachable. Returns 503 if degraded.",
)
def readiness(
    store: Annotated[RunStore, Depends(get_store)],
) -> ReadinessResponse:
    try:
        run_count = len(store)  # type: ignore[arg-type]
        store_ok = True
    except Exception:  # noqa: BLE001
        run_count = -1
        store_ok = False

    return ReadinessResponse(
        status="ok" if store_ok else "degraded",
        store_ok=store_ok,
        run_count=run_count,
    )


@router.get("/info", response_model=InfoResponse, summary="Build and runtime metadata")
def info() -> InfoResponse:
    now = datetime.now(timezone.utc)
    return InfoResponse(
        app=str(APP_TITLE),
        version=VERSION,
        uptime_s=(now - _BOOT_TIME).total_seconds(),
        booted_at=_BOOT_TIME.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
