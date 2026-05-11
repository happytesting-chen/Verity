"""
api.py
======
Top-level FastAPI application for the two-layer security audit pipeline.

Startup
-------
    uvicorn api:app --host {LISTEN_HOST} --port {LISTEN_PORT} --reload

OpenAPI docs
    http://localhost:8000/docs    Swagger UI

Architecture
------------
This file is intentionally thin — it only:
  1. Creates the FastAPI app instance.
  2. Instantiates the run store (swap MemoryRunStore for a DB-backed store here).
  3. Injects the store into every router via each router's set_store() setter.
  4. Registers all routers with their URL prefixes.
  5. Attaches global exception handlers and CORS middleware.

Replacing the store
-------------------
Implement AbstractRunStore (api/store/memory.py) with a DB-backed class, then
pass an instance of it to create_app(store=...). No other file needs changing.
"""

from __future__ import annotations

import asyncio
import logging
import os
import traceback

import socketio as socketio_lib
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager

from constants import (
    APP_DESCRIPTION,
    APP_TITLE,
    LISTEN_HOST,
    LISTEN_PORT,
    REPORT_DIR,
    UPLOAD_DIR,
    VERSION,
)
from store.base import RunStore

# ---------------------------------------------------------------------------
# Agent logging — route portal agent output to the terminal
# ---------------------------------------------------------------------------


def _configure_agent_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s [%(levelname)-8s] %(name)s — %(message)s",
            datefmt="%H:%M:%S",
        )
    )
    for name in (
        "portal.agent_explorer",
        "portal.agent_vuln_tester",
        "portal.agent_endpoint_discovery",
    ):
        log = logging.getLogger(name)
        log.setLevel(logging.DEBUG)
        if not log.handlers:
            log.addHandler(handler)
        log.propagate = False


_configure_agent_logging()
from store.file import FileRunStore
from routers import runs, checks, tools, health, upload, agent, discover
from ai_services import ServiceManager
from sio import sio, set_loop

# ---------------------------------------------------------------------------
# Store reference — kept at module level so Socket.IO handlers can read it
# ---------------------------------------------------------------------------

_store_ref: RunStore | None = None


# ---------------------------------------------------------------------------
# Socket.IO event handlers
# ---------------------------------------------------------------------------


@sio.on("connect")
async def _on_connect(sid: str, environ: dict) -> None:
    await sio.emit("connected", {"message": "Connected to Celos audit engine"}, to=sid)


@sio.on("subscribe")
async def _on_subscribe(sid: str, data: dict) -> None:
    """
    Client sends {"run_id": "<uuid>"} to subscribe to a run's progress events.
    Responds with the run's current status, or an error if the run is unknown.
    """
    run_id = data.get("run_id")
    if not run_id or _store_ref is None:
        return
    record = _store_ref.get(run_id)
    if record:
        await sio.emit(
            "subscribed",
            {"run_id": run_id, "status": repr(record.status)},
            to=sid,
        )


# ---------------------------------------------------------------------------
# Startup / shutdown hooks
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):
    os.makedirs(REPORT_DIR, exist_ok=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    set_loop(asyncio.get_running_loop())
    print(f"{APP_TITLE} started.  Docs → http://localhost:{LISTEN_PORT}/docs")

    yield

    print(f"{APP_TITLE} shutting down.")


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------


def create_app(store: RunStore | None = None) -> FastAPI:
    """
    Create and configure the FastAPI application.

    Parameters
    ----------
    store : AbstractRunStore | None
        Run store instance injected into all routers.
        Defaults to MemoryRunStore. Pass a different implementation for
        production deployments or test isolation.
    """
    global _store_ref
    _store = store or FileRunStore()
    _store_ref = _store

    app = FastAPI(
        title=APP_TITLE,
        version=VERSION,
        description=APP_DESCRIPTION,
        docs_url="/docs",
        redoc_url=None,
        lifespan=lifespan,
    )

    # ---- CORS ---------------------------------------------------------------
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],  # tighten for production
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ---- Inject store into every router that needs it ----------------------
    runs.set_store(_store)
    agent.set_store(_store)
    health.set_store(_store)
    # checks and tools routers are stateless (read-only catalogue)

    # ---- Initialise AI engine and inject into routers that need it ---------
    _manager = ServiceManager()
    agent.set_manager(_manager)
    runs.set_manager(_manager)

    # ---- Mount routers -----------------------------------------------------
    app.include_router(runs.router, prefix="/api")
    app.include_router(checks.router, prefix="/api")
    app.include_router(tools.router, prefix="/api")
    app.include_router(health.router, prefix="/api")
    app.include_router(upload.router, prefix="/api")
    app.include_router(agent.router, prefix="/api")
    app.include_router(discover.router, prefix="/api")

    # ---- Root → docs --------------------------------------------------------
    @app.get("/", include_in_schema=False)
    def _root():
        from fastapi.responses import RedirectResponse

        return RedirectResponse(url="/docs")

    # ---- Global exception handlers -----------------------------------------

    @app.exception_handler(ValueError)
    async def _value_error(request: Request, exc: ValueError):
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        traceback.print_exc()
        return JSONResponse(
            status_code=500,
            content={"detail": "An unexpected internal error occurred."},
        )

    return app


# ---------------------------------------------------------------------------
# Module-level app instance — Socket.IO ASGI wrapper used by uvicorn
# ---------------------------------------------------------------------------

# socketio.ASGIApp intercepts /socket.io/ traffic; all other requests are
# forwarded to the inner FastAPI app unchanged.
_fastapi_app = create_app()
app = socketio_lib.ASGIApp(sio, _fastapi_app)


# ---------------------------------------------------------------------------
# CLI entry point  (python api.py)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "api:app", host=LISTEN_HOST, port=LISTEN_PORT, reload=True, log_level="info"
    )
