"""
sio.py
======
Shared Socket.IO server instance and helpers.

Kept separate from api.py to break the potential circular import: routers
can import ``emit_from_thread`` without pulling in the full app factory.
"""

from __future__ import annotations

import asyncio
import time
import socketio

# AsyncServer + ASGIApp is the correct pairing for uvicorn/ASGI deployments.
sio = socketio.AsyncServer(async_mode="asgi", cors_allowed_origins="*")

_loop: asyncio.AbstractEventLoop | None = None


def set_loop(loop: asyncio.AbstractEventLoop) -> None:
    """Capture the running event loop.  Called once during app lifespan startup."""
    global _loop
    _loop = loop


def emit_from_thread(event: str, data: dict) -> None:
    """
    Emit a Socket.IO event from a synchronous background thread.

    FastAPI BackgroundTasks run in a thread pool; this bridges them to the
    async Socket.IO server running on the main event loop via
    run_coroutine_threadsafe.
    """
    if _loop and not _loop.is_closed():
        time.sleep(0.2)  # Add some delay for observable sequential progress
        asyncio.run_coroutine_threadsafe(sio.emit(event, data), _loop)
