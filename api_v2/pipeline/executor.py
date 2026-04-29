"""
pipeline.executor
=====================
``run_pipeline()`` — the single function that the API layer calls to execute
a full audit.  It owns all framework wiring so that the router stays thin.

Responsibilities
----------------
1. Build the ToolRegistry from the registered tool catalogue.
2. Run the ToolOrchestrator with the caller-supplied context.
3. Build the CheckRegistry from the registered check catalogue.
4. Run the CheckOrchestrator with the outputs produced by step 2.
5. Return (ToolReport, AuditReport).

Extending
---------
To add new tools or checks, add them to ``_build_tool_registry()`` and
``_build_check_registry()`` respectively.  No other file needs to change.
"""

from __future__ import annotations

from typing import Any, Callable

from core.orchestrators import CheckOrchestrator, ToolOrchestrator
from core.reports import AuditReport, ToolReport
from pipeline.registries import build_check_registry, build_tool_registry

from routers.upload import file_registry

# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def run_pipeline(
    context: dict[str, Any],
    on_progress: Callable[[str, str, int], None] | None = None,
) -> tuple[ToolReport, AuditReport]:
    """
    Execute the full two-layer audit pipeline.

    Parameters
    ----------
    context : dict[str, Any]
        Runtime context dict built from the API request (includes credentials).
        This dict is used exclusively within this call and is never stored.
    on_progress : callable | None
        Optional ``(stage, message, progress_pct)`` callback invoked at key
        pipeline milestones.  Used by the Socket.IO layer to push live progress
        events to subscribed clients.

    Returns
    -------
    (ToolReport, AuditReport)
        Both framework report objects, populated with full results.

    Raises
    ------
    Exception
        Any unhandled exception bubbles up to the background task handler
        in the router, which records it on the RunRecord and marks the run FAILED.
    """

    def _emit(stage: str, message: str, progress: int) -> None:
        if on_progress:
            on_progress(stage, message, progress)

    # Layer 1 — collect raw data
    _emit("tools", "Running tool layer…", 5)
    tool_registry = build_tool_registry()
    tool_orchestrator = ToolOrchestrator(
        tool_registry, context=context, file_registry=file_registry
    )
    audit_inputs, tool_report = tool_orchestrator.run()
    _emit("tools", "Tool layer complete", 50)

    # Layer 2 — evaluate checks against collected data
    _emit("checks", "Running check layer…", 55)
    check_registry = build_check_registry()
    check_orchestrator = CheckOrchestrator(
        check_registry,
        context=context,
        file_registry=file_registry,
        inputs=audit_inputs,
    )
    audit_report = check_orchestrator.run()
    _emit("checks", "Check layer complete", 95)

    return tool_report, audit_report
