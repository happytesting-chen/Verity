"""
core.orchestrator
================================================
ToolOrchestrator  — the single entry point that runs all registered tools
                    before handing control to ``AuditRunner``.

CheckOrchestrator — Executes registered checks in topological (dependency) order.

ToolOrchestrator Responsibilities
---------------------------------
* Accept a ``ToolRegistry`` and an optional explicit execution order.
* When no order is given, derive a safe order automatically by inspecting
  which tools produce outputs that other tools depend on (inter-tool
  dependencies declared via ``depends_on_tool_ids``).
* Run each tool in order, passing a shared ``context`` dict.
* Collect ``ToolResult`` objects into a ``ToolReport``.
* Merge all successful outputs into a flat ``inputs`` dict.
* Return ``(inputs_dict, ToolReport)`` so the caller can pass
  ``inputs_dict`` directly to ``CheckOrchestrator()``.

CheckOrchestrator Responsibilities
----------------------------------
* Validate that all declared ``DEPENDENCY`` inputs refer to registered checks.
* Detect and reject dependency cycles (Kahn's algorithm).
* Execute checks in safe order, passing prior outcomes to downstream checks.
* Return a completed ``AuditReport``.

Inter-tool dependencies
-----------------------
If tool B needs the output of tool A as part of its context, declare:

    class ToolB(AuditTool):
        depends_on_tool_ids = ["TOOL-IAM-001"]

The orchestrator performs a topological sort and ensures A runs before B.
The *output dict* of A (if it succeeded) is merged into ``context`` before
B executes, so B can read A's values from ``context``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from core.base import AuditCheck, AuditTool
from core.enums import ToolStatus
from core.models import CheckOutcome, ToolResult
from core.reports import AuditReport, ToolReport
from core.registry.file_registry import FileRegistry
from core.registry.tool_registry import ToolRegistry
from core.registry.check_registry import CheckRegistry


class ToolOrchestrator:
    """
    Runs all registered tools in dependency order and produces an
    ``inputs`` dict ready for ``AuditRunner``.

    Parameters
    ----------
    registry : ToolRegistry
        The populated registry of tools to execute.
    context : dict[str, Any]
        Runtime context passed to every tool's ``prerequisite_checks()``
        and ``execute()`` methods.  Typically holds hostnames, credentials,
        environment flags, file paths, etc.
        Successful tool outputs are merged into a *copy* of this dict so
        downstream tools can read upstream results from their context.
    file_registry : FileRegistry
        The file registry that keep tracked of user-uploaded content

    Usage
    -----
    >>> orchestrator = ToolOrchestrator(registry, context={"iam_host": "..."})
    >>> audit_inputs, tool_report = orchestrator.run()
    >>> print(tool_report.summary())
    >>> audit_report = AuditRunner().register(...).run(audit_inputs)
    """

    def __init__(
        self,
        registry: ToolRegistry,
        context: dict[str, Any],
        file_registry: FileRegistry,
    ) -> None:
        self._registry = registry
        self._context = dict(context or {})
        self._file_registry = file_registry

    # ---- Topological sort --------------------------------------------------

    def _topological_order(self) -> list[AuditTool]:
        """
        Return tools in an order where every declared dependency runs first.

        Uses Kahn's algorithm (same pattern as AuditRunner).

        Raises
        ------
        ValueError
            If a ``depends_on_tool_ids`` entry references an unknown tool_id.
        RuntimeError
            If a circular inter-tool dependency is detected.
        """
        tools = {t.tool_id: t for t in self._registry.all_tools}

        in_degree: dict[str, int] = {tid: 0 for tid in tools}
        dependents: dict[str, list[str]] = {tid: [] for tid in tools}

        for tid, tool in tools.items():
            for dep_id in getattr(tool, "depends_on_tool_ids", []):
                if dep_id not in tools:
                    raise ValueError(
                        f"Tool {tid!r} declares a dependency on unknown "
                        f"tool_id {dep_id!r}."
                    )
                in_degree[tid] += 1
                dependents[dep_id].append(tid)

        queue: list[str] = [tid for tid, deg in in_degree.items() if deg == 0]
        ordered: list[AuditTool] = []

        while queue:
            tid = queue.pop(0)
            ordered.append(tools[tid])
            for dep_tid in dependents[tid]:
                in_degree[dep_tid] -= 1
                if in_degree[dep_tid] == 0:
                    queue.append(dep_tid)

        if len(ordered) != len(tools):
            cycle_ids = {tid for tid, deg in in_degree.items() if deg > 0}
            raise RuntimeError(
                f"Circular dependency detected among tools: {cycle_ids}."
            )

        return ordered

    # ---- Execution ---------------------------------------------------------

    def run(self) -> tuple[dict[str, Any], ToolReport]:
        """
        Execute all registered tools in dependency order.

        Each tool receives a context dict that is progressively enriched
        with the outputs of preceding successful tools, enabling downstream
        tools to read upstream results from ``context``.

        Returns
        -------
        inputs : dict[str, Any]
            Flat mapping of output_key → value from every successful tool.
            Pass this directly to ``AuditRunner.run()``.
        report : ToolReport
            Full execution record including per-tool results, prerequisite
            verdicts, and a formatted summary.
        """
        started_at = datetime.now(timezone.utc)
        live_context = dict(self._context)  # mutable working copy
        results: dict[str, ToolResult] = {}
        inputs: dict[str, Any] = {}

        for tool in self._topological_order():
            result = tool.run(live_context, self._file_registry)
            results[tool.tool_id] = result

            if result.status == ToolStatus.SUCCESS:
                # Merge outputs into both the running inputs dict and the
                # context so downstream tools can read them
                inputs.update(result.outputs)
                live_context.update(result.outputs)

        return inputs, ToolReport(
            results=results,
            tools={t.tool_id: t for t in self._registry.all_tools},
            started_at=started_at,
        )

    def __repr__(self) -> str:
        return f"ToolOrchestrator(registry={self._registry!r})"


class CheckOrchestrator:
    """
    Orchestrates the execution of a collection of ``AuditCheck`` instances.

    Parameters
    ----------
    registry : CheckRegistry
        The populated registry of checks to execute.
    context : dict[str, Any]
        Runtime context passed to every check's ``execute()`` methods. Typically
        holds hostnames, credentials, environment flags, file paths, etc.
    file_registry : FileRegistry
        The file registry that keep tracked of user-uploaded content
    inputs : dict[str, Any]
        Flat mapping of input name → value (tool outputs, parsed file data, context).
        Dependency inputs are resolved automatically from prior outcomes.

    Usage
    -----
    >>> orchestrator = CheckOrchestrator(registry, inputs={"password_policy": {...}, "privileged_accounts": [...]})
    >>> report = orchestrator.run()
    >>> print(report.summary())
    """

    def __init__(
        self,
        registry: CheckRegistry,
        context: dict[str, Any],
        file_registry: FileRegistry,
        inputs: dict[str, Any] | None = None,
    ) -> None:
        self._registry = registry
        self._context = dict(context or {})
        self._file_registry = file_registry
        self._inputs = dict(inputs or {})

    # ---- Topological sort ---------------------------------------------------

    def _topological_order(self) -> list[AuditCheck]:
        """
        Return checks sorted so every dependency executes before its dependents.

        Uses Kahn's algorithm (BFS over in-degree counts).

        Raises
        ------
        ValueError
            If a dependency references an unknown ``check_id``.
        RuntimeError
            If a dependency cycle is detected.
        """
        checks = {c.check_id: c for c in self._registry.all_checks}

        in_degree: dict[str, int] = {cid: 0 for cid in checks}
        dependents: dict[str, list[str]] = {cid: [] for cid in checks}

        for cid, check in checks.items():
            for dep_id in check.dependency_ids:
                if dep_id not in checks:
                    raise ValueError(
                        f"Check {cid!r} declares a dependency on {dep_id!r}, "
                        "which is not registered with this orchestrator."
                    )
                in_degree[cid] += 1
                dependents[dep_id].append(cid)

        queue: list[str] = [cid for cid, deg in in_degree.items() if deg == 0]
        ordered: list[AuditCheck] = []

        while queue:
            cid = queue.pop(0)
            ordered.append(checks[cid])
            for dependent_cid in dependents[cid]:
                in_degree[dependent_cid] -= 1
                if in_degree[dependent_cid] == 0:
                    queue.append(dependent_cid)

        if len(ordered) != len(checks):
            cycle_ids = {cid for cid, deg in in_degree.items() if deg > 0}
            raise RuntimeError(
                f"Dependency cycle detected among checks: {cycle_ids}. "
                "Review the dependency_check_id declarations in these checks."
            )

        return ordered

    # ---- Execution ----------------------------------------------------------

    def run(self) -> AuditReport:
        """
        Execute all registered checks in dependency order.

        Returns
        -------
        AuditReport
            Aggregated results with filtering helpers and a formatted summary.
        """
        started_at = datetime.now(timezone.utc)
        ordered = self._topological_order()
        live_context = dict(self._context)  # mutable working copy
        live_inputs = dict(self._inputs)  # mutable working copy
        outcomes: dict[str, CheckOutcome] = {}

        for check in ordered:
            outcomes[check.check_id] = check.run(
                live_context, live_inputs, outcomes, self._file_registry
            )

        return AuditReport(
            outcomes=outcomes,
            checks={c.check_id: c for c in self._registry.all_checks},
            started_at=started_at,
        )

    # ---- Introspection ------------------------------------------------------

    def __repr__(self) -> str:
        return f"CheckOrchestrator(registry={self._registry!r})"
