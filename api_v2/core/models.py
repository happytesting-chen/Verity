"""
core.models
===========================
Pure data structures:

    InputSpec         — declares a single input required (or optional) by an
                        AuditCheck

    Evidence          — a single piece of evidence captured during an AuditCheck
                        execution.

    CheckOutcome      — immutable-by-convention result of executing one AuditCheck

    PrerequisiteSpec  — declares one prerequisite that must be satisfied
                        before a tool is allowed to execute.

    ToolResult        — the complete, immutable outcome of one tool execution,
                        including per-prerequisite verdicts, the raw output
                        payload, and any error detail.

None of these classes contain business logic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from core.enums import (
    CheckResult,
    InputKind,
    PrerequisiteStatus,
    ToolStatus,
)

# ---------------------------------------------------------------------------
# InputSpec  — declares one input a check needs before it can execute
# ---------------------------------------------------------------------------


@dataclass
class InputSpec:
    """
    Declares a single input required (or optional) by an AuditCheck.

    Parameters
    ----------
    name : str
        Logical key used to retrieve the value inside ``execute(inputs)``.
    kind : InputKind
        Whether this comes from a tool, a file upload, or another check.
    description : str
        Human-readable description shown in check summaries and docs.
    required : bool
        When ``False`` the check may still run even if this input is absent.
    dependency_check_id : str | None
        For ``InputKind.DEPENDENCY`` only: the ``check_id`` whose
        ``CheckOutcome`` will be injected under ``name``.
    """

    name: str
    kind: InputKind
    description: str = ""
    required: bool = True
    dependency_check_id: str | None = None  # only used when kind == DEPENDENCY

    def __repr__(self) -> str:
        dep = (
            f", depends_on={self.dependency_check_id!r}"
            if self.dependency_check_id
            else ""
        )
        return f"InputSpec({self.name!r}, {self.kind.value}{dep})"


# ---------------------------------------------------------------------------
# Evidence  — one captured piece of supporting data
# ---------------------------------------------------------------------------


@dataclass
class Evidence:
    """
    A single piece of evidence captured during an AuditCheck execution.

    Parameters
    ----------
    label : str
        Short identifier for this evidence item (e.g. ``"weak_tls_entries"``).
    value : Any
        The raw evidence payload — a string, dict, list, bytes, etc.
    source : str
        Where this came from: a tool name, file path, or API endpoint.
    captured_at : datetime
        UTC timestamp set automatically at construction.
    """

    label: str
    value: Any
    source: str = ""
    captured_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __repr__(self) -> str:
        preview = repr(self.value)
        if len(preview) > 80:
            preview = preview[:77] + "..."
        return f"Evidence({self.label!r}, source={self.source!r}, value={preview})"


# ---------------------------------------------------------------------------
# CheckOutcome  — the complete result produced after one check executes
# ---------------------------------------------------------------------------


@dataclass
class CheckOutcome:
    """
    Immutable-by-convention result of executing one AuditCheck.

    Produced by ``AuditCheck.run()`` and stored in ``AuditReport``.

    Parameters
    ----------
    check_id : str
        Matches the originating ``AuditCheck.check_id``.
    result : CheckResult
        The final verdict for this check.
    evidence : list[Evidence]
        All evidence items captured during execution.
    notes : str
        Free-text annotation — error messages, manual instructions, caveats.
    executed_at : datetime
        UTC timestamp set automatically at construction.
    resolved_inputs : dict[str, Any]
        Snapshot of the input dict passed into ``execute()`` for traceability.
    """

    check_id: str
    result: CheckResult
    evidence: list[Evidence] = field(default_factory=list)
    notes: str = ""
    executed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_inputs: dict[str, Any] = field(default_factory=dict)

    # ---- Convenience properties --------------------------------------------

    @property
    def passed(self) -> bool:
        """``True`` iff result is PASS."""
        return self.result == CheckResult.PASS

    @property
    def needs_attention(self) -> bool:
        """``True`` iff result requires any follow-up (FAIL, PARTIAL, MANUAL)."""
        return self.result in (
            CheckResult.FAIL,
            CheckResult.PARTIAL,
            CheckResult.MANUAL,
        )

    # ---- Mutation helper (called inside execute()) -------------------------

    def add_evidence(self, label: str, value: Any, source: str = "") -> None:
        """Append an Evidence item. Prefer this over direct list mutation."""
        self.evidence.append(Evidence(label=label, value=value, source=source))

    def __repr__(self) -> str:
        return (
            f"CheckOutcome(id={self.check_id!r}, result={self.result.value}, "
            f"evidence_count={len(self.evidence)})"
        )


# ---------------------------------------------------------------------------
# PrerequisiteSpec
# ---------------------------------------------------------------------------


@dataclass
class PrerequisiteSpec:
    """
    Declares a single prerequisite that must be satisfied before a tool runs.

    Parameters
    ----------
    name : str
        Short logical identifier shown in logs and reports
        (e.g. ``"network_reachable"``, ``"credentials_present"``).
    description : str
        Human-readable explanation of what is being verified.
    required : bool
        When ``True`` (default), failure blocks execution and produces a
        SKIPPED ``ToolResult``.
        When ``False``, failure is recorded as a warning but the tool
        still runs.
    """

    name: str
    description: str = ""
    required: bool = True

    def __repr__(self) -> str:
        req = "required" if self.required else "optional"
        return f"PrerequisiteSpec({self.name!r}, {req})"


# ---------------------------------------------------------------------------
# PrerequisiteOutcome  — result of evaluating one PrerequisiteSpec
# ---------------------------------------------------------------------------


@dataclass
class PrerequisiteOutcome:
    """
    The verdict for a single prerequisite check.

    Produced inside ``AuditTool.check_prerequisites()`` and stored on
    ``ToolResult.prerequisite_outcomes``.
    """

    spec: PrerequisiteSpec
    status: PrerequisiteStatus
    detail: str = ""  # Optional human-readable explanation

    @property
    def satisfied(self) -> bool:
        return self.status == PrerequisiteStatus.SATISFIED

    def __repr__(self) -> str:
        return (
            f"PrerequisiteOutcome({self.spec.name!r}, "
            f"{self.status.value}"
            + (f", detail={self.detail!r}" if self.detail else "")
            + ")"
        )


# ---------------------------------------------------------------------------
# ToolResult
# ---------------------------------------------------------------------------


@dataclass
class ToolResult:
    """
    Complete, immutable result of executing one ``AuditTool``.

    Consumed by ``ToolOrchestrator``, which merges all successful outputs
    into the ``inputs`` dict passed to ``AuditRunner``.

    Parameters
    ----------
    tool_id : str
        Matches the originating ``AuditTool.tool_id``.
    status : ToolStatus
        Overall execution verdict.
    outputs : dict[str, Any]
        Named output values produced by the tool.
        Keys must match the ``output_keys`` declared on the tool so that
        the orchestrator can map them into the audit-runner ``inputs`` dict.
    prerequisite_outcomes : list[PrerequisiteOutcome]
        One entry per ``PrerequisiteSpec`` evaluated during the pre-run check.
    error : str
        Populated on ``ToolStatus.FAILED``; empty otherwise.
    executed_at : datetime
        UTC timestamp set automatically at construction.
    """

    tool_id: str
    status: ToolStatus
    outputs: dict[str, Any] = field(default_factory=dict)
    prerequisite_outcomes: list[PrerequisiteOutcome] = field(default_factory=list)
    error: str = ""
    executed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # ---- Convenience properties --------------------------------------------

    @property
    def succeeded(self) -> bool:
        return self.status == ToolStatus.SUCCESS

    @property
    def unsatisfied_prerequisites(self) -> list[PrerequisiteOutcome]:
        """Return prerequisite outcomes that were not satisfied."""
        return [p for p in self.prerequisite_outcomes if not p.satisfied]

    def __repr__(self) -> str:
        return (
            f"ToolResult(tool_id={self.tool_id!r}, status={self.status.value}, "
            f"outputs={list(self.outputs.keys())})"
        )
