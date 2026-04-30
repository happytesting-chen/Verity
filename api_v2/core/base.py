"""
core.base
==========================
"""

from __future__ import annotations

import textwrap
from abc import ABC, abstractmethod
from typing import Any, Generator

from core.registry.file_registry import FileRegistry
from core.enums import (
    CheckResult,
    InputKind,
    PrerequisiteStatus,
    Severity,
    ToolStatus,
)
from core.models import (
    CheckOutcome,
    InputSpec,
    PrerequisiteOutcome,
    PrerequisiteSpec,
    ToolResult,
)

# ---------------------------------------------------------------------------
# Abstract base for checks
# ---------------------------------------------------------------------------


class AuditCheck(ABC):
    """
    Abstract base class that every concrete AuditCheck must inherit from.

    This module owns the *execution lifecycle* of a single check:
    can_run → resolve_inputs → execute (abstract) → CheckOutcome

    It deliberately contains no business logic; that lives entirely in
    the concrete subclasses under ``api/checks/``.

    Subclass this, declare class attributes, and implement ``execute()``.

    Class attributes
    ----------------
    check_id : str
        Unique identifier, e.g. ``"NET-001"``.  **Must** be non-empty.
    title : str
        Short human-readable name shown in reports.
    description : str
        What requirement or control this check verifies.
    section : str
        Section number of reference document that this check belongs.
        This field can be used for check grouping and displaying.
    section_label: str
        Section title
    category : str
        Grouping label used for report filtering (e.g. ``"IAM"``, ``"Network"``).
    severity : Severity
        Severity level (i.e. ``informational | low | medium | high | critical``)
    references : list[str]
        CIS / NIST / CVE or internal policy references.
    input_specs : list[InputSpec]
        Every input (tool output, file upload, or inter-check dependency)
        that this check needs.  Declare here; the runner resolves them.

    Minimal subclass example
    ------------------------
    >>> class TLSVersionCheck(AuditCheck):
    ...     check_id    = "NET-001"
    ...     title       = "TLS version must be >= 1.2"
    ...     description = "Verifies that no service accepts TLS < 1.2."
    ...     category    = "Network"
    ...     input_specs = [
    ...         InputSpec("tls_scan", InputKind.TOOL_OUTPUT,
    ...                   description="Output of ssl-scan or testssl.sh"),
    ...     ]
    ...
    ...     def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
    ...         outcome = self.new_outcome(inputs)
    ...         scan    = inputs["tls_scan"]
    ...         weak    = [e for e in scan["entries"] if e["version"] < "TLSv1.2"]
    ...         if weak:
    ...             outcome.result = CheckResult.FAIL
    ...             outcome.add_evidence("weak_tls_entries", weak, source="ssl-scan")
    ...         else:
    ...             outcome.result = CheckResult.PASS
    ...             outcome.add_evidence("tls_entries", scan["entries"], source="ssl-scan")
    ...         return outcome
    """

    # ---- Class-level declarations — override in every subclass ------------

    check_id: str = ""  # REQUIRED — must be unique across the registry
    title: str = ""
    description: str = ""
    category: str = "General"
    cls_level: int
    section: str = ""
    section_label: str = ""
    severity: Severity = Severity.MEDIUM
    references: list[str] = []
    input_specs: list[InputSpec] = []

    # -----------------------------------------------------------------------

    def __init_subclass__(cls, **kwargs: Any) -> None:
        """Enforce that every concrete subclass declares a non-empty check_id."""
        super().__init_subclass__(**kwargs)
        # ABC itself and any intermediate abstract classes may omit check_id
        if not getattr(cls, "__abstractmethods__", None) and not cls.check_id:
            raise TypeError(f"{cls.__name__} must define a non-empty `check_id`.")

    # ---- Dependency introspection -----------------------------------------

    @property
    def dependency_ids(self) -> list[str]:
        """
        Return the ``check_id`` values this check depends on.

        Derived automatically from ``input_specs`` — no manual declaration needed.
        """
        return [
            s.dependency_check_id
            for s in self.input_specs
            if s.kind == InputKind.DEPENDENCY and s.dependency_check_id
        ]

    # ---- Execution lifecycle (called by AuditRunner) ----------------------

    def new_outcome(
        self, resolved_inputs: dict[str, Any] | None = None
    ) -> CheckOutcome:
        """
        Factory for a blank ``CheckOutcome`` in PENDING state.

        Call this at the top of ``execute()`` to initialise the outcome object.
        """
        return CheckOutcome(
            check_id=self.check_id,
            result=CheckResult.PENDING,
            resolved_inputs=resolved_inputs or {},
        )

    def can_run(
        self,
        context: dict[str, Any],
        available_inputs: dict[str, Any],
        prior_outcomes: dict[str, CheckOutcome],
    ) -> tuple[bool, list[str]]:
        """
        Validate that all *required* inputs are present.

        Returns
        -------
        (True, [])
            Ready to execute.
        (False, missing_names)
            Cannot execute; ``missing_names`` lists the absent required inputs.
        """
        missing: list[str] = []
        for spec in self.input_specs:
            if not spec.required:
                continue
            if spec.kind == InputKind.DEPENDENCY:
                outcome = prior_outcomes.get(spec.dependency_check_id)  # type: ignore[arg-type]
                if outcome is None or outcome.result == CheckResult.SKIPPED:
                    missing.append(spec.name)
            elif spec.kind == InputKind.CONTEXT or spec.kind == InputKind.FILE_UPLOAD:
                if spec.name not in context:
                    missing.append(spec.name)
            elif spec.name not in available_inputs:
                missing.append(spec.name)
        return (len(missing) == 0, missing)

    def resolve_inputs(
        self,
        context: dict[str, Any],
        available_inputs: dict[str, Any],
        prior_outcomes: dict[str, CheckOutcome],
        file_registry: FileRegistry,
    ) -> dict[str, Any]:
        """
        Build the concrete ``inputs`` dict that will be passed to ``execute()``.

        Tool / file inputs are forwarded as-is.
        Dependency inputs are injected as the full ``CheckOutcome`` object so the
        check logic can inspect ``.result``, ``.evidence``, or ``.resolved_inputs``.
        """
        resolved: dict[str, Any] = {}
        for spec in self.input_specs:
            if spec.kind == InputKind.DEPENDENCY:
                outcome = prior_outcomes.get(spec.dependency_check_id)  # type: ignore[arg-type]
                if outcome is not None:
                    resolved[spec.name] = outcome
            elif spec.kind == InputKind.CONTEXT:
                value = context.get(spec.name)
                if value is not None:
                    resolved[spec.name] = value
            elif spec.kind == InputKind.FILE_UPLOAD:
                file_id = context.get(spec.name)
                file_path = file_registry.get(file_id)
                if file_path is not None:
                    resolved[spec.name] = file_path
            elif spec.name in available_inputs:
                resolved[spec.name] = available_inputs[spec.name]
        return resolved

    def run(
        self,
        context: dict[str, Any],
        available_inputs: dict[str, Any],
        prior_outcomes: dict[str, CheckOutcome],
        file_registry: FileRegistry,
    ) -> CheckOutcome:
        """
        Public entry point called by ``AuditRunner``.

        Orchestrates the full lifecycle:
        1. ``can_run()``        — validate pre-conditions.
        2. ``resolve_inputs()`` — merge tool data and dependency outcomes.
        3. ``execute()``        — delegate to the concrete subclass.
        4. Return a SKIPPED outcome automatically if pre-conditions are unmet.
        """
        ready, missing = self.can_run(context, available_inputs, prior_outcomes)
        if not ready:
            return CheckOutcome(
                check_id=self.check_id,
                result=CheckResult.SKIPPED,
                notes=f"Missing required inputs: {', '.join(missing)}",
            )
        resolved = self.resolve_inputs(
            context, available_inputs, prior_outcomes, file_registry
        )
        return self.execute(resolved)

    @abstractmethod
    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        """
        Implement the check logic here.

        Parameters
        ----------
        inputs : dict[str, Any]
            Keys match ``InputSpec.name``.  Tool / file values are forwarded
            as-is; dependency values are ``CheckOutcome`` objects.

        Returns
        -------
        CheckOutcome
            Start with ``self.new_outcome(inputs)`` and set ``.result`` before
            returning.  Attach evidence via ``outcome.add_evidence()``.
        """

    # ---- Introspection / developer tools ----------------------------------

    def summary(self) -> str:
        """Return a multi-line human-readable summary of this check's metadata."""
        lines = [
            f"[{self.check_id}] {self.title}",
            f"  Category : {self.category}  |  Severity: {self.severity}",
            f"  Description: {textwrap.fill(self.description, width=72, subsequent_indent='    ')}",
        ]
        if self.input_specs:
            lines.append("  Inputs:")
            for s in self.input_specs:
                req = "required" if s.required else "optional"
                lines.append(f"    - {s.name} [{s.kind.value}] ({req})")
        if self.dependency_ids:
            lines.append(f"  Depends on: {', '.join(self.dependency_ids)}")
        if self.references:
            lines.append(f"  References: {', '.join(self.references)}")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(check_id={self.check_id!r}, title={self.title!r})"
        )


# ---------------------------------------------------------------------------
# Sentinel exception  — raised by execute() on hard failures
# ---------------------------------------------------------------------------


class PrerequisiteError(Exception):
    """
    Raised inside ``execute()`` when a prerequisite violation is detected
    at runtime (i.e. after the pre-run check passed but conditions changed).

    The runner catches this and records a FAILED ToolResult.
    """


# ---------------------------------------------------------------------------
# Abstract base for tools
# ---------------------------------------------------------------------------


class AuditTool(ABC):
    """
    Base class for all security audit tools.

    Subclass this, declare class attributes, and implement
    ``prerequisite_checks()``  — yield (PrerequisiteSpec, bool, detail_str) tuples
    ``execute()``              — run the tool and return a dict of named outputs

    Class attributes
    ----------------
    tool_id : str
        Unique identifier, e.g. ``"TOOL-IAM-001"``.  **Must** be non-empty.
    title : str
        Short human-readable name shown in reports.
    description : str
        What this tool collects or measures.
    category : str
        Grouping label aligned with the check category it feeds
        (e.g. ``"IAM"``, ``"Network"``).
    output_keys : list[str]
        Names of keys this tool guarantees to populate in its output dict
        on SUCCESS.  The orchestrator uses these to map outputs into the
        ``AuditRunner`` inputs dict.
    depends_on_tool_ids: list[str]
        Declare all tool result dependencies by specifying the tool identifiers.
        All declared dependencies (or tools) will run before this tool.
    prerequisite_specs : list[PrerequisiteSpec]
        Declare every prerequisite here so the orchestrator and reports can
        surface them without running the tool.

    Minimal subclass example
    ------------------------
    >>> class PasswordPolicyTool(AuditTool):
    ...     tool_id     = "TOOL-IAM-001"
    ...     title       = "Fetch password policy"
    ...     category    = "IAM"
    ...     output_keys = ["password_policy"]
    ...     prerequisite_specs = [
    ...         PrerequisiteSpec("iam_api_reachable",
    ...                          "IAM API must be reachable on port 443"),
    ...         PrerequisiteSpec("credentials_present",
    ...                          "API credentials must be set in environment"),
    ...     ]
    ...
    ...     def prerequisite_checks(
    ...         self, context: dict[str, Any]
    ...     ) -> Generator[tuple[PrerequisiteSpec, bool, str], None, None]:
    ...         import os, socket
    ...         host = context.get("iam_host", "iam.example.com")
    ...         try:
    ...             socket.create_connection((host, 443), timeout=3).close()
    ...             yield self.prerequisite_specs[0], True, ""
    ...         except OSError as exc:
    ...             yield self.prerequisite_specs[0], False, str(exc)
    ...         creds_ok = bool(os.getenv("IAM_API_TOKEN"))
    ...         yield self.prerequisite_specs[1], creds_ok, (
    ...             "" if creds_ok else "IAM_API_TOKEN env var not set"
    ...         )
    ...
    ...     def execute(self, context: dict[str, Any]) -> dict[str, Any]:
    ...         policy = fetch_policy_from_api(context["iam_host"])
    ...         return {"password_policy": policy}
    """

    # ---- Class-level declarations — override in every subclass ------------

    tool_id: str = ""
    title: str = ""
    description: str = ""
    category: str = "General"
    output_keys: list[str] = []
    depends_on_tool_ids: list[str] = []
    prerequisite_specs: list[PrerequisiteSpec] = []

    # -----------------------------------------------------------------------

    def __init_subclass__(cls, **kwargs: Any) -> None:
        """Enforce that every concrete subclass declares a non-empty tool_id."""
        super().__init_subclass__(**kwargs)
        if not getattr(cls, "__abstractmethods__", None) and not cls.tool_id:
            raise TypeError(f"{cls.__name__} must define a non-empty `tool_id`.")

    # ---- Prerequisite lifecycle --------------------------------------------

    @abstractmethod
    def prerequisite_checks(
        self,
        context: dict[str, Any],
        file_registry: FileRegistry,
    ) -> Generator[tuple[PrerequisiteSpec, bool, str], None, None]:
        """
        Evaluate each declared prerequisite and yield a 3-tuple per spec:

            (PrerequisiteSpec, satisfied: bool, detail: str)

        ``detail`` should be an empty string on success, or a short
        human-readable explanation of *why* the prerequisite failed.

        The generator is consumed by ``check_prerequisites()``; the results
        are collected into ``PrerequisiteOutcome`` objects automatically.

        Parameters
        ----------
        context : dict[str, Any]
            Orchestrator-supplied runtime context (hostnames, credentials,
            config values, etc.).  Tools must not hard-code environment
            details; read them from ``context`` instead.
        file_registry : FileRegistry
            A mapping of file ID to file path (for accessing user-upload content)
        """

    def check_prerequisites(
        self, context: dict[str, Any], file_registry: FileRegistry
    ) -> list[PrerequisiteOutcome]:
        """
        Run all prerequisite checks and return a list of ``PrerequisiteOutcome``.

        This method is called by ``run()`` automatically; you do not need to
        call it directly.
        """
        outcomes: list[PrerequisiteOutcome] = []
        for spec, satisfied, detail in self.prerequisite_checks(context, file_registry):
            outcomes.append(
                PrerequisiteOutcome(
                    spec=spec,
                    status=(
                        PrerequisiteStatus.SATISFIED
                        if satisfied
                        else PrerequisiteStatus.UNSATISFIED
                    ),
                    detail=detail,
                )
            )
        return outcomes

    # ---- Execution lifecycle -----------------------------------------------

    @abstractmethod
    def execute(
        self, context: dict[str, Any], file_registry: FileRegistry
    ) -> dict[str, Any]:
        """
        Run the tool and return a dict of named output values.

        The returned dict **must** contain every key declared in
        ``output_keys`` (unless the tool genuinely has nothing to return for
        that key, in which case the value may be ``None``).

        Parameters
        ----------
        context : dict[str, Any]
            Same orchestrator-supplied runtime context passed to
            ``prerequisite_checks()``.
        file_registry : FileRegistry
            A mapping of file ID to file path (for accessing user-upload content)

        Returns
        -------
        dict[str, Any]
            Keyed output values.  Keys are merged into the ``AuditRunner``
            inputs dict by the orchestrator.

        Raises
        ------
        PrerequisiteError
            If a hard prerequisite violation is discovered at runtime.
        Exception
            Any other exception is caught by ``run()`` and recorded as a
            FAILED ToolResult.
        """

    def run(self, context: dict[str, Any], file_registry: FileRegistry) -> ToolResult:
        """
        Public entry point called by ``ToolOrchestrator``.

        Orchestrates the full lifecycle:

        1. ``check_prerequisites()``  — evaluate all prerequisites.
        2. If any *required* prerequisite fails  → return SKIPPED.
        3. ``execute()``              — run the actual tool.
        4. On success                 → return SUCCESS with outputs.
        5. On exception               → return FAILED with error detail.

        Parameters
        ----------
        context : dict[str, Any]
            Orchestrator-supplied runtime context forwarded to both
            ``prerequisite_checks()`` and ``execute()``.
        file_registry : FileRegistry
            A mapping of file ID to file path (for accessing user-upload content)
        """
        prereq_outcomes = self.check_prerequisites(context, file_registry)

        # Short-circuit if any required prerequisite is unsatisfied
        blocking = [p for p in prereq_outcomes if not p.satisfied and p.spec.required]
        if blocking:
            reasons = "; ".join(
                f"{p.spec.name}: {p.detail}" if p.detail else p.spec.name
                for p in blocking
            )
            return ToolResult(
                tool_id=self.tool_id,
                status=ToolStatus.SKIPPED,
                prerequisite_outcomes=prereq_outcomes,
                error=f"Blocked by unsatisfied prerequisites: {reasons}",
            )

        try:
            outputs = self.execute(context, file_registry)
        except PrerequisiteError as exc:
            return ToolResult(
                tool_id=self.tool_id,
                status=ToolStatus.FAILED,
                prerequisite_outcomes=prereq_outcomes,
                error=f"PrerequisiteError during execution: {exc}",
            )
        except Exception as exc:  # noqa: BLE001
            return ToolResult(
                tool_id=self.tool_id,
                status=ToolStatus.FAILED,
                prerequisite_outcomes=prereq_outcomes,
                error=f"{type(exc).__name__}: {exc}",
            )

        return ToolResult(
            tool_id=self.tool_id,
            status=ToolStatus.SUCCESS,
            outputs=outputs,
            prerequisite_outcomes=prereq_outcomes,
        )

    # ---- Introspection / developer helpers --------------------------------

    def summary(self) -> str:
        """Return a multi-line human-readable summary of this tool's metadata."""
        lines = [
            f"[{self.tool_id}] {self.title}",
            f"  Category : {self.category}",
            f"  Description: {textwrap.fill(self.description, width=72, subsequent_indent='    ')}",
            f"  Outputs  : {', '.join(self.output_keys) or '(none)'}",
        ]
        if self.prerequisite_specs:
            lines.append("  Prerequisites:")
            for p in self.prerequisite_specs:
                req = "required" if p.required else "optional"
                lines.append(f"    - {p.name} ({req}): {p.description}")
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(tool_id={self.tool_id!r}, title={self.title!r})"
