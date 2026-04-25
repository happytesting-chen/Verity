"""
core.registries
========================================

ToolRegistry  — maintains a named catalogue of ``AuditTool`` instances and
                provides look-up by ``tool_id`` or by the output key a tool produces.

CheckRegister — maintains a registry of ``AuditCheck`` instances keyed by ``check_id``.

FileRegister  — maintains a registry of uploaded files.

Responsibilities
----------------
* Detect duplicate ID and/or key registrations at registration time.
"""

from __future__ import annotations

from core.base import AuditCheck, AuditTool


class ToolRegistry:
    """
    Central catalogue of registered ``AuditTool`` instances.

    Usage
    -----
    >>> registry = ToolRegistry()
    >>> registry.register(PasswordPolicyTool(), TLSScanTool())
    >>> tool = registry.tool_for_output("password_policy")

    Fluent registration
    -------------------
    ``register()`` returns ``self``:

    >>> registry = (
    ...     ToolRegistry()
    ...     .register(PasswordPolicyTool())
    ...     .register(TLSScanTool(), FirewallExportTool())
    ... )
    """

    def __init__(self) -> None:
        self._by_id: dict[str, AuditTool] = {}
        self._by_output_key: dict[str, AuditTool] = {}

    # ---- Registration ------------------------------------------------------

    def register(self, *tools: AuditTool) -> "ToolRegistry":
        """
        Register one or more tools.  Returns ``self`` for fluent chaining.

        Raises
        ------
        ValueError
            On duplicate ``tool_id`` or duplicate ``output_key``.
        """
        for tool in tools:
            if tool.tool_id in self._by_id:
                raise ValueError(
                    f"Duplicate tool_id {tool.tool_id!r}: already registered "
                    f"as {self._by_id[tool.tool_id]!r}."
                )
            for key in tool.output_keys:
                if key in self._by_output_key:
                    existing = self._by_output_key[key]
                    raise ValueError(
                        f"Output key {key!r} is already claimed by "
                        f"{existing.tool_id!r}; cannot also register it for "
                        f"{tool.tool_id!r}."
                    )

            # Commit both indexes automically
            self._by_id[tool.tool_id] = tool
            for key in tool.output_keys:
                self._by_output_key[key] = tool

        return self

    # ---- Look-up -----------------------------------------------------------

    def get(self, tool_id: str) -> AuditTool:
        """
        Return the tool registered under *tool_id*.

        Raises
        ------
        KeyError
            If no tool with that id is registered.
        """
        if tool_id not in self._by_id:
            raise KeyError(f"No tool registered with tool_id={tool_id!r}.")
        return self._by_id[tool_id]

    def tool_for_output(self, output_key: str) -> AuditTool | None:
        """
        Return the tool that produces *output_key*, or ``None`` if unknown.

        Used by the orchestrator to auto-resolve which tools are needed to
        satisfy the ``InputSpec`` declarations of the registered checks.
        """
        return self._by_output_key.get(output_key)

    # ---- Introspection -----------------------------------------------------

    @property
    def all_tools(self) -> list[AuditTool]:
        """All registered tools in registration order."""
        return list(self._by_id.values())

    @property
    def all_output_keys(self) -> list[str]:
        """Every output key covered by the registered tools."""
        return list(self._by_output_key.keys())

    def __len__(self) -> int:
        return len(self._by_id)

    def __contains__(self, tool_id: str) -> bool:
        return tool_id in self._by_id

    def __repr__(self) -> str:
        return (
            f"ToolRegistry(tools={len(self._by_id)}, "
            f"output_keys={len(self._by_output_key)})"
        )


class CheckRegistry:
    """
    Central catalogue of registered ``AuditCheck`` instances.

    Usage
    -----
    >>> registry = CheckRegistry()
    >>> registry.register(PasswordPolicyCheck(), MFAEnrollmentCheck())

    Fluent registration
    -------------------
    ``register()`` returns ``self``:

    >>> registry = (
    ...     CheckRegistry()
    ...     .register(PasswordPolicyCheck())
    ...     .register(MFAEnrollmentCheck(), FirewallCheck())
    ... )
    """

    def __init__(self) -> None:
        self._checks: dict[str, AuditCheck] = {}

    # ---- Registration -------------------------------------------------------

    def register(self, *checks: AuditCheck) -> "CheckRegistry":
        """
        Register one or more checks.  Returns ``self`` for fluent chaining.

        Raises
        ------
        ValueError
            If a ``check_id`` is already registered (duplicate detection).
        """
        for check in checks:
            if check.check_id in self._checks:
                raise ValueError(
                    f"Duplicate check_id {check.check_id!r}: "
                    f"already registered as {self._checks[check.check_id]!r}."
                )
            self._checks[check.check_id] = check
        return self

    # ---- Introspection ------------------------------------------------------

    @property
    def all_checks(self) -> list[AuditCheck]:
        """All registered checks in registration order."""
        return list(self._checks.values())

    def __len__(self) -> int:
        return len(self._checks)

    def __repr__(self) -> str:
        return f"CheckRegistry(checks={len(self._checks)})"


class FileRegistry:
    """
    Maps opaque ``file_id`` UUIDs to on-disk paths for uploaded files.

    Usage
    -----
    >>> registry = FileRegistry()
    >>> registry.register("abc-123", "/uploads/abc-123_firmware.bin")
    >>> path = registry.get("abc-123")
    """

    def __init__(self) -> None:
        self._files: dict[str, str] = {}

    # ---- Registration -------------------------------------------------------

    def register(self, file_id: str, path: str) -> "FileRegistry":
        """
        Register a *file_id* → *path* mapping.  Returns ``self`` for fluent chaining.

        Raises
        ------
        ValueError
            If *file_id* is already registered.
        """
        if file_id in self._files:
            raise ValueError(
                f"Duplicate file_id {file_id!r}: already registered as "
                f"{self._files[file_id]!r}."
            )
        self._files[file_id] = path
        return self

    # ---- Look-up ------------------------------------------------------------

    def get(self, file_id: str) -> str:
        """Return the filesystem path for *file_id*, or an empty string if unknown."""
        return self._files.get(file_id, "")

    # ---- Introspection ------------------------------------------------------

    def __len__(self) -> int:
        return len(self._files)

    def __contains__(self, file_id: str) -> bool:
        return file_id in self._files

    def __repr__(self) -> str:
        return f"FileRegistry(files={len(self._files)})"
