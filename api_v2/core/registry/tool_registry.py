"""
core.registry.tool_registry
========================================

ToolRegistry  — maintains a named catalogue of ``AuditTool`` instances and
                provides look-up by ``tool_id`` or by the output key a tool produces.

Responsibilities
----------------
* Detect duplicate ID and/or key registrations at registration time.
"""

from __future__ import annotations

from core.base import AuditTool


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
