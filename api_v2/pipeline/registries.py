"""
pipeline.registries
=======================
Automatically maintains the Tools and Checks registries.

Responsibilities
----------------
1. Build the ToolRegistry by auto-discovering every concrete AuditTool
   subclass found in the ``tools/`` package — no manual registration needed.
2. Build the CheckRegistry by auto-discovering every concrete AuditCheck
   subclass found in the ``checks/`` package — no manual registration needed.

Extending
---------
Drop a module into ``tools/`` or ``checks/`` — it will be picked up
automatically on the next startup.
"""

import importlib
import inspect
import pkgutil

import checks
import tools
from core.base import AuditCheck, AuditTool
from core.registry.check_registry import CheckRegistry
from core.registry.tool_registry import ToolRegistry

# ---------------------------------------------------------------------------
# Tools Registry - auto-populated from api_v2/tools/
# ---------------------------------------------------------------------------


def _discover_tools() -> list[AuditTool]:
    """Import every module in the tools package and collect concrete AuditTool subclasses."""
    found: list[AuditTool] = []
    seen: set[type] = set()
    for module_info in pkgutil.walk_packages(
        tools.__path__, prefix=tools.__name__ + "."
    ):
        module = importlib.import_module(module_info.name)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(cls, AuditTool)
                and cls is not AuditTool
                and not inspect.isabstract(cls)
                and cls not in seen
            ):
                seen.add(cls)
                found.append(cls())
    return sorted(found, key=lambda t: t.tool_id)


def build_tool_registry() -> ToolRegistry:
    return ToolRegistry().register(*_discover_tools())


# ---------------------------------------------------------------------------
# Checks Registry - auto-populated from api_v2/checks/
# ---------------------------------------------------------------------------


def _discover_checks() -> list[AuditCheck]:
    """Import every module in the checks package and collect concrete AuditCheck subclasses."""
    found: list[AuditCheck] = []
    seen: set[type] = set()
    for module_info in pkgutil.walk_packages(
        checks.__path__, prefix=checks.__name__ + "."
    ):
        module = importlib.import_module(module_info.name)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(cls, AuditCheck)
                and cls is not AuditCheck
                and not inspect.isabstract(cls)
                and cls not in seen
            ):
                seen.add(cls)
                found.append(cls())
    return sorted(found, key=lambda c: c.check_id)


def build_check_registry() -> CheckRegistry:
    return CheckRegistry().register(*_discover_checks())
