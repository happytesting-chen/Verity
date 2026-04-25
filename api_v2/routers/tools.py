"""
routers.tools
=================
Read-only catalogue of all registered audit tools.

Endpoints
---------
GET /tools              List all registered tools (with metadata)
GET /tools/{tool_id}    Get metadata for a specific tool
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from core.base import AuditTool
from pipeline.registries import build_tool_registry

router = APIRouter(prefix="/tools", tags=["Tool Catalogue"])


# ---------------------------------------------------------------------------
# Response schema
# ---------------------------------------------------------------------------


class PrerequisiteSpecResponse(BaseModel):
    name: str
    description: str
    required: bool


class ToolMetaResponse(BaseModel):
    tool_id: str
    title: str
    description: str
    category: str
    output_keys: list[str]
    depends_on_tool_ids: list[str]
    prerequisite_specs: list[PrerequisiteSpecResponse]


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

_TOOLS: dict[str, AuditTool] = {t.tool_id: t for t in build_tool_registry().all_tools}


def _serialise(tool: AuditTool) -> ToolMetaResponse:
    return ToolMetaResponse(
        tool_id=tool.tool_id,
        title=tool.title,
        description=tool.description,
        category=tool.category,
        output_keys=tool.output_keys,
        depends_on_tool_ids=getattr(tool, "depends_on_tool_ids", []),
        prerequisite_specs=[
            PrerequisiteSpecResponse(
                name=p.name,
                description=p.description,
                required=p.required,
            )
            for p in tool.prerequisite_specs
        ],
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list[ToolMetaResponse],
    summary="List all registered audit tools",
)
def list_tools(category: str | None = None) -> list[ToolMetaResponse]:
    tools = list(_TOOLS.values())
    if category:
        tools = [t for t in tools if t.category.lower() == category.lower()]
    return [_serialise(t) for t in tools]


@router.get(
    "/{tool_id}",
    response_model=ToolMetaResponse,
    summary="Get metadata for a specific audit tool",
)
def get_tool(tool_id: str) -> ToolMetaResponse:
    tool = _TOOLS.get(tool_id)
    if tool is None:
        raise HTTPException(status_code=404, detail=f"Tool '{tool_id}' not found.")
    return _serialise(tool)
