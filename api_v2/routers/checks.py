"""
routers.checks
==================
Read-only catalogue of all registered audit checks.

Endpoints
---------
GET /checks              List all registered checks (with metadata)
GET /checks/{check_id}   Get metadata for a specific check
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from core.enums import Severity
from core.base import AuditCheck
from pipeline.registries import build_check_registry

router = APIRouter(prefix="/checks", tags=["Check Catalogue"])


# ---------------------------------------------------------------------------
# Response schema
# ---------------------------------------------------------------------------


class InputSpecResponse(BaseModel):
    name: str
    kind: str
    description: str
    required: bool
    dependency_check_id: str | None


class CheckMetaResponse(BaseModel):
    check_id: str
    title: str
    description: str
    category: str
    severity: Severity
    references: list[str]
    input_specs: list[InputSpecResponse]
    dependency_ids: list[str]


# ---------------------------------------------------------------------------
# Registry (mirrors pipeline/executor.py catalogue — kept in sync manually)
# ---------------------------------------------------------------------------

# TODO FIXME get list of checks from pipeline
_CHECKS: dict[str, AuditCheck] = {
    c.check_id: c for c in build_check_registry().all_checks
}


def _serialise(check: AuditCheck) -> CheckMetaResponse:
    return CheckMetaResponse(
        check_id=check.check_id,
        title=check.title,
        description=check.description,
        category=check.category,
        severity=check.severity,
        references=check.references,
        input_specs=[
            InputSpecResponse(
                name=s.name,
                kind=s.kind.value,
                description=s.description,
                required=s.required,
                dependency_check_id=s.dependency_check_id,
            )
            for s in check.input_specs
        ],
        dependency_ids=check.dependency_ids,
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get(
    "",
    response_model=list[CheckMetaResponse],
    summary="List all registered audit checks",
)
def list_checks(
    category: str | None = None,
    severity: Severity | None = None,
) -> list[CheckMetaResponse]:
    checks = list(_CHECKS.values())
    if category:
        checks = [c for c in checks if c.category.lower() == category.lower()]
    if severity:
        checks = [c for c in checks if c.severity == severity]
    return [_serialise(c) for c in checks]


@router.get(
    "/{check_id}",
    response_model=CheckMetaResponse,
    summary="Get metadata for a specific audit check",
)
def get_check(check_id: str) -> CheckMetaResponse:
    check = _CHECKS.get(check_id)
    if check is None:
        raise HTTPException(status_code=404, detail=f"Check '{check_id}' not found.")
    return _serialise(check)
