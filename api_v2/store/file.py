"""
store.file
================
File-backed run store — persists each RunRecord as a JSON file under
``{reports_dir}/report_{run_id}.json``.

On startup, all existing ``report_*.json`` files in the directory are
loaded into memory so prior runs survive a process restart.

Thread-safety
-------------
The same threading.Lock strategy used by MemoryRunStore is applied here.
All disk writes happen while holding the lock so the on-disk state is
always consistent with the in-memory state.  Writes go through a
write-then-rename two-phase commit to avoid partial files on crash.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from store.base import RunStore
from store.models import RunLogEntry, RunRecord
from core.enums import CheckResult, PrerequisiteStatus, RunStatus, ToolStatus
from core.models import (
    CheckOutcome,
    Evidence,
    PrerequisiteOutcome,
    PrerequisiteSpec,
    TestStep,
    ToolResult,
)
from core.reports import AuditReport, ToolReport
from core.responses import AuditReportResponse, ToolReportResponse
from serialisers.run import serialise_full_run
from constants import ISO_FMT, REPORT_DIR

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------


def _parse_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.strptime(s, ISO_FMT).replace(tzinfo=timezone.utc)


def _record_to_dict(record: RunRecord) -> dict[str, Any]:
    """
    Serialize a RunRecord to a JSON-compatible dict.

    Uses serialise_full_run for the report sections so the on-disk format
    matches the API response format exactly.  started_at is appended
    separately because FullRunResponse intentionally omits it.
    """
    data = serialise_full_run(record).model_dump(mode="json")
    data["started_at"] = (
        record.started_at.strftime(ISO_FMT) if record.started_at else None
    )
    return data


def _reconstruct_tool_report(resp: ToolReportResponse) -> ToolReport:
    tools: dict[str, Any] = {}
    results: dict[str, ToolResult] = {}

    for tr in resp.tools:
        tools[tr.tool_id] = SimpleNamespace(title=tr.title, category=tr.category)
        prereqs = [
            PrerequisiteOutcome(
                spec=PrerequisiteSpec(
                    name=p.name,
                    description=p.description,
                    required=p.required,
                ),
                status=PrerequisiteStatus(p.status),
                detail=p.detail,
            )
            for p in tr.prerequisite_outcomes
        ]
        results[tr.tool_id] = ToolResult(
            tool_id=tr.tool_id,
            status=ToolStatus(tr.status),
            outputs=tr.outputs,
            prerequisite_outcomes=prereqs,
            error=tr.error,
            executed_at=_parse_dt(tr.executed_at) or datetime.now(timezone.utc),
        )

    return ToolReport(
        results=results,
        tools=tools,
        started_at=_parse_dt(resp.started_at) or datetime.now(timezone.utc),
    )


def _reconstruct_audit_report(resp: AuditReportResponse) -> AuditReport:
    checks: dict[str, Any] = {}
    outcomes: dict[str, CheckOutcome] = {}

    for oc in resp.outcomes:
        checks[oc.check_id] = SimpleNamespace(
            title=oc.title,
            category=oc.category,
            cls_level=oc.cls_level,
            section=oc.section,
            section_label=oc.section_label,
            severity=oc.severity,
            references=oc.references,
        )
        evidence = [
            Evidence(
                label=ev.label,
                value=ev.value,
                source=ev.source,
                captured_at=_parse_dt(ev.captured_at) or datetime.now(timezone.utc),
            )
            for ev in oc.evidence
        ]
        # test_steps are already TestStep instances after Pydantic model_validate
        test_steps = [
            (
                ts
                if isinstance(ts, TestStep)
                else TestStep(
                    action=ts.action,
                    response=ts.response,
                    verdict=ts.verdict,
                    captured_at=ts.captured_at,
                )
            )
            for ts in oc.test_steps
        ]
        outcomes[oc.check_id] = CheckOutcome(
            check_id=oc.check_id,
            result=CheckResult(oc.result),
            issues=list(oc.issues),
            evidence=evidence,
            remediation=list(oc.remediation),
            test_steps=test_steps,
            notes=oc.notes,
            executed_at=_parse_dt(oc.executed_at) or datetime.now(timezone.utc),
        )

    return AuditReport(
        outcomes=outcomes,
        checks=checks,
        started_at=_parse_dt(resp.started_at) or datetime.now(timezone.utc),
    )


def _record_from_dict(data: dict[str, Any]) -> RunRecord:
    tool_report = None
    audit_report = None

    if data.get("tool_report"):
        tool_report = _reconstruct_tool_report(
            ToolReportResponse.model_validate(data["tool_report"])
        )

    if data.get("audit_report"):
        audit_report = _reconstruct_audit_report(
            AuditReportResponse.model_validate(data["audit_report"])
        )

    logs = [
        RunLogEntry(
            run_id=entry["run_id"],
            stage=entry["stage"],
            message=entry["message"],
            progress=entry["progress"],
            timestamp=_parse_dt(entry["timestamp"]),
        )
        for entry in data.get("logs", [])
    ]

    return RunRecord(
        run_id=data["run_id"],
        status=RunStatus(data["status"]),
        initiated_by=data.get("initiated_by"),
        created_at=_parse_dt(data.get("created_at")) or datetime.now(timezone.utc),
        started_at=_parse_dt(data.get("started_at")),
        completed_at=_parse_dt(data.get("completed_at")),
        context_snapshot=data.get("context_snapshot", {}),
        tool_report=tool_report,
        audit_report=audit_report,
        analysis_result=data.get("analysis_result", None),
        error=data.get("error"),
        logs=logs,
    )


# ---------------------------------------------------------------------------
# File-backed RunStore
# ---------------------------------------------------------------------------


class FileRunStore(RunStore):
    """
    Thread-safe run store that persists each RunRecord as
    ``{reports_dir}/report_{run_id}.json``.

    On construction every existing ``report_*.json`` file in the directory
    is loaded so previously completed runs are immediately available.
    Writes use an atomic write-then-rename approach to avoid partial files.
    """

    _MAX_LIMIT = 100

    def __init__(self) -> None:
        self._dir = Path(REPORT_DIR)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._records: dict[str, RunRecord] = {}
        self._lock = threading.Lock()
        self._load_existing()

    # ---- Startup ------------------------------------------------------------

    def _load_existing(self) -> None:
        loaded = 0
        for path in sorted(self._dir.glob("report_*.json")):
            try:
                with path.open("r", encoding="utf-8") as f:
                    data = json.load(f)
                record = _record_from_dict(data)
                self._records[record.run_id] = record
                loaded += 1
            except Exception:
                logger.warning(
                    "Skipped unreadable report file: %s", path, exc_info=True
                )
        if loaded:
            logger.info(
                "FileRunStore: loaded %d existing run(s) from %s", loaded, self._dir
            )

    # ---- Internal helpers ---------------------------------------------------

    def _path(self, run_id: str) -> Path:
        return self._dir / f"report_{run_id}.json"

    def _flush(self, record: RunRecord) -> None:
        """Write record to disk atomically. Must be called under self._lock."""

        data = _record_to_dict(record)
        tmp = self._path(record.run_id).with_suffix(".tmp")
        try:
            with tmp.open("w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
            tmp.replace(self._path(record.run_id))
        except Exception:
            logger.error(
                "Failed to persist run %s to disk", record.run_id, exc_info=True
            )
            tmp.unlink(missing_ok=True)
            raise

    # ---- RunStore interface -------------------------------------------------

    def create(self, record: RunRecord) -> RunRecord:
        with self._lock:
            if record.run_id in self._records:
                raise ValueError(f"run_id {record.run_id!r} already exists.")
            self._records[record.run_id] = record
            self._flush(record)
        return record

    def get(self, run_id: str) -> RunRecord | None:
        return self._records.get(run_id)

    def update(self, record: RunRecord) -> RunRecord:
        with self._lock:
            if record.run_id not in self._records:
                raise KeyError(f"run_id {record.run_id!r} not found.")
            self._records[record.run_id] = record
            self._flush(record)
        return record

    def list_runs(
        self,
        offset: int = 0,
        limit: int = 20,
        status: str | None = None,
    ) -> tuple[int, list[RunRecord]]:
        limit = min(limit, self._MAX_LIMIT)
        all_records = sorted(
            self._records.values(),
            key=lambda r: r.created_at,
            reverse=True,
        )
        if status is not None:
            all_records = [r for r in all_records if r.status == status]
        total = len(all_records)
        page = all_records[offset : offset + limit]
        return total, page

    def delete(self, run_id: str) -> bool:
        with self._lock:
            if self._records.pop(run_id, None) is None:
                return False
            self._path(run_id).unlink(missing_ok=True)
        return True

    def __len__(self) -> int:
        return len(self._records)
