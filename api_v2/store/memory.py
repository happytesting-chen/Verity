"""
store.memory
================
In-memory run store — suitable for development and single-process deployments.

Thread-safety
-------------
``MemoryRunStore`` uses a ``threading.Lock`` so that concurrent requests
(e.g. two simultaneous ``POST /runs``) do not corrupt the store.
For async workloads backed by a real DB, replace the lock with an async
context manager.
"""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod

from store.models import RunRecord

# ---------------------------------------------------------------------------
# Abstract base for run stores (e.g. memory store)
# ---------------------------------------------------------------------------


class RunStore(ABC):
    """
    Minimal interface that every run store implementation must satisfy.

    Swap in a database-backed implementation (PostgreSQL, SQLite, Redis, …)
    by subclassing it and passing the new class to the FastAPI dependency
    in ``api.py``.
    """

    @abstractmethod
    def create(self, record: RunRecord) -> RunRecord:
        """Persist a new RunRecord and return it."""

    @abstractmethod
    def get(self, run_id: str) -> RunRecord | None:
        """Return the RunRecord for *run_id*, or None if not found."""

    @abstractmethod
    def update(self, record: RunRecord) -> RunRecord:
        """
        Persist changes to an existing RunRecord.
        Raises KeyError if *run_id* is not in the store.
        """

    @abstractmethod
    def list_runs(
        self,
        offset: int = 0,
        limit: int = 20,
        status: str | None = None,
    ) -> tuple[int, list[RunRecord]]:
        """
        Return (total_count, page) of RunRecords sorted newest-first.

        Parameters
        ----------
        offset : int
            Number of records to skip.
        limit : int
            Maximum records to return (capped at 100 by the store).
        status : str | None
            When provided, filter to records with this ``RunStatus`` value.
        """

    @abstractmethod
    def delete(self, run_id: str) -> bool:
        """
        Delete the run record.  Returns True if deleted, False if not found.
        """


# ---------------------------------------------------------------------------
# In-memory implementation
# ---------------------------------------------------------------------------


class MemoryRunStore(RunStore):
    """
    Thread-safe in-memory run store backed by a plain dict.

    Data is lost when the process restarts.  Suitable for development,
    testing, and demos.  Replace with a DB-backed store for production.
    """

    _MAX_LIMIT = 100

    def __init__(self) -> None:
        self._records: dict[str, RunRecord] = {}
        self._lock = threading.Lock()

    def create(self, record: RunRecord) -> RunRecord:
        with self._lock:
            if record.run_id in self._records:
                raise ValueError(f"run_id {record.run_id!r} already exists.")
            self._records[record.run_id] = record
        return record

    def get(self, run_id: str) -> RunRecord | None:
        return self._records.get(run_id)

    def update(self, record: RunRecord) -> RunRecord:
        with self._lock:
            if record.run_id not in self._records:
                raise KeyError(f"run_id {record.run_id!r} not found.")
            self._records[record.run_id] = record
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
            return self._records.pop(run_id, None) is not None

    def __len__(self) -> int:
        return len(self._records)
