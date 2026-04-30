"""
store.base
================
"""

from __future__ import annotations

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
