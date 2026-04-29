"""
core.enums
==========================
All core enumerations specific to audit tools and audit checks.

Adding a new result kind, input kind or status kind is the *only* reason to edit this file.
"""

from enum import Enum


class RunStatus(Enum):
    """String constants for run lifecycle states."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Severity(Enum):
    """Severity level of an AuditCheck"""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CheckResult(Enum):
    """Possible outcomes for a single AuditCheck execution."""

    PASS = "pass"  # Fully automated — requirement met
    FAIL = "fail"  # Fully automated — requirement NOT met
    PARTIAL = "partial"  # Partially automated; remainder needs manual review
    MANUAL = "manual"  # Cannot be automated; full manual intervention required
    SKIPPED = "skipped"  # Pre-conditions not met or upstream dependency failed
    PENDING = "pending"  # Not yet executed (initial / in-flight state)


class InputKind(Enum):
    """Classifies where an input to an AuditCheck originates."""

    TOOL_OUTPUT = "tool_output"  # Result from an automated scanning / query tool
    FILE_UPLOAD = "file_upload"  # User-supplied file (config, report, evidence doc)
    DEPENDENCY = "dependency"  # CheckOutcome produced by another AuditCheck
    CONTEXT = "context"  # Orchestrator-supplied runtime context


class ToolStatus(Enum):
    """Execution outcome for one AuditTool run."""

    SUCCESS = "success"  # Tool ran and produced usable output
    FAILED = "failed"  # Tool ran but encountered a runtime error
    SKIPPED = "skipped"  # One or more prerequisites were not satisfied
    PENDING = "pending"  # Not yet executed (initial / in-flight state)


class PrerequisiteStatus(Enum):
    """Result of a single prerequisite check performed before tool execution."""

    SATISFIED = "satisfied"  # Condition met; tool may proceed
    UNSATISFIED = "unsatisfied"  # Condition not met; tool must be skipped
