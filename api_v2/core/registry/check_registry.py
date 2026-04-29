"""
core.registries
========================================
CheckRegister — maintains a registry of ``AuditCheck`` instances keyed by ``check_id``.

Responsibilities
----------------
* Detect duplicate ID and/or key registrations at registration time.
"""

from __future__ import annotations

from core.base import AuditCheck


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
