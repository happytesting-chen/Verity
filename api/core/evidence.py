"""
api/core/evidence.py
Thread-local step recorder for verifiable audit evidence.

Usage inside a checker method:
    from api.core.evidence import step_begin, step, step_end

    def run_X(self, ...):
        step_begin()
        ...
        step("GET http://192.168.1.1/HNAP1/", "HTTP 200 (64 bytes)", "FAIL — HNAP active")
        ...
        return {"test_id": ..., "test_steps": step_end(), ...}

Each recorded step contains:
    action   – what was sent / attempted (command, URL, payload)
    response – what came back (status code, body snippet, error)
    verdict  – optional short conclusion derived from this step
"""

import threading

_local = threading.local()


def step_begin() -> None:
    """Initialise a fresh step log for the current thread/check."""
    _local.steps = []


def step(action: str, response: str, verdict: str = "") -> None:
    """
    Record one test step.

    Args:
        action:   The probe that was executed (e.g. "POST http://…/login [admin:wrongpw]").
        response: The raw result received (e.g. "HTTP 401 Unauthorized").
        verdict:  Short interpretation (e.g. "no lockout after 5 attempts").
    """
    if not hasattr(_local, "steps"):
        _local.steps = []
    entry: dict[str, str] = {"action": action, "response": response}
    if verdict:
        entry["verdict"] = verdict
    _local.steps.append(entry)


def step_end() -> list[dict]:
    """Return the accumulated steps and clear the log."""
    steps = list(getattr(_local, "steps", []))
    _local.steps = []
    return steps
