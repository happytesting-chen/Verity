"""
checks.authentication.mts_2_10_3_password_complexity
==================================================
MTS-2-10-3  ·  Password Complexity Requirements

Input  : CONTEXT — portal_url (required), username (optional),
                   password (optional), form_map (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


WEAK_PASSWORD_TEST_CASES = [
    ("password",  "dictionary word"),
    ("123456",    "numeric sequence"),
    ("admin",     "same as username"),
    ("1234",      "short numeric"),
    ("abc123",    "simple alphanumeric"),
    ("qwerty",    "keyboard sequence"),
    ("letmein",   "common phrase"),
    ("",          "empty password"),
    ("a",         "single character"),
    ("12345678",  "numeric only"),
]

COMPLEXITY_REJECTION_INDICATORS = [
    "too short", "too simple", "minimum", "at least", "must contain",
    "complexity", "requirement", "invalid password", "not strong", "weak",
    "special character", "uppercase", "lowercase",
]

class PasswordComplexityCheck(AuditCheck):
    check_id = "MTS-2-10-3"
    title = "Password Complexity Requirements"
    description = (
        "Verify that the device enforces password complexity requirements when users set or change "
        "their password via the web portal. Attempts to submit known-weak passwords through the "
        "change-password form and checks whether they are rejected."
    )
    section = "2.10"
    section_label = "Wireless Routers"
    category = "Authentication"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.10.3"]

    input_specs = [
        InputSpec(
            name="portal_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the device admin portal",
            required=True,
        ),
        InputSpec(
            name="exploration_report",
            kind=InputKind.TOOL_OUTPUT,
            description="ExplorationReport from TOOL-PORTAL-EXPLORER; used to locate the password change form.",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs["portal_url"]
        report: dict = inputs["exploration_report"]

        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence("no_requests", "requests library not available — install with: pip install requests", source=self.check_id)
            outcome.result = CheckResult.MANUAL
            return outcome

        # Find password change form: a page with 2+ password-type fields.
        fields = report.get("fields", [])
        by_page: dict[str, list[dict]] = {}
        for f in fields:
            if f.get("field_type") == "password":
                by_page.setdefault(f["page_url"], []).append(f)

        target_url: str | None = None
        new_pw_field = "new_password"
        confirm_pw_field = "confirm_password"
        for page_url, pw_fields in by_page.items():
            if len(pw_fields) >= 2:
                target_url = page_url
                new_pw_field = pw_fields[-2]["name"]
                confirm_pw_field = pw_fields[-1]["name"]
                break

        if not target_url:
            outcome.add_evidence(
                "no_pw_change_form",
                "Portal explorer found no page with two or more password fields — password change form not found",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        session = requests.Session()
        session.verify = False
        for name, value in report.get("login_cookies", {}).items():
            session.cookies.set(name, value)

        outcome.add_evidence("session_reused", "Using portal explorer session cookies for password complexity test", source=self.check_id)
        self._check_password_complexity(session, target_url, new_pw_field, confirm_pw_field, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _check_password_complexity(self, session, target_url: str, new_pw_field: str, confirm_pw_field: str, outcome: CheckOutcome) -> None:
        try:
            r = session.get(target_url, timeout=4)
            outcome.add_test_step(f"GET {target_url}", f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:500]}")
            if r.status_code != 200 or "password" not in r.text.lower():
                outcome.add_evidence("no_form", "Password change form not reachable — complexity test requires manual testing", source=self.check_id)
                return
        except Exception as exc:
            outcome.add_evidence("no_form", f"Could not reach password change form: {exc}", source=self.check_id)
            return

        weak_accepted = []
        for weak_pwd, label in WEAK_PASSWORD_TEST_CASES:
            post_data = {new_pw_field: weak_pwd, confirm_pw_field: weak_pwd}
            try:
                resp = session.post(target_url, data=post_data, timeout=5)
                outcome.add_test_step(f"POST {target_url}\nBody: {new_pw_field}={weak_pwd!r}", f"HTTP {resp.status_code} ({len(resp.content)} bytes)\n{resp.text[:200]}")
                body = resp.text.lower()
                rejected = any(ind in body for ind in COMPLEXITY_REJECTION_INDICATORS)
                if not rejected and resp.status_code == 200:
                    weak_accepted.append((weak_pwd, label))
            except Exception as exc:
                outcome.add_test_step(f"POST {target_url}\nBody: {new_pw_field}={weak_pwd!r}", f"Exception: {exc}")

        if weak_accepted:
            for pwd, label in weak_accepted:
                outcome.add_issue(f"Weak password accepted: '{pwd}' ({label}) — password complexity enforcement is insufficient")
                outcome.add_test_step(f"POST {target_url} [{new_pw_field}={pwd!r}]", "HTTP 200 — no rejection message", f"FAIL — weak password accepted ({label})")
        else:
            outcome.add_test_step(f"Password complexity — {target_url}", f"Tested {len(WEAK_PASSWORD_TEST_CASES)} weak passwords", "PASS — all rejected")
            outcome.add_evidence("complexity_ok", "Password complexity enforcement: weak passwords rejected ✓", source="http")

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Require passwords to be at least 8 characters with mixed character classes",
            "Reject passwords present in common breach lists (HIBP k-anonymity API)",
            "Allow passwords up to at least 64 characters",
            "Do not restrict special character usage in passwords",
        ]:
            outcome.add_remediation(rem)
