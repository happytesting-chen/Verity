"""
checks.authentication.mts_2_10_3_password_complexity
==================================================
MTS-2-10-3  ·  Password Complexity Requirements

Input  : CONTEXT — portal_url (required), username (optional),
                   password (optional), form_map (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import re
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

PASSWORD_CHANGE_PATHS = [
    "/admin/password", "/password", "/change_password",
    "/admin/change_password", "/settings/password",
    "/cgi-bin/password.cgi", "/management/password",
    "/setup/password", "/user/password",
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
            name="username",
            kind=InputKind.CONTEXT,
            description="Admin username for login",
            required=False,
        ),
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="Current admin password",
            required=False,
        ),
        InputSpec(
            name="form_map",
            kind=InputKind.CONTEXT,
            description="Pre-crawled form map from endpoint discovery (MTS-2-6-1)",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs.get("portal_url", "")
        username: str | None = inputs.get("username")
        password: str | None = inputs.get("password")
        form_map: dict | None = inputs.get("form_map")

        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence("no_requests", "requests library not available — install with: pip install requests", source=self.check_id)
            outcome.result = CheckResult.MANUAL
            return outcome

        if not password:
            outcome.add_evidence("no_password", "No password provided — password complexity tests require a password", source=self.check_id)
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        base = portal_url.rstrip("/")
        session = requests.Session()
        session.verify = False
        logged_in = self._login(session, base, username, password)

        if not logged_in:
            outcome.add_evidence("login_failed", "Authentication failed — password complexity tests skipped", source="http")
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        who = f"'{username}'" if username else "password-only"
        outcome.add_evidence("auth_ok", f"Authenticated as {who} for password complexity tests", source="http")

        if form_map is None:
            form_map = {}

        self._check_password_complexity(session, base, form_map, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _check_password_complexity(self, session, base: str, form_map: dict, outcome: CheckOutcome) -> None:
        target_url: str | None = None
        new_pw_field = "new_password"
        confirm_pw_field = "confirm_password"

        if form_map:
            for url, forms in form_map.items():
                for form in forms:
                    pw_fields = [f for f in form.get("fields", []) if f.get("type") == "password"]
                    if len(pw_fields) >= 2:
                        target_url = url
                        new_pw_field = pw_fields[-2]["name"] if len(pw_fields) >= 2 else pw_fields[0]["name"]
                        confirm_pw_field = pw_fields[-1]["name"]
                        break
                if target_url:
                    break

        search_urls = [target_url] if target_url else [base + p for p in PASSWORD_CHANGE_PATHS]
        tested = False

        for url in search_urls:
            try:
                r = session.get(url, timeout=4)
                outcome.add_test_step(f"GET {url}", f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:500]}")
                if r.status_code != 200 or "password" not in r.text.lower():
                    continue
                tested = True

                weak_accepted = []
                for weak_pwd, label in WEAK_PASSWORD_TEST_CASES:
                    post_data = {new_pw_field: weak_pwd, confirm_pw_field: weak_pwd}
                    try:
                        resp = session.post(url, data=post_data, timeout=5)
                        outcome.add_test_step(f"POST {url}\nBody: {new_pw_field}={weak_pwd!r}", f"HTTP {resp.status_code} ({len(resp.content)} bytes)\n{resp.text[:200]}")
                        body = resp.text.lower()
                        rejected = any(ind in body for ind in COMPLEXITY_REJECTION_INDICATORS)
                        if not rejected and resp.status_code == 200:
                            weak_accepted.append((weak_pwd, label))
                    except Exception as exc:
                        outcome.add_test_step(f"POST {url}\nBody: {new_pw_field}={weak_pwd!r}", f"Exception: {exc}")

                if weak_accepted:
                    for pwd, label in weak_accepted:
                        outcome.add_issue(f"Weak password accepted: '{pwd}' ({label}) — password complexity enforcement is insufficient")
                        outcome.add_test_step(f"POST {url} [{new_pw_field}={pwd!r}]", "HTTP 200 — no rejection message", f"FAIL — weak password accepted ({label})")
                else:
                    outcome.add_test_step(f"Password complexity — {url}", f"Tested {len(WEAK_PASSWORD_TEST_CASES)} weak passwords", "PASS — all rejected")
                    outcome.add_evidence("complexity_ok", "Password complexity enforcement: weak passwords rejected ✓", source="http")
                break
            except Exception:
                pass

        if not tested:
            outcome.add_evidence("no_form", "Password change form not found — 2.10.3 complexity test requires manual testing", source=self.check_id)

    def _login(self, session, base: str, username: str | None, password: str) -> bool:
        try:
            r = session.get(base, timeout=5)
            if "password" not in r.text.lower():
                return False
            action_match = re.search(r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE)
            action = action_match.group(1) if action_match else base
            if not action.startswith("http"):
                action = base.rstrip("/") + "/" + action.lstrip("/")
            csrf_match = re.search(
                r'name=["\'](_?csrf_?token|_?token)["\'].*?value=["\']([^"\']+)["\']',
                r.text, re.IGNORECASE,
            )
            data: dict = {"password": password}
            if username:
                data["username"] = username
            if csrf_match:
                data[csrf_match.group(1)] = csrf_match.group(2)
            resp = session.post(action, data=data, timeout=5, allow_redirects=True)
            return resp.status_code in (200, 302, 303)
        except Exception:
            return False

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Require passwords to be at least 8 characters with mixed character classes",
            "Reject passwords present in common breach lists (HIBP k-anonymity API)",
            "Allow passwords up to at least 64 characters",
            "Do not restrict special character usage in passwords",
        ]:
            outcome.add_remediation(rem)
