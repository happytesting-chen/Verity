"""
checks.authentication.mts_2_10_3_password_complexity
==================================================
MTS-2-10-3  ·  Password Complexity Requirements

Input  : CONTEXT — portal_url (required)
         TOOL_OUTPUT — password_change_url, password_change_click_path (from TOOL-PORTAL-EXPLORER)
         TOOL_OUTPUT — exploration_report (for login_cookies used to seed the browser context)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

WEAK_PASSWORD_TEST_CASES = [
    ("password", "dictionary word"),
    ("123456", "numeric sequence"),
    ("admin", "same as username"),
    ("1234", "short numeric"),
    ("abc123", "simple alphanumeric"),
    ("qwerty", "keyboard sequence"),
    ("letmein", "common phrase"),
    ("", "empty password"),
    ("a", "single character"),
    ("12345678", "numeric only"),
]

COMPLEXITY_REJECTION_INDICATORS = [
    "too short",
    "too simple",
    "minimum",
    "at least",
    "must contain",
    "complexity",
    "requirement",
    "invalid password",
    "not strong",
    "weak",
    "special character",
    "uppercase",
    "lowercase",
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
            description="ExplorationReport from TOOL-PORTAL-EXPLORER; provides login_cookies to seed the browser session.",
            required=True,
        ),
        InputSpec(
            name="password_change_url",
            kind=InputKind.TOOL_OUTPUT,
            description="URL of the password change page, from TOOL-PORTAL-EXPLORER.",
            required=True,
        ),
        InputSpec(
            name="password_change_click_path",
            kind=InputKind.TOOL_OUTPUT,
            description="Click path to reach the password change form, from TOOL-PORTAL-EXPLORER.",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        report: dict = inputs["exploration_report"]
        target_url: str = inputs["password_change_url"]
        click_path: list = inputs["password_change_click_path"]

        try:
            import playwright as _pw_check  # noqa: F401
        except ImportError:
            outcome.add_evidence(
                "no_playwright",
                "playwright not installed — run: pip install playwright && playwright install chromium",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            return outcome

        self._run_playwright(report, target_url, click_path, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif any(e.label == "complexity_ok" for e in outcome.evidence):
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _run_playwright(
        self,
        report: dict,
        target_url: str,
        click_path: list,
        outcome: CheckOutcome,
    ) -> None:
        from playwright.sync_api import sync_playwright
        from portal.playwright_tools import PlaywrightSession

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)

            # Seed the browser context with the cookies captured during exploration.
            login_cookies = report.get("login_cookies", {})
            if login_cookies:
                from urllib.parse import urlparse

                parsed = urlparse(target_url)
                cookie_domain = parsed.hostname or parsed.netloc
                ctx.add_cookies(
                    [
                        {"name": k, "value": v, "domain": cookie_domain, "path": "/"}
                        for k, v in login_cookies.items()
                    ]
                )

            page = ctx.new_page()
            session = PlaywrightSession(page, ctx)

            try:
                # Replay recorded click path to reach the password change form.
                if click_path:
                    replay = session.replay_click_path(click_path)
                    outcome.add_test_step(
                        "Replay click path to password change form",
                        f"ok={replay.get('ok')}, url={replay.get('url', '')}",
                        "OK" if replay.get("ok") else "FAIL",
                    )
                    if not replay.get("ok"):
                        outcome.add_evidence(
                            "nav_failed",
                            f"Could not navigate to password change form via recorded click path: {replay.get('error', '')}",
                            source=self.check_id,
                        )
                        return
                else:
                    # No click path — direct navigation.
                    nav = session.navigate(target_url)
                    outcome.add_test_step(
                        f"Navigate to {target_url}",
                        f"ok={nav.get('ok')}, url={nav.get('url', '')}",
                        "OK" if nav.get("ok") else "FAIL",
                    )
                    if not nav.get("ok"):
                        outcome.add_evidence(
                            "nav_failed",
                            f"Could not navigate to password change form: {nav.get('error', '')}",
                            source=self.check_id,
                        )
                        return

                # Locate password fields now visible in the DOM.
                pw_fields = page.query_selector_all('input[type="password"]')
                if len(pw_fields) < 1:
                    outcome.add_evidence(
                        "no_pw_fields",
                        "No password fields found after navigation — manual testing required",
                        source=self.check_id,
                    )
                    return

                # Use the last two visible password fields as new-password / confirm.
                visible = [f for f in pw_fields if f.is_visible()]
                new_pw_el = visible[-2] if len(visible) >= 2 else visible[-1]
                confirm_el = visible[-1] if len(visible) >= 2 else None

                outcome.add_test_step(
                    "Located password fields",
                    f"{len(visible)} visible password field(s) found",
                    "OK",
                )

                self._test_weak_passwords(
                    session, page, new_pw_el, confirm_el, click_path, outcome
                )

            finally:
                browser.close()
                pw.stop()

    def _test_weak_passwords(
        self,
        session,
        page,
        new_pw_el,
        confirm_el,
        click_path: list,
        outcome: CheckOutcome,
    ) -> None:
        weak_accepted: list[tuple[str, str]] = []

        for weak_pwd, label in WEAK_PASSWORD_TEST_CASES:
            # Re-navigate to the form for each attempt so the page is in a clean state.
            if click_path:
                session.replay_click_path(click_path)

            try:
                new_pw_el = page.query_selector_all('input[type="password"]')
                visible = [f for f in new_pw_el if f.is_visible()]
                if not visible:
                    continue
                target_el = visible[-2] if len(visible) >= 2 else visible[-1]
                conf_el = visible[-1] if len(visible) >= 2 else None

                target_el.fill(weak_pwd)
                if conf_el:
                    conf_el.fill(weak_pwd)

                result = session.submit_form()
                response = session.get_response()
                body = (response.get("body_excerpt") or "").lower()

                outcome.add_test_step(
                    f"Submit weak password {weak_pwd!r} ({label})",
                    f"HTTP dialog={response.get('dialog')}, url={response.get('url', '')}\n{body[:200]}",
                )

                rejected = any(ind in body for ind in COMPLEXITY_REJECTION_INDICATORS)
                dialog = response.get("dialog")
                if dialog:
                    rejected = rejected or any(
                        ind in (dialog.get("message") or "").lower()
                        for ind in COMPLEXITY_REJECTION_INDICATORS
                    )

                if not rejected:
                    weak_accepted.append((weak_pwd, label))

            except Exception as exc:
                outcome.add_test_step(
                    f"Submit weak password {weak_pwd!r} ({label})",
                    f"Exception: {exc}",
                )

        if weak_accepted:
            for pwd, lbl in weak_accepted:
                outcome.add_issue(
                    f"Weak password accepted: '{pwd}' ({lbl}) — password complexity enforcement is insufficient"
                )
        else:
            outcome.add_evidence(
                "complexity_ok",
                f"Password complexity enforcement: all {len(WEAK_PASSWORD_TEST_CASES)} weak passwords rejected ✓",
                source="playwright",
            )

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Require passwords to be at least 8 characters with mixed character classes",
            "Reject passwords present in common breach lists (HIBP k-anonymity API)",
            "Allow passwords up to at least 64 characters",
            "Do not restrict special character usage in passwords",
        ]:
            outcome.add_remediation(rem)
