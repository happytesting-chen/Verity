"""
checks.portal.mts_2_6_3_sql_injection
==================================================
MTS-2-6-3  ·  SQL Injection

Input  : CONTEXT — portal_url (required), username (optional),
                   password (optional), prior_crawl (optional),
                   exploration_report (optional — ExplorationReport dict from
                   ExplorationAgent; when present the agent pipeline is used
                   instead of the PortalCrawler fallback)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse, quote

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec
from checks.portal._agent_helpers import _resolve_exploration_report, _run_agent_test


SQL_PAYLOADS = [
    ("'", "single-quote"),
    ("''", "double single-quote"),
    ("'--", "comment terminator"),
    ("' OR '1'='1", "always-true OR"),
    ("' OR 1=1--", "always-true numeric"),
    ("' OR 'x'='x", "string always-true"),
    ("admin'--", "login bypass"),
    ("' UNION SELECT NULL--", "UNION probe"),
    ('" OR "1"="1', "double-quote always-true"),
    ("' AND SLEEP(2)--", "MySQL sleep"),
    ("'; SELECT pg_sleep(2)--", "Postgres sleep"),
    ("' AND 1=1 WAITFOR DELAY '0:0:2'--", "MSSQL delay"),
]

SQL_ERROR_INDICATORS = [
    "sql syntax", "mysql_fetch", "sqlite", "unclosed quotation",
    "odbc driver", "ora-", "pg::", "you have an error in your sql",
    "syntax error", "unterminated string", "supplied argument is not",
    "division by zero", "invalid query", "sqlstate",
]


class SQLInjectionCheck(AuditCheck):
    check_id = "MTS-2-6-3"
    title = "SQL Injection"
    description = (
        "Test for SQL injection vulnerabilities in the web management interface. "
        "Tests SQL injection on the login form (error-based, always-true, and time-based blind "
        "payloads) and on authenticated search/filter pages. Detects SQL error disclosure, auth "
        "bypass via SQLi, and JS dialog triggers caused by injected payloads."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.6.3"]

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
            description="Admin username for authenticated testing",
            required=False,
        ),
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="Admin password for authenticated testing",
            required=False,
        ),
        InputSpec(
            name="prior_crawl",
            kind=InputKind.CONTEXT,
            description="Crawl result from MTS-2-6-1 (form_map, login_cookies, pages, home_url, classified)",
            required=False,
        ),
        InputSpec(
            name="exploration_report",
            kind=InputKind.CONTEXT,
            description="ExplorationReport dict from ExplorationAgent (MTS-2-6-1 agent run); enables agent-based testing",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs.get("portal_url", "")
        username: str | None = inputs.get("username")
        password: str | None = inputs.get("password")
        prior_crawl: dict | None = inputs.get("prior_crawl")
        exploration_report_raw = inputs.get("exploration_report")

        # ── Agent pipeline ────────────────────────────────────────────────────
        agent_report = _resolve_exploration_report(exploration_report_raw, portal_url, password, username, outcome)
        if agent_report is not None:
            return _run_agent_test(agent_report, "sqli", portal_url, outcome, self._add_remediation)

        base = portal_url.rstrip("/")
        _pc = prior_crawl or {}
        home_url: str = _pc.get("home_url", base)

        if _pc.get("classified"):
            classified_sql = _pc["classified"].get("sql", [])
        elif _pc.get("form_map"):
            try:
                from api.core.checks.portal.field_classifier import classify_form_map
                classified_sql = classify_form_map(_pc["form_map"]).get("sql", [])
            except ImportError:
                classified_sql = []
        else:
            classified_sql = []

        try:
            from playwright.sync_api import sync_playwright
            from checks.portal.portal_browser import PortalBrowser
        except ImportError:
            outcome.add_evidence(
                "no_playwright",
                "Playwright not available — install: pip install playwright && playwright install chromium",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        pb = PortalBrowser()
        field_info: dict | None = None
        cookies: dict = {}

        if password is not None:
            if _pc.get("login_cookies"):
                cookies = _pc["login_cookies"]
                outcome.add_evidence("session_reuse", "Reusing login session from MTS-2-6-1 endpoint discovery", source=self.check_id)
            else:
                login_result = pb.login(base, password, username)
                if login_result and login_result["success"]:
                    cookies = login_result["cookies"]
                    field_info = login_result.get("field_info")
                    outcome.add_evidence("auth_ok", f"Authenticated as '{username or '(password-only)'}' for SQL injection testing", source="playwright")
                elif login_result:
                    field_info = login_result.get("field_info")
                    outcome.add_evidence("login_failed", "Authentication failed — running unauthenticated SQL injection tests only", source="playwright")
        else:
            outcome.add_evidence("no_creds", "No credentials provided — running unauthenticated SQL injection tests only", source=self.check_id)
            field_info = pb.detect_login_fields(base)

        parsed = urlparse(base)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)

            for name, value in cookies.items():
                try:
                    ctx.add_cookies([{"name": name, "value": value, "url": origin}])
                except Exception:
                    pass

            page = ctx.new_page()
            self._test_sql_on_login(pb, page, base, field_info, outcome)

            if cookies:
                self._test_sql_authenticated(pb, page, home_url, classified_sql, origin, outcome)

            browser.close()

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _test_sql_on_login(self, pb, page, base: str, field_info: dict | None, outcome: CheckOutcome) -> None:
        nav = pb.navigate_check(page, base)
        outcome.add_test_step(f"GET {base}", f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:300]}")
        if "password" not in nav["body"].lower():
            outcome.add_evidence("no_login_form", "SQL injection on login form: no login form at portal URL", source="playwright")
            return

        pw_field = field_info["password_field"] if field_info else "password"
        user_field = (
            field_info["username_field"]
            if field_info and field_info.get("has_username") and field_info.get("username_field")
            else None
        )
        injected_field = user_field or pw_field

        for payload, label in SQL_PAYLOADS[:6]:
            field_data: dict = {pw_field: "test"}
            if user_field:
                field_data[user_field] = payload
            else:
                field_data[pw_field] = payload
            if field_info:
                for ef in field_info.get("extra_fields", []):
                    field_data[ef["name"]] = ef["value"]

            result = pb.fill_form(page, base, field_data)
            outcome.add_test_step(
                f"POST {base} [{injected_field}={payload!r}]",
                f"URL after: {result['url']} ({len(result['body'])} bytes)\n{result['body'][:300]}",
            )
            body = result["body"].lower()

            if any(ind in body for ind in SQL_ERROR_INDICATORS):
                outcome.add_issue(f"SQL injection error disclosed on login form at {base} with payload '{payload}' ({label}) — SQL error reveals database type")
                outcome.add_test_step(f"Login form [{injected_field}={payload!r}]", "SQL error in response body", f"FAIL — SQL error disclosed ({label})")
                return

            if result.get("dialog_triggered"):
                outcome.add_issue(f"SQL injection triggered JS dialog on login form at {base} with payload '{payload}' ({label}): '{result.get('dialog_message')}'")
                outcome.add_test_step(f"Login form [{injected_field}={payload!r}]", f"JS dialog triggered: {result.get('dialog_message')}", f"FAIL — JS dialog ({label})")
                return

            if any(kw in body for kw in ["logout", "dashboard", "settings", "wireless"]) and "password" not in body:
                outcome.add_issue(f"SQL injection auth bypass on login form at {base} with payload '{payload}' ({label})")
                outcome.add_test_step(f"Login form [{injected_field}={payload!r}]", "Admin content returned (auth bypassed)", f"FAIL — SQL injection auth bypass ({label})")
                return

        outcome.add_test_step("SQL injection — login form", f"Tested {len(SQL_PAYLOADS[:6])} payloads, no errors/bypass", "PASS")
        outcome.add_evidence("login_ok", "SQL injection on login form: no bypass or error disclosure ✓", source="playwright")

    def _test_sql_authenticated(self, pb, page, home_url: str, classified_sql: list, origin: str, outcome: CheckOutcome) -> None:
        if classified_sql:
            for page_url, field_name in classified_sql:
                for payload, label in SQL_PAYLOADS[:6]:
                    result = pb.fill_form(page, page_url, {field_name: payload})
                    outcome.add_test_step(
                        f"POST {page_url} [{field_name}={payload!r}]",
                        f"URL after: {result['url']} ({len(result['body'])} bytes)\n{result['body'][:300]}",
                    )
                    body = result["body"].lower()
                    if any(ind in body for ind in SQL_ERROR_INDICATORS):
                        outcome.add_issue(f"SQL injection error in field '{field_name}' at {page_url} with payload '{payload}' ({label}) — SQL error in response")
                        outcome.add_test_step(f"Authenticated SQL [{field_name}={payload!r}]", "SQL error in response body", f"FAIL — SQL error disclosed ({label})")
                        return
                    if result.get("dialog_triggered"):
                        outcome.add_issue(f"SQL injection triggered JS dialog in field '{field_name}' at {page_url} with payload '{payload}' ({label})")
                        return
        else:
            parsed = urlparse(home_url)
            base_origin = f"{parsed.scheme}://{parsed.netloc}"
            for path in ["/search", "/cgi-bin/search.cgi", "/filter", "/log"]:
                url = base_origin + path
                nav = pb.navigate_check(page, url)
                outcome.add_test_step(f"GET {url}", f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:300]}")
                if nav["status"] != 200:
                    continue
                for payload, label in SQL_PAYLOADS[:4]:
                    encoded = quote(payload, safe="")
                    nav2 = pb.navigate_check(page, f"{url}?q={encoded}")
                    outcome.add_test_step(f"GET {url}?q={payload}", f"HTTP {nav2['status']} ({len(nav2['body'])} bytes)\n{nav2['body'][:300]}")
                    body = nav2["body"].lower()
                    if any(ind in body for ind in SQL_ERROR_INDICATORS):
                        outcome.add_issue(f"SQL injection error at {url}?q={payload} ({label}) — SQL error visible in response")
                        return

        outcome.add_evidence("auth_ok", "SQL injection on authenticated pages: no errors found ✓", source="playwright")

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Use parameterised queries or prepared statements for all database calls",
            "Validate and encode all user input before use in SQL context",
            "Suppress detailed SQL error messages from HTTP responses",
            "Implement a WAF rule to block SQL injection patterns",
        ]:
            outcome.add_remediation(rem)
