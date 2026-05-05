"""
checks.portal.mts_2_6_4_command_injection
==================================================
MTS-2-6-4  ·  Command Injection

Input  : CONTEXT — portal_url (required), username (optional),
                   password (optional), prior_crawl (optional),
                   exploration_report (optional — ExplorationReport dict)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec
from checks.portal._agent_helpers import _resolve_exploration_report, _run_agent_test


CMD_PAYLOADS = [
    ("; id", "semicolon id"),
    ("| id", "pipe id"),
    ("|| id", "OR id"),
    ("&& id", "AND id"),
    ("`id`", "backtick id"),
    ("$(id)", "dollar-paren id"),
    ("\nid\n", "newline id"),
    ("; echo verity_test_marker", "echo marker"),
    ("| echo verity_test_marker", "pipe marker"),
    ("; sleep 2", "sleep delay"),
    ("| sleep 2", "pipe sleep"),
    ("&& sleep 2", "AND sleep"),
]

CMD_SUCCESS_INDICATORS = [
    "uid=", "gid=", "root", "www-data", "nobody",
    "verity_test_marker", "/bin/sh", "/bin/bash", "linux",
]

FALLBACK_FORMS = [
    ("/diagnostic.asp", ["target_addr", "ping_addr", "host", "ip"]),
    ("/cgi-bin/diagnostic.cgi", ["target", "host", "addr", "ip"]),
    ("/ping.cgi", ["host", "addr", "target"]),
    ("/tools_ping.asp", ["ping_ip", "host"]),
    ("/cgi-bin/ping.cgi", ["host", "ip", "target"]),
    ("/traceroute.cgi", ["host", "target"]),
    ("/diagnostics", ["host", "target", "address"]),
]


class CommandInjectionCheck(AuditCheck):
    check_id = "MTS-2-6-4"
    title = "Command Injection"
    description = (
        "Test for OS command injection vulnerabilities in the web management interface, "
        "focusing on network diagnostic forms (ping, traceroute, DNS lookup). Uses Playwright "
        "to submit forms through the real browser. Detects command execution via output "
        "indicators (uid=, gid=, root) and the presence of a custom echo marker."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.6.4"]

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
            description="ExplorationReport dict from ExplorationAgent; enables agent-based testing",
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
            return _run_agent_test(agent_report, "cmdi", portal_url, outcome, self._add_remediation)

        base = portal_url.rstrip("/")
        _pc = prior_crawl or {}
        home_url: str = _pc.get("home_url", base)

        try:
            from playwright.sync_api import sync_playwright
            from checks.portal.portal_crawler import PortalCrawler
        except ImportError:
            outcome.add_evidence(
                "no_playwright",
                "Playwright not available — install: pip install playwright && playwright install chromium",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        pb = PortalCrawler()
        cookies: dict = _pc.get("login_cookies", {})
        classified_cmd: list = []

        if cookies:
            outcome.add_evidence("session_reuse", "Reusing login session from MTS-2-6-1 endpoint discovery", source=self.check_id)
        elif password is not None:
            try:
                from checks.portal.portal_authenticator import PortalAuthenticator
                login_result = PortalAuthenticator().login(base, password, username)
                if login_result and login_result["success"]:
                    cookies = login_result["cookies"]
                    outcome.add_evidence("auth_ok", f"Authenticated as '{username or '(password-only)'}' for command injection testing", source="playwright")
            except ImportError:
                pass
        else:
            outcome.add_evidence("no_creds", "No credentials provided — using hardcoded diagnostic paths", source=self.check_id)

        if cookies:
            try:
                from api.core.checks.portal.field_classifier import classify_form_map
                if _pc.get("classified"):
                    classified_cmd = _pc["classified"].get("cmd", [])
                    outcome.add_evidence("classified_reuse", "Reusing classified field map from MTS-2-6-1", source=self.check_id)
                elif _pc.get("form_map") is not None:
                    classified_cmd = classify_form_map(_pc["form_map"]).get("cmd", [])
            except ImportError:
                pass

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
            self._test_command_injection(pb, page, home_url, classified_cmd, outcome)
            browser.close()

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _test_command_injection(self, pb, page, home_url: str, classified_cmd: list, outcome: CheckOutcome) -> None:
        targets: list[tuple[str, list[str]]] = []
        if classified_cmd:
            url_fields: dict[str, list[str]] = {}
            for page_url, field_name in classified_cmd:
                url_fields.setdefault(page_url, []).append(field_name)
            targets = list(url_fields.items())

        if not targets:
            parsed = urlparse(home_url)
            origin = f"{parsed.scheme}://{parsed.netloc}"
            targets = [(origin + path, fields) for path, fields in FALLBACK_FORMS]

        tested = False
        for action_url, fields in targets:
            nav = pb.navigate_check(page, action_url)
            outcome.add_test_step(f"GET {action_url}", f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:300]}")
            if not nav["body"].strip() or nav["status"] not in (0, 200, 401, 403):
                continue
            tested = True

            for field in fields:
                for payload, label in CMD_PAYLOADS:
                    test_input = f"127.0.0.1{payload}"
                    result = pb.fill_form(page, action_url, {field: test_input})
                    outcome.add_test_step(
                        f"POST {action_url} [{field}=127.0.0.1{payload[:40]}]",
                        f"URL after: {result['url']} ({len(result['body'])} bytes)\n{result['body'][:300]}",
                    )
                    body = result["body"].lower()
                    if any(ind in body for ind in CMD_SUCCESS_INDICATORS):
                        outcome.add_issue(
                            f"Command injection via field '{field}' at {action_url} with payload "
                            f"'{payload}' ({label}) — OS command output visible in response"
                        )
                        outcome.add_test_step(
                            f"POST {action_url} [{field}=127.0.0.1{payload}]",
                            "OS command output in response",
                            f"FAIL — command injection ({label})",
                        )
                        return
                if outcome.issues:
                    return

        if not tested:
            outcome.add_test_step("Command injection — diagnostic forms", "No diagnostic forms found", "MANUAL")
            outcome.add_evidence("no_forms", "No diagnostic forms found — command injection test requires manual identification of ping/traceroute forms", source=self.check_id)
        elif not outcome.issues:
            outcome.add_test_step(
                "Command injection — diagnostic forms",
                f"Tested {len(CMD_PAYLOADS)} payloads across {len(targets)} form(s), no OS output",
                "PASS",
            )
            outcome.add_evidence("cmd_ok", "Command injection: no OS command output detected in diagnostic forms ✓", source="playwright")

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Sanitise and validate all user input before use in shell commands",
            "Use a whitelist approach for diagnostic tool inputs (IP addresses only)",
            "Run diagnostic tools with the minimum required OS privileges",
            "Avoid passing user input directly to shell — use exec arrays instead of strings",
            "Implement WAF rules to block OS command injection patterns",
        ]:
            outcome.add_remediation(rem)
