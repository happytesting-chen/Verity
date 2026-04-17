"""
portal/injection.py — CLS SP-151-5 §8 Tests CP-3, CP-4

CP-3: Test for SQL injection vulnerabilities in the web management interface.
CP-4: Test for command injection vulnerabilities (OS command injection via
      ping/traceroute/DNS lookup diagnostic forms).

Both tests use Playwright for all authenticated form interactions so that
JavaScript-rendered forms and login flows are handled correctly.
"""

import logging
from datetime import datetime
from urllib.parse import urlparse, quote

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# ── CP-3: SQL injection payloads ─────────────────────────────────────────────
SQL_PAYLOADS = [
    # Error-based
    ("'", "single-quote"),
    ("''", "double single-quote"),
    ("'--", "comment terminator"),
    ("' OR '1'='1", "always-true OR"),
    ("' OR 1=1--", "always-true numeric"),
    ("' OR 'x'='x", "string always-true"),
    ("admin'--", "login bypass"),
    ("' UNION SELECT NULL--", "UNION probe"),
    ('" OR "1"="1', "double-quote always-true"),
    # Time-based blind (MySQL/SQLite)
    ("' AND SLEEP(2)--", "MySQL sleep"),
    ("'; SELECT pg_sleep(2)--", "Postgres sleep"),
    ("' AND 1=1 WAITFOR DELAY '0:0:2'--", "MSSQL delay"),
]

# Indicators of successful SQL injection in response
SQL_ERROR_INDICATORS = [
    "sql syntax",
    "mysql_fetch",
    "sqlite",
    "unclosed quotation",
    "odbc driver",
    "ora-",
    "pg::",
    "you have an error in your sql",
    "syntax error",
    "unterminated string",
    "supplied argument is not",
    "division by zero",
    "invalid query",
    "sqlstate",
]

# ── CP-4: Command injection payloads ─────────────────────────────────────────
CMD_PAYLOADS = [
    # Basic separators
    ("; id", "semicolon id"),
    ("| id", "pipe id"),
    ("|| id", "OR id"),
    ("&& id", "AND id"),
    ("`id`", "backtick id"),
    ("$(id)", "dollar-paren id"),
    # Newline injection
    ("\nid\n", "newline id"),
    # With safe target to see if command runs
    ("; echo verity_test_marker", "echo marker"),
    ("| echo verity_test_marker", "pipe marker"),
    # Blind: time-delay
    ("; sleep 2", "sleep delay"),
    ("| sleep 2", "pipe sleep"),
    ("&& sleep 2", "AND sleep"),
]

# Indicators of successful command injection
CMD_SUCCESS_INDICATORS = [
    "uid=",
    "gid=",
    "root",
    "www-data",
    "nobody",
    "verity_test_marker",
    "/bin/sh",
    "/bin/bash",
    "linux",
]

# Field name substrings that suggest a network diagnostic input (ping / traceroute)
_DIAG_FIELD_HINTS = {"host", "target", "addr", "ip", "address", "destination"}


class InjectionChecker:
    """
    CP-3 / CP-4 — SQL and command injection testing on the admin portal.
    """

    def run_2_6_3(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
        prior_crawl: dict | None = None,
    ) -> dict:
        """
        Run CP-3 (SQL injection) and CP-4 (command injection) checks using
        Playwright for all browser interactions.

        Args:
            portal_url:  Base URL of the device admin portal.
            username:    Admin credentials for authenticated testing.
            password:    Admin credentials for authenticated testing.
            prior_crawl: Optional crawl result from CP-1
                         (endpoint_discovery.run_2_6_1).  When provided the
                         pre-computed form_map and login_cookies are reused,
                         avoiding a second browser session.
                         Expected keys: ``form_map`` (dict), ``login_cookies`` (dict).
        """
        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # Try to import Playwright and PortalBrowser up front so we fail fast
        # with a clear message rather than silently producing MANUAL results.
        try:
            from playwright.sync_api import sync_playwright
            from api.core.checks.authentication.portal_browser import PortalBrowser
        except ImportError:
            evidence.append(
                "Playwright not available — install: "
                "pip install playwright && playwright install chromium"
            )
            return self._manual_result(issues, evidence)

        pb = PortalBrowser()
        field_info: dict | None = None
        form_map: dict = {}
        cookies: dict = {}

        # ── Login and gather form map ─────────────────────────────────────────
        if password is not None:
            # Reuse login cookies from CP-1 if available
            if prior_crawl and prior_crawl.get("login_cookies"):
                cookies = prior_crawl["login_cookies"]
                evidence.append(
                    "Reusing login session from CP-1 endpoint discovery"
                )
            else:
                login_result = pb.login(base, password, username)
                if login_result and login_result["success"]:
                    cookies = login_result["cookies"]
                    field_info = login_result["field_info"]
                    evidence.append(
                        f"Authenticated as '{username or '(password-only)'}' "
                        "for injection testing"
                    )
                elif login_result:
                    field_info = login_result.get("field_info")
                    evidence.append(
                        "Authentication failed — running unauthenticated "
                        "injection tests only"
                    )

            if cookies:
                if prior_crawl and prior_crawl.get("form_map") is not None:
                    form_map = prior_crawl["form_map"]
                    evidence.append(
                        "Reusing Playwright form map from CP-1 endpoint discovery"
                    )
                else:
                    crawl = pb.crawl(base, cookies)
                    form_map = crawl.get("form_map", {})
                    if crawl.get("tree_text"):
                        evidence.append(
                            "Portal URL directory tree:\n" + crawl["tree_text"]
                        )
        else:
            evidence.append(
                "No credentials provided — running unauthenticated injection "
                "tests only"
            )
            field_info = pb.detect_login_fields(base)

        # ── Open Playwright browser for all test interactions ─────────────────
        parsed = urlparse(base)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)

            for name, value in cookies.items():
                try:
                    ctx.add_cookies(
                        [{"name": name, "value": value, "url": origin}]
                    )
                except Exception:
                    pass

            page = ctx.new_page()

            # CP-3: SQL injection on login form
            sql_issues, sql_ev = self._test_sql_on_login(
                pb, page, base, field_info
            )
            issues += sql_issues
            evidence += sql_ev

            # CP-3: SQL injection on authenticated pages
            if cookies:
                sql_issues2, sql_ev2 = self._test_sql_authenticated(
                    pb, page, base
                )
                issues += sql_issues2
                evidence += sql_ev2

            # CP-4: Command injection on diagnostic forms
            cmd_issues, cmd_ev = self._test_command_injection(
                pb, page, base, form_map
            )
            issues += cmd_issues
            evidence += cmd_ev

            browser.close()

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.6.3 / 2.6.4",
            "title": "SQL and Command Injection",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Use parameterised queries or prepared statements for all database calls",
                "Sanitise and validate all user input before use in shell commands",
                "Use a whitelist approach for diagnostic tool inputs (IP addresses only)",
                "Run diagnostic tools with the minimum required OS privileges",
                "Implement WAF rules to block SQL and OS injection patterns",
            ],
            "reference": "CCC SP-151-5 §2.6.3 / §2.6.4",
            "checked_at": datetime.now().isoformat(),
        }

    # ── CP-3: SQL injection ───────────────────────────────────────────────────

    def _test_sql_on_login(
        self, pb, page, base: str, field_info: dict | None
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        # Navigate to the login page to confirm a form exists
        nav = pb.navigate_check(page, base)
        step(
            f"GET {base}",
            f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:5000]}",
        )
        if "password" not in nav["body"].lower():
            evidence.append(
                "SQL injection on login form: no login form at portal URL"
            )
            return issues, evidence

        pw_field = field_info["password_field"] if field_info else "password"
        user_field = (
            field_info["username_field"]
            if field_info
            and field_info["has_username"]
            and field_info["username_field"]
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
            step(
                f"POST {base}\nBody: {injected_field}={payload!r}",
                f"URL after: {result['url']} ({len(result['body'])} bytes)\n"
                f"{result['body'][:5000]}",
            )

            body = result["body"].lower()
            if any(ind in body for ind in SQL_ERROR_INDICATORS):
                issues.append(
                    f"SQL injection error disclosed on login form at {base} "
                    f"with payload '{payload}' ({label}) — "
                    "SQL error message reveals database type"
                )
                step(
                    f"Login form [{injected_field}={payload!r}]",
                    "SQL error in response body",
                    f"FAIL — SQL error disclosed ({label})",
                )
                break

            if result["dialog_triggered"]:
                issues.append(
                    f"SQL injection triggered JS dialog on login form at {base} "
                    f"with payload '{payload}' ({label}): "
                    f"'{result['dialog_message']}'"
                )
                step(
                    f"Login form [{injected_field}={payload!r}]",
                    f"JS dialog triggered: {result['dialog_message']}",
                    f"FAIL — JS dialog ({label})",
                )
                break

            if any(
                kw in body
                for kw in ["logout", "dashboard", "settings", "wireless"]
            ) and "password" not in body:
                issues.append(
                    f"SQL injection auth bypass on login form at {base} "
                    f"with payload '{payload}' ({label})"
                )
                step(
                    f"Login form [{injected_field}={payload!r}]",
                    "Admin content returned (auth bypassed)",
                    f"FAIL — SQL injection auth bypass ({label})",
                )
                break

        if not issues:
            step(
                "SQL injection — login form",
                f"Tested {len(SQL_PAYLOADS[:6])} payloads, no errors/bypass",
                "PASS",
            )
            evidence.append(
                "SQL injection on login form: no bypass or error disclosure ✓"
            )
        return issues, evidence

    def _test_sql_authenticated(
        self, pb, page, base: str
    ) -> tuple[list, list]:
        issues = []
        evidence = []
        search_paths = ["/search", "/cgi-bin/search.cgi", "/filter", "/log"]

        for path in search_paths:
            url = base + path
            nav = pb.navigate_check(page, url)
            step(
                f"GET {url}",
                f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n"
                f"{nav['body'][:5000]}",
            )
            if nav["status"] != 200:
                continue

            for payload, label in SQL_PAYLOADS[:4]:
                encoded = quote(payload, safe="")
                nav2 = pb.navigate_check(page, f"{url}?q={encoded}")
                step(
                    f"GET {url}?q={payload}",
                    f"HTTP {nav2['status']} ({len(nav2['body'])} bytes)\n"
                    f"{nav2['body'][:5000]}",
                )
                body = nav2["body"].lower()
                if any(ind in body for ind in SQL_ERROR_INDICATORS):
                    issues.append(
                        f"SQL injection error at {url}?q={payload} ({label}) — "
                        "SQL error visible in response"
                    )
                    break

        if not issues:
            evidence.append(
                "SQL injection on authenticated pages: no errors found ✓"
            )
        return issues, evidence

    # ── CP-4: Command injection ────────────────────────────────────────────────

    def _test_command_injection(
        self, pb, page, base: str, form_map: dict | None = None
    ) -> tuple[list, list]:
        """
        Test for OS command injection on diagnostic forms (ping, traceroute, etc.)
        using Playwright to submit forms through the real browser.
        """
        issues = []
        evidence = []
        tested = False

        targets: list[tuple[str, list[str]]] = []

        if form_map:
            for url, forms in form_map.items():
                for form in forms:
                    diag_fields = [
                        f["name"]
                        for f in form["fields"]
                        if f.get("type")
                        not in ("hidden", "submit", "button", "password")
                        and f.get("name")
                        and any(
                            hint in (f.get("name") or "").lower()
                            for hint in _DIAG_FIELD_HINTS
                        )
                    ]
                    if diag_fields:
                        targets.append((url, diag_fields))

        if not targets:
            FALLBACK_FORMS = [
                ("/diagnostic.asp", ["target_addr", "ping_addr", "host", "ip"]),
                ("/cgi-bin/diagnostic.cgi", ["target", "host", "addr", "ip"]),
                ("/ping.cgi", ["host", "addr", "target"]),
                ("/tools_ping.asp", ["ping_ip", "host"]),
                ("/cgi-bin/ping.cgi", ["host", "ip", "target"]),
                ("/traceroute.cgi", ["host", "target"]),
                ("/diagnostics", ["host", "target", "address"]),
            ]
            targets = [(base + path, fields) for path, fields in FALLBACK_FORMS]

        for action_url, fields in targets:
            nav = pb.navigate_check(page, action_url)
            step(
                f"GET {action_url}",
                f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n"
                f"{nav['body'][:5000]}",
            )
            # status 0 = navigation error; empty body means page doesn't exist
            if not nav["body"].strip():
                continue
            if nav["status"] not in (0, 200, 401, 403):
                continue
            tested = True

            for field in fields:
                for payload, label in CMD_PAYLOADS:
                    test_input = f"127.0.0.1{payload}"
                    result = pb.fill_form(
                        page,
                        action_url,
                        {field: test_input},
                    )
                    step(
                        f"POST {action_url}\nBody: {field}={test_input[:200]}",
                        f"URL after: {result['url']} ({len(result['body'])} bytes)\n"
                        f"{result['body'][:5000]}",
                    )
                    body = result["body"].lower()
                    if any(ind in body for ind in CMD_SUCCESS_INDICATORS):
                        issues.append(
                            f"Command injection via field '{field}' at {action_url} "
                            f"with payload '{payload}' ({label}) — "
                            "OS command output visible in response"
                        )
                        step(
                            f"POST {action_url} [{field}=127.0.0.1{payload}]",
                            "OS command output in response",
                            f"FAIL — command injection ({label})",
                        )
                        break
                if issues:
                    break

        if not tested:
            step(
                "Command injection — diagnostic forms",
                "No diagnostic forms found",
                "MANUAL",
            )
            evidence.append(
                "No diagnostic forms found — command injection test requires "
                "manual identification of ping/traceroute forms"
            )
        elif not issues:
            step(
                "Command injection — diagnostic forms",
                f"Tested {len(CMD_PAYLOADS)} payloads across {len(targets)} form(s), "
                "no OS output",
                "PASS",
            )
            evidence.append(
                "Command injection: no OS command output detected in diagnostic forms ✓"
            )

        return issues, evidence

    # ── SP-151-5 §2.6.3/§2.6.4: Input validation (network-scan level) ────────

    def check_2_6_3_network(self, ip: str, ports: list) -> dict:
        """
        2.6.3 / 2.6.4 — Verify input validation on network-accessible interfaces.
        Tests for XSS reflection and path traversal. Network-scan level check
        used by the CLS compliance assessment.
        """
        import ssl as _ssl
        import urllib.request
        import urllib.error
        import urllib.parse

        FUZZ_PAYLOADS = [
            "<script>alert(1)</script>",
            "' OR '1'='1",
            "'; DROP TABLE users;--",
            "../../../etc/passwd",
            "$(whoami)",
            "{{7*7}}",
            "<img src=x onerror=alert(1)>",
            "AAAA" * 256,
        ]

        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        if not http_ports:
            return {
                "provision": "5.13-1",
                "title": "Input Data Validation",
                "cls_level": 2,
                "result": "MANUAL",
                "issues": ["No HTTP interface found — manual testing required"],
                "evidence": [],
                "remediation": [
                    "Validate all inputs on all interfaces (GUI, API, CLI)",
                    "Follow OWASP Input Validation Cheat Sheet",
                ],
                "reference": "CCC SP-151-4 §5.13-1 | CCC SP-151-5 §2.6.3 / §2.6.4",
            }

        port = http_ports[0]
        scheme = "https" if port in (443, 8443) else "http"

        for payload in FUZZ_PAYLOADS:
            try:
                encoded = urllib.parse.quote(payload)
                url = f"{scheme}://{ip}:{port}/?q={encoded}"
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                ctx = _ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = _ssl.CERT_NONE
                try:
                    resp = urllib.request.urlopen(
                        req,
                        timeout=3,
                        context=ctx if scheme == "https" else None,
                    )
                    body = resp.read(2048).decode(errors="ignore")
                    if payload in body and "<script>" in payload.lower():
                        issues.append(
                            f"XSS payload reflected without sanitisation: {payload[:40]}"
                        )
                    elif "../" in payload and "root" in body.lower():
                        issues.append("Path traversal payload may have succeeded")
                    else:
                        evidence.append(f"Payload not reflected: {payload[:30]}")
                except urllib.error.HTTPError as e:
                    if e.code in (400, 403, 422):
                        evidence.append(f"Input validation active — HTTP {e.code} ✓")
            except Exception:
                pass

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.13-1",
            "title": "Input Data Validation",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Validate and sanitise all input on every interface",
                "Encode output to prevent XSS reflection",
                "Use allowlists not blocklists for input validation",
                "Follow OWASP Input Validation Cheat Sheet",
            ],
            "reference": "CCC SP-151-4 §5.13-1 | CCC SP-151-5 §2.6.3 / §2.6.4",
        }

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _manual_result(self, issues: list, evidence: list) -> dict:
        return {
            "test_id": "2.6.3 / 2.6.4",
            "title": "SQL and Command Injection",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Use parameterised queries or prepared statements for all database calls",
                "Sanitise and validate all user input before use in shell commands",
                "Use a whitelist approach for diagnostic tool inputs (IP addresses only)",
            ],
            "reference": "CCC SP-151-5 §2.6.3 / §2.6.4",
            "checked_at": datetime.now().isoformat(),
        }
