"""
portal/injection.py — CLS SP-151-5 §8 Tests CP-3, CP-4

CP-3: Test for SQL injection vulnerabilities in the web management interface.
CP-4: Test for command injection vulnerabilities (OS command injection via
      ping/traceroute/DNS lookup diagnostic forms).

Both tests require an authenticated session (username/password) to access
the forms where injection points typically appear.
"""

import re
import logging
from datetime import datetime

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

# Common diagnostic form paths and their field names
DIAGNOSTIC_FORMS = [
    ("/diagnostic.asp", ["target_addr", "ping_addr", "host", "ip"]),
    ("/cgi-bin/diagnostic.cgi", ["target", "host", "addr", "ip"]),
    ("/ping.cgi", ["host", "addr", "target"]),
    ("/tools_ping.asp", ["ping_ip", "host"]),
    ("/cgi-bin/ping.cgi", ["host", "ip", "target"]),
    ("/traceroute.cgi", ["host", "target"]),
    ("/diagnostics", ["host", "target", "address"]),
]

# Login form paths
LOGIN_PATHS = ["/login", "/admin/login", "/", "/admin", "/cgi-bin/login.cgi"]


class InjectionChecker:
    """
    CP-3 / CP-4 — SQL and command injection testing on the admin portal.
    """

    def run_2_6_3(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
    ) -> dict:
        """
        Run CP-3 (SQL injection) and CP-4 (command injection) checks.

        Args:
            portal_url: Base URL of the device admin portal.
            username: Admin credentials for authenticated testing.
            password: Admin credentials for authenticated testing.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        session = requests.Session()
        session.verify = False

        if username and password:
            logged_in = self._login(session, base, username, password)
            if logged_in:
                evidence.append(f"Authenticated as '{username}' for injection testing")
            else:
                evidence.append(
                    "Authentication failed — running unauthenticated injection tests only"
                )
        else:
            evidence.append(
                "No credentials provided — running unauthenticated injection tests only"
            )

        # CP-3: SQL injection on login form (common even without auth)
        sql_issues, sql_ev = self._test_sql_on_login(base, requests)
        issues += sql_issues
        evidence += sql_ev

        # CP-3: SQL injection on authenticated forms
        sql_issues2, sql_ev2 = self._test_sql_authenticated(session, base)
        issues += sql_issues2
        evidence += sql_ev2

        # CP-4: Command injection on diagnostic forms
        cmd_issues, cmd_ev = self._test_command_injection(session, base)
        issues += cmd_issues
        evidence += cmd_ev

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

    def _test_sql_on_login(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in LOGIN_PATHS:
            url = base + path
            try:
                r = requests.get(url, timeout=4, verify=False)
                step(
                    f"GET {url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if "password" not in r.text.lower():
                    continue
                # Found login form
                for payload, label in SQL_PAYLOADS[:6]:  # Basic SQLi on login
                    try:
                        resp = requests.post(
                            url,
                            data={
                                "username": payload,
                                "password": "test",
                                "password_": "test",
                            },
                            timeout=5,
                            verify=False,
                        )
                        step(
                            f"POST {url}\nBody: username={payload!r}, password=test",
                            f"HTTP {resp.status_code} ({len(resp.content)} bytes)\n{resp.text[:5000]}",
                        )
                        body = resp.text.lower()
                        if any(ind in body for ind in SQL_ERROR_INDICATORS):
                            issues.append(
                                f"SQL injection error disclosed on login form at {url} "
                                f"with payload '{payload}' ({label}) — "
                                "SQL error message reveals database type"
                            )
                            step(
                                f"POST {url} [username={payload!r}]",
                                f"HTTP {resp.status_code} — SQL error in response",
                                f"FAIL — SQL error disclosed ({label})",
                            )
                            break
                        # Check for authentication bypass (got past login)
                        if (
                            resp.status_code == 200
                            and any(
                                kw in body
                                for kw in [
                                    "logout",
                                    "dashboard",
                                    "settings",
                                    "wireless",
                                ]
                            )
                            and "password" not in body
                        ):
                            issues.append(
                                f"SQL injection auth bypass on login form at {url} "
                                f"with payload '{payload}' ({label})"
                            )
                            step(
                                f"POST {url} [username={payload!r}]",
                                f"HTTP 200 — admin content returned (auth bypassed)",
                                f"FAIL — SQL injection auth bypass ({label})",
                            )
                            break
                    except Exception as exc:
                        step(
                            f"POST {url}\nBody: username={payload!r}, password=test",
                            f"Exception: {exc}",
                        )
                break  # Only test the first found login form
            except Exception as exc:
                step(f"GET {url}", f"Exception: {exc}")

        if not issues:
            step(
                f"SQL injection — login form",
                f"Tested {len(SQL_PAYLOADS[:6])} payloads, no errors/bypass",
                "PASS",
            )
            evidence.append(
                "SQL injection on login form: no bypass or error disclosure ✓"
            )
        return issues, evidence

    def _test_sql_authenticated(self, session, base: str) -> tuple[list, list]:
        issues = []
        evidence = []
        search_paths = ["/search", "/cgi-bin/search.cgi", "/filter", "/log"]

        for path in search_paths:
            url = base + path
            try:
                r = session.get(url, timeout=4)
                step(
                    f"GET {url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code != 200:
                    continue
                for payload, label in SQL_PAYLOADS[:4]:
                    try:
                        resp = session.get(f"{url}?q={payload}", timeout=5)
                        step(
                            f"GET {url}?q={payload}",
                            f"HTTP {resp.status_code} ({len(resp.content)} bytes)\n{resp.text[:5000]}",
                        )
                        body = resp.text.lower()
                        if any(ind in body for ind in SQL_ERROR_INDICATORS):
                            issues.append(
                                f"SQL injection error at {url}?q={payload} ({label}) — "
                                "SQL error visible in response"
                            )
                            break
                    except Exception as exc:
                        step(f"GET {url}?q={payload}", f"Exception: {exc}")
            except Exception as exc:
                step(f"GET {url}", f"Exception: {exc}")

        if not issues:
            evidence.append("SQL injection on authenticated pages: no errors found ✓")
        return issues, evidence

    # ── CP-4: Command injection ────────────────────────────────────────────────

    def _test_command_injection(self, session, base: str) -> tuple[list, list]:
        issues = []
        evidence = []
        tested = False

        for path, fields in DIAGNOSTIC_FORMS:
            url = base + path
            try:
                r = session.get(url, timeout=4)
                step(
                    f"GET {url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code not in (200, 401, 403):
                    continue
                tested = True

                for field in fields:
                    for payload, label in CMD_PAYLOADS:
                        test_input = f"127.0.0.1{payload}"
                        try:
                            resp = session.post(
                                url,
                                data={field: test_input},
                                timeout=6,
                            )
                            step(
                                f"POST {url}\nBody: {field}={test_input[:200]}",
                                f"HTTP {resp.status_code} ({len(resp.content)} bytes)\n{resp.text[:5000]}",
                            )
                            body = resp.text.lower()
                            if any(ind in body for ind in CMD_SUCCESS_INDICATORS):
                                issues.append(
                                    f"Command injection via field '{field}' at {url} "
                                    f"with payload '{payload}' ({label}) — "
                                    "OS command output visible in response"
                                )
                                step(
                                    f"POST {url} [{field}=127.0.0.1{payload}]",
                                    f"HTTP {resp.status_code} — OS command output in response",
                                    f"FAIL — command injection ({label})",
                                )
                                break
                        except Exception as exc:
                            step(
                                f"POST {url}\nBody: {field}={test_input[:200]}",
                                f"Exception: {exc}",
                            )
                    if issues:
                        break
            except Exception as exc:
                step(f"GET {url}", f"Exception: {exc}")

        if not tested:
            step(
                f"Command injection — diagnostic forms",
                "No diagnostic forms found",
                "MANUAL",
            )
            evidence.append(
                "No diagnostic forms found — command injection test requires "
                "manual identification of ping/traceroute forms"
            )
        elif not issues:
            step(
                f"Command injection — diagnostic forms",
                f"Tested {len(CMD_PAYLOADS)} payloads, no OS output",
                "PASS",
            )
            evidence.append(
                "Command injection: no OS command output detected in diagnostic forms ✓"
            )

        return issues, evidence

    # ── Login helper ───────────────────────────────────────────────────────────

    def _login(self, session, base: str, username: str, password: str) -> bool:
        for path in LOGIN_PATHS:
            try:
                r = session.get(base + path, timeout=5)
                if "password" not in r.text.lower():
                    continue
                action_match = re.search(
                    r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE
                )
                action = action_match.group(1) if action_match else path
                if not action.startswith("http"):
                    action = (
                        base
                        + ("" if action.startswith("/") else "/")
                        + action.lstrip("/")
                    )
                csrf_match = re.search(
                    r'name=["\'](_?csrf_?token|_?token)["\'].*?value=["\']([^"\']+)["\']',
                    r.text,
                    re.IGNORECASE,
                )
                data = {"username": username, "password": password}
                if csrf_match:
                    data[csrf_match.group(1)] = csrf_match.group(2)
                resp = session.post(action, data=data, timeout=5, allow_redirects=True)
                if resp.status_code == 200 and "password" not in resp.text.lower():
                    return True
                if resp.status_code in (302, 303):
                    return True
            except Exception:
                pass
        return False

    # ── SP-151-5 §2.6.3/§2.6.4: Input validation (network-scan level) ───────────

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
