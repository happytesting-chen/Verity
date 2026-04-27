"""
MTS 2.6.4 — Command Injection

Test ID: 2.6.4
MTS Reference: CLS SP-151-5 §2.6.4
Description:
    Test for OS command injection vulnerabilities in the web management
    interface, focusing on network diagnostic forms (ping, traceroute, DNS
    lookup). Uses Playwright to submit forms through the real browser.
    Detects command execution via output indicators (uid=, gid=, root) and
    the presence of a custom echo marker in the response.

Dependencies: Optionally consumes _playwright_crawl (form_map + login_cookies)
    from mts_2_6_1_endpoint_discovery.EndpointDiscovery.run_2_6_1 to avoid a
    second browser login session.
"""

import logging
from datetime import datetime
from urllib.parse import urlparse

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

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

class CommandInjectionChecker:
    """
    MTS 2.6.4 — OS command injection testing on admin portal diagnostic forms.
    """

    def run_2_6_4(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
        prior_crawl: dict | None = None,
    ) -> dict:
        """
        Run command injection checks using Playwright.

        Args:
            portal_url:  Base URL of the device admin portal.
            username:    Admin credentials for authenticated testing.
            password:    Admin credentials for authenticated testing.
            prior_crawl: Crawl result from 2.6.1. Expected keys: form_map,
                         login_cookies, pages, home_url.
        """
        logger.debug("[2.6.4] Starting command injection checks for %s", portal_url)
        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")
        # Use the post-login landing page as the origin for fallback paths.
        # Falls back to portal_url if prior_crawl is not available.
        home_url = (prior_crawl or {}).get("home_url", base)

        try:
            from playwright.sync_api import sync_playwright
            from api.core.checks.authentication.portal_crawler import PortalCrawler
        except ImportError:
            evidence.append(
                "Playwright not available — install: "
                "pip install playwright && playwright install chromium"
            )
            return self._manual_result(issues, evidence)

        pb = PortalCrawler()
        cookies: dict = (prior_crawl or {}).get("login_cookies", {})
        classified_cmd: list = []

        if cookies:
            evidence.append("Reusing login session from 2.6.1 endpoint discovery")
        elif password is not None:
            from api.core.checks.authentication.portal_authenticator import PortalAuthenticator
            login_result = PortalAuthenticator().login(base, password, username)
            if login_result and login_result["success"]:
                cookies = login_result["cookies"]
                evidence.append(
                    f"Authenticated as '{username or '(password-only)'}' "
                    "for command injection testing"
                )
        else:
            evidence.append(
                "No credentials provided — falling back to hardcoded diagnostic paths"
            )

        if cookies:
            from api.core.checks.portal.field_classifier import classify_form_map
            if (prior_crawl or {}).get("classified"):
                classified_cmd = prior_crawl["classified"].get("cmd", [])
                evidence.append("Reusing classified field map from 2.6.1 endpoint discovery")
            elif (prior_crawl or {}).get("form_map") is not None:
                classified_cmd = classify_form_map(prior_crawl["form_map"]).get("cmd", [])
            else:
                evidence.append(
                    "No crawl data from 2.6.1 — falling back to hardcoded diagnostic paths"
                )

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

            logger.debug(
                "[2.6.4] Testing command injection — %d classified CMD field(s), home_url=%s",
                len(classified_cmd), home_url,
            )
            cmd_issues, cmd_ev = self._test_command_injection(pb, page, home_url, classified_cmd)
            issues += cmd_issues
            evidence += cmd_ev

            browser.close()

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.6.4",
            "section": "2.6",
            "section_label": "Portal / Web Interface",
            "title": "Command Injection",
            "cls_provision": "5.13-1",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Sanitise and validate all user input before use in shell commands",
                "Use a whitelist approach for diagnostic tool inputs (IP addresses only)",
                "Run diagnostic tools with the minimum required OS privileges",
                "Avoid passing user input directly to shell — use exec arrays instead of strings",
                "Implement WAF rules to block OS command injection patterns",
            ],
            "reference": "CCC SP-151-5 §2.6.4",
            "checked_at": datetime.now().isoformat(),
        }

    def _test_command_injection(
        self, pb, page, home_url: str, classified_cmd: list
    ) -> tuple[list, list]:
        issues = []
        evidence = []
        tested = False

        # Group (page_url, field_name) pairs by URL to form targets list.
        targets: list[tuple[str, list[str]]] = []
        if classified_cmd:
            url_fields: dict[str, list[str]] = {}
            for page_url, field_name in classified_cmd:
                url_fields.setdefault(page_url, []).append(field_name)
            targets = list(url_fields.items())

        if not targets:
            # Fallback paths are relative to the origin of home_url.
            logger.debug("[2.6.4] No classified CMD fields — using fallback diagnostic paths")
            parsed = urlparse(home_url)
            origin = f"{parsed.scheme}://{parsed.netloc}"
            FALLBACK_FORMS = [
                ("/diagnostic.asp", ["target_addr", "ping_addr", "host", "ip"]),
                ("/cgi-bin/diagnostic.cgi", ["target", "host", "addr", "ip"]),
                ("/ping.cgi", ["host", "addr", "target"]),
                ("/tools_ping.asp", ["ping_ip", "host"]),
                ("/cgi-bin/ping.cgi", ["host", "ip", "target"]),
                ("/traceroute.cgi", ["host", "target"]),
                ("/diagnostics", ["host", "target", "address"]),
            ]
            targets = [(origin + path, fields) for path, fields in FALLBACK_FORMS]

        logger.debug("[2.6.4] %d target URL(s) to test", len(targets))

        for action_url, fields in targets:
            logger.debug("[2.6.4] Checking %s (fields: %s)", action_url, fields)
            nav = pb.navigate_check(page, action_url)
            step(
                f"GET {action_url}",
                f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:5000]}",
            )
            if not nav["body"].strip():
                continue
            if nav["status"] not in (0, 200, 401, 403):
                continue
            tested = True

            for field in fields:
                for payload, label in CMD_PAYLOADS:
                    logger.debug("[2.6.4]   Payload: %s=127.0.0.1%s (%s)", field, payload, label)
                    test_input = f"127.0.0.1{payload}"
                    result = pb.fill_form(page, action_url, {field: test_input})
                    step(
                        f"POST {action_url}\nBody: {field}={test_input[:200]}",
                        f"URL after: {result['url']} ({len(result['body'])} bytes)\n{result['body'][:5000]}",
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
            step("Command injection — diagnostic forms", "No diagnostic forms found", "MANUAL")
            evidence.append(
                "No diagnostic forms found — command injection test requires "
                "manual identification of ping/traceroute forms"
            )
        elif not issues:
            step(
                "Command injection — diagnostic forms",
                f"Tested {len(CMD_PAYLOADS)} payloads across {len(targets)} form(s), no OS output",
                "PASS",
            )
            evidence.append(
                "Command injection: no OS command output detected in diagnostic forms ✓"
            )

        return issues, evidence

    def _manual_result(self, issues: list, evidence: list) -> dict:
        return {
            "test_id": "2.6.4",
            "section": "2.6",
            "section_label": "Portal / Web Interface",
            "title": "Command Injection",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Sanitise and validate all user input before use in shell commands",
                "Use a whitelist approach for diagnostic tool inputs (IP addresses only)",
            ],
            "reference": "CCC SP-151-5 §2.6.4",
            "checked_at": datetime.now().isoformat(),
        }
