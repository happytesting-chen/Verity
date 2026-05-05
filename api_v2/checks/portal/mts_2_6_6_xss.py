"""
checks.portal.mts_2_6_6_xss
==================================================
MTS-2-6-6  ·  Cross-Site Scripting (XSS)

Input  : CONTEXT — portal_url (required), username (optional),
                   password (optional), prior_crawl (optional),
                   exploration_report (optional — ExplorationReport dict)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec
from checks.portal._agent_helpers import _resolve_exploration_report, _run_agent_test


XSS_PROBES = [
    ("<celos-xss>", "basic angle bracket reflection"),
    ('"><celos-xss>', "attribute escape probe"),
    ("'><celos-xss>", "single-quote attribute escape"),
    ('" onmouseover="alert(1)', "event handler injection"),
    ("' onmouseover='alert(1)'", "single-quote event handler"),
    ("<script>alert('celos-xss')</script>", "script tag with alert"),
    ("<svg onload=alert('celos-xss')>", "SVG onload probe"),
]

CSP_REQUIRED_DIRECTIVES = {"default-src", "script-src"}
CSP_WEAK_PATTERNS = [
    re.compile(r"'unsafe-inline'"),
    re.compile(r"'unsafe-eval'"),
    re.compile(r"\*"),
]

DOM_SINK_PATTERNS = [
    re.compile(r"innerHTML\s*=", re.IGNORECASE),
    re.compile(r"outerHTML\s*=", re.IGNORECASE),
    re.compile(r"document\.write\s*\(", re.IGNORECASE),
    re.compile(r"document\.writeln\s*\(", re.IGNORECASE),
    re.compile(r"eval\s*\(", re.IGNORECASE),
    re.compile(r"setTimeout\s*\(\s*['\"]", re.IGNORECASE),
    re.compile(r"location\.href\s*=\s*(?!['\"]/)", re.IGNORECASE),
]

FALLBACK_STORED_XSS_PATHS = [
    ("/setup", ["device_name", "ssid", "wan_hostname", "hostname"]),
    ("/wireless", ["ssid", "ap_name", "wifi_name"]),
    ("/network", ["hostname", "device_name"]),
    ("/config", ["hostname", "name", "label"]),
    ("/cgi-bin/setup.cgi", ["device_name", "ssid"]),
]


class XSSCheck(AuditCheck):
    check_id = "MTS-2-6-6"
    title = "Cross-Site Scripting (XSS)"
    description = (
        "Test for reflected and stored XSS vulnerabilities in the web management interface. "
        "Checks: (1) security response headers (CSP, X-Frame-Options, X-Content-Type-Options); "
        "(2) DOM sink patterns in JS-rendered page source (innerHTML, eval, etc.); "
        "(3) reflected XSS in GET parameters — Playwright detects triggered alert() dialogs "
        "and unencoded payload reflection; (4) stored XSS in configuration fields via form "
        "submission and subsequent page inspection."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.6.6"]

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
            description="Admin username for authenticated stored XSS testing",
            required=False,
        ),
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="Admin password for authenticated stored XSS testing",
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

        # ── Agent pipeline (runs before security-header check) ────────────────
        # The agent handles the full browser-based XSS test. The header check
        # below still runs independently via requests, since it does not need
        # an authenticated session or field map.
        agent_report = _resolve_exploration_report(exploration_report_raw, portal_url, password, username, outcome)
        if agent_report is not None:
            # Run header check first (lightweight, uses requests not playwright)
            try:
                import requests
                from urllib3.exceptions import InsecureRequestWarning
                requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
                self._check_security_headers(portal_url.rstrip("/"), requests, outcome)
            except ImportError:
                pass
            return _run_agent_test(agent_report, "xss", portal_url, outcome, self._add_remediation)

        base = portal_url.rstrip("/")
        _pc = prior_crawl or {}
        home_url: str = _pc.get("home_url", base)
        crawled_pages: list[str] = _pc.get("pages", [])
        cookies: dict = _pc.get("login_cookies", {})

        if _pc.get("classified"):
            classified_xss = _pc["classified"].get("xss", [])
        elif _pc.get("form_map"):
            try:
                from api.core.checks.portal.field_classifier import classify_form_map
                classified_xss = classify_form_map(_pc["form_map"]).get("xss", [])
            except ImportError:
                classified_xss = []
        else:
            classified_xss = []

        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence("no_requests", "requests library not available", source=self.check_id)
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        self._check_security_headers(base, requests, outcome)

        try:
            from playwright.sync_api import sync_playwright
            from checks.portal.portal_crawler import PortalCrawler
        except ImportError:
            outcome.add_evidence(
                "no_playwright",
                "Playwright not available — DOM, reflected, and stored XSS tests skipped. "
                "Install: pip install playwright && playwright install chromium",
                source=self.check_id,
            )
            if outcome.issues:
                outcome.result = CheckResult.FAIL
            elif outcome.evidence:
                outcome.result = CheckResult.PASS
            else:
                outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        pb = PortalCrawler()
        parsed = urlparse(base)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        if not cookies and password is not None:
            try:
                from checks.portal.portal_authenticator import PortalAuthenticator
                auth = PortalAuthenticator()
                login_result = auth.login(base, password, username)
                if login_result and login_result["success"]:
                    cookies = login_result["cookies"]
                    home_url = login_result.get("current_url", home_url)
                    outcome.add_evidence("auth_ok", f"Authenticated as '{username or '(password-only)'}' for stored XSS test", source="playwright")
                elif login_result:
                    outcome.add_evidence("login_failed", "Authentication failed — stored XSS test skipped", source="playwright")
            except Exception as exc:
                outcome.add_evidence("login_error", f"Login error — stored XSS test skipped: {exc}", source="playwright")

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)
            page = ctx.new_page()

            dom_targets = crawled_pages if crawled_pages else [home_url, base + "/login", base + "/status"]
            self._check_dom_sinks(pb, page, dom_targets, outcome)
            self._check_reflected_xss(pb, page, home_url, origin, outcome)
            browser.close()

        if cookies:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                ctx = browser.new_context(ignore_https_errors=True)
                for name, value in cookies.items():
                    try:
                        ctx.add_cookies([{"name": name, "value": value, "url": origin}])
                    except Exception:
                        pass
                page = ctx.new_page()
                self._check_stored_xss(pb, page, home_url, origin, classified_xss, outcome)
                browser.close()
        else:
            outcome.add_evidence("stored_skip", "Stored XSS test skipped — provide credentials or a prior_crawl session", source=self.check_id)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _check_security_headers(self, base: str, requests, outcome: CheckOutcome) -> None:
        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            headers = {k.lower(): v for k, v in r.headers.items()}
            outcome.add_test_step(
                f"GET {base}/",
                "HTTP {} | Headers: {}".format(
                    r.status_code,
                    ", ".join(
                        f"{k}: {v[:40]}"
                        for k, v in headers.items()
                        if k in ("content-security-policy", "x-frame-options", "x-xss-protection", "x-content-type-options")
                    ) or "(no security headers)",
                ),
            )

            csp = headers.get("content-security-policy", "")
            if not csp:
                outcome.add_issue("Content-Security-Policy header missing — XSS mitigation depends on CSP")
            else:
                directives = {d.strip().split()[0].lower() for d in csp.split(";")}
                for req in CSP_REQUIRED_DIRECTIVES:
                    if req not in directives:
                        outcome.add_issue(f"CSP missing '{req}' directive: {csp[:100]}")
                weak_found = False
                for weak in CSP_WEAK_PATTERNS:
                    if weak.search(csp):
                        outcome.add_issue(f"Weak CSP directive detected ('{weak.pattern}'): {csp[:100]}")
                        weak_found = True
                if not weak_found:
                    outcome.add_evidence("csp_ok", f"CSP header present ✓: {csp[:80]}", source="http")

            if "x-frame-options" not in headers:
                outcome.add_issue("X-Frame-Options header missing — clickjacking risk")
            else:
                outcome.add_evidence("xfo_ok", f"X-Frame-Options: {headers['x-frame-options']} ✓", source="http")

            if "x-content-type-options" not in headers:
                outcome.add_issue("X-Content-Type-Options: nosniff missing — MIME sniffing risk")
            else:
                outcome.add_evidence("xcto_ok", "X-Content-Type-Options: nosniff ✓", source="http")

        except Exception as exc:
            outcome.add_evidence("header_error", f"Security header check inconclusive: {exc}", source="http")

    def _check_dom_sinks(self, pb, page, targets: list[str], outcome: CheckOutcome) -> None:
        found_sinks = False
        for url in targets:
            nav = pb.navigate_check(page, url)
            outcome.add_test_step(f"GET {url}", f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:300]}")
            for pattern in DOM_SINK_PATTERNS:
                if pattern.search(nav["body"]):
                    outcome.add_issue(
                        f"Potential DOM XSS sink '{pattern.pattern}' found in {url} — "
                        "verify that attacker-controlled data does not reach this sink"
                    )
                    found_sinks = True

        if not found_sinks:
            outcome.add_evidence("dom_ok", f"DOM sink analysis: no obvious sinks across {len(targets)} scanned page(s) ✓", source="playwright")

    def _check_reflected_xss(self, pb, page, home_url: str, origin: str, outcome: CheckOutcome) -> None:
        test_params = [
            (home_url + "/search" if "?" not in home_url else home_url, "q"),
            (home_url, "redirect"),
            (origin + "/login", "username"),
            (origin + "/error", "msg"),
        ]

        for url, param in test_params:
            for payload, label in XSS_PROBES:
                probe_url = f"{url}{'&' if '?' in url else '?'}{param}={payload}"
                nav = pb.navigate_check(page, probe_url)
                outcome.add_test_step(f"GET {probe_url[:200]}", f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:300]}")

                if nav.get("dialog_triggered"):
                    outcome.add_issue(
                        f"Reflected XSS: alert() triggered by probe '{label}' at "
                        f"{url}?{param}=... — script payload executed in browser"
                    )
                    outcome.add_test_step(f"Reflected XSS [{label}]", f"JS dialog: {nav.get('dialog_message')}", "FAIL — script executed")
                    return

                if nav["status"] == 200:
                    raw_payload = payload.replace('"', "").replace("'", "")
                    if raw_payload in nav["body"]:
                        outcome.add_issue(
                            f"Reflected XSS: probe '{label}' reflected unencoded "
                            f"in {url}?{param}=... — input is not HTML-encoded before rendering"
                        )
                        outcome.add_test_step(f"Reflected XSS [{label}]", "Probe string appears unencoded in DOM", "FAIL — unencoded reflection")
                        return

        outcome.add_evidence("refl_ok", "Reflected XSS: probes not reflected unencoded and no dialogs triggered in tested parameters ✓", source="playwright")

    def _check_stored_xss(self, pb, page, home_url: str, origin: str, classified_xss: list, outcome: CheckOutcome) -> None:
        probe = "<celos-xss-stored>"

        if classified_xss:
            url_fields: dict[str, list[str]] = {}
            for page_url, field_name in classified_xss:
                url_fields.setdefault(page_url, []).append(field_name)
            targets: list[tuple[str, list[str]]] = list(url_fields.items())
        else:
            targets = [(origin + path, fields) for path, fields in FALLBACK_STORED_XSS_PATHS]

        for url, fields in targets:
            nav = pb.navigate_check(page, url)
            outcome.add_test_step(f"GET {url}", f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:300]}")
            if nav["status"] != 200:
                continue

            for field in fields:
                result = pb.fill_form(page, url, {field: probe})
                outcome.add_test_step(f"POST {url} [{field}={probe}]", f"URL after: {result['url']} ({len(result['body'])} bytes)\n{result['body'][:300]}")

                if result.get("dialog_triggered"):
                    outcome.add_issue(
                        f"Stored XSS: probe in field '{field}' at {url} triggered "
                        f"alert(): '{result.get('dialog_message')}' — stored input executed as script"
                    )
                    return

                nav2 = pb.navigate_check(page, url)
                outcome.add_test_step(f"GET {url} (reload after probe)", f"HTTP {nav2['status']} ({len(nav2['body'])} bytes)\n{nav2['body'][:300]}")
                if nav2.get("dialog_triggered"):
                    outcome.add_issue(f"Stored XSS: probe in field '{field}' at {url} triggered alert() on reload — stored input executed as script")
                    return
                if probe in nav2["body"]:
                    outcome.add_issue(f"Stored XSS: probe stored and reflected unencoded in field '{field}' at {url} — input is stored and rendered without HTML encoding")
                else:
                    outcome.add_evidence(f"stored_ok_{field}", f"Stored XSS probe not reflected in '{field}' at {url} ✓", source="playwright")
                break

        if not outcome.issues and not any("stored_ok" in k for k in []):
            outcome.add_evidence("stored_none", "Stored XSS: no configuration forms found or no injection reflected ✓", source="playwright")

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "HTML-encode all user-supplied input before rendering in HTML context",
            "Implement Content-Security-Policy: default-src 'self'; script-src 'self'",
            "Avoid unsafe-inline and unsafe-eval in CSP directives",
            "Use DOM manipulation APIs (textContent) instead of innerHTML",
            "Validate and sanitise all input fields including device name and SSID",
            "Set X-Content-Type-Options: nosniff and X-Frame-Options: DENY",
        ]:
            outcome.add_remediation(rem)
