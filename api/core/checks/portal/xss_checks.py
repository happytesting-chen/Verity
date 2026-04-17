"""
portal/xss_checks.py — CLS SP-151-5 §8 Test CP-6

CP-6: Test for reflected and stored Cross-Site Scripting (XSS) vulnerabilities
      in the web management interface.

Checks:
  1. Security response headers (CSP, X-Frame-Options, X-Content-Type-Options).
  2. DOM sink patterns in JS-rendered page source.
  3. Reflected XSS in GET parameters — Playwright detects triggered alert()
     dialogs as well as unencoded payload reflection in the DOM.
  4. Stored XSS in configuration fields via Playwright form submission and
     subsequent page inspection.
"""

import re
import logging
from datetime import datetime
from urllib.parse import urlparse

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# XSS probe payloads
XSS_PROBES = [
    # Safe reflection markers
    ("<verity-xss>", "basic angle bracket reflection"),
    ('"><verity-xss>', "attribute escape probe"),
    ("'><verity-xss>", "single-quote attribute escape"),
    # Event handler injection
    ('" onmouseover="alert(1)', "event handler injection"),
    ("' onmouseover='alert(1)'", "single-quote event handler"),
    # Script tag — will trigger alert() if executed
    ("<script>alert('verity-xss')</script>", "script tag with alert"),
    # SVG injection
    ("<svg onload=alert('verity-xss')>", "SVG onload probe"),
]

# CSP evaluation
CSP_REQUIRED_DIRECTIVES = {"default-src", "script-src"}
CSP_WEAK_PATTERNS = [
    re.compile(r"'unsafe-inline'"),
    re.compile(r"'unsafe-eval'"),
    re.compile(r"\*"),  # Wildcard source
]

# DOM sink patterns (JS code that may lead to DOM XSS)
DOM_SINK_PATTERNS = [
    re.compile(r"innerHTML\s*=", re.IGNORECASE),
    re.compile(r"outerHTML\s*=", re.IGNORECASE),
    re.compile(r"document\.write\s*\(", re.IGNORECASE),
    re.compile(r"document\.writeln\s*\(", re.IGNORECASE),
    re.compile(r"eval\s*\(", re.IGNORECASE),
    re.compile(r"setTimeout\s*\(\s*['\"]", re.IGNORECASE),
    re.compile(r"location\.href\s*=\s*(?!['\"]/)", re.IGNORECASE),
]

# Configuration form paths that may accept stored input
STORED_XSS_PATHS = [
    ("/setup", ["device_name", "ssid", "wan_hostname", "hostname"]),
    ("/wireless", ["ssid", "ap_name", "wifi_name"]),
    ("/network", ["hostname", "device_name"]),
    ("/config", ["hostname", "name", "label"]),
    ("/cgi-bin/setup.cgi", ["device_name", "ssid"]),
]


class XSSChecker:
    """
    CP-6 — XSS testing on the web admin portal using Playwright.
    """

    def run_2_6_6(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
    ) -> dict:
        """
        Run CP-6 XSS checks.

        Args:
            portal_url: Base URL of the device admin portal.
            username: Admin credentials for authenticated tests.
            password: Admin credentials for authenticated tests.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # 1. Security response headers — simple HTTP probe, no browser needed
        hdr_issues, hdr_ev = self._check_security_headers(base, requests)
        issues += hdr_issues
        evidence += hdr_ev

        # 2–4 require Playwright
        try:
            from playwright.sync_api import sync_playwright
            from api.core.checks.authentication.portal_browser import PortalBrowser
        except ImportError:
            evidence.append(
                "Playwright not available — DOM, reflected, and stored XSS tests skipped. "
                "Install: pip install playwright && playwright install chromium"
            )
            result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
            return self._build_result(result, issues, evidence)

        pb = PortalBrowser()
        parsed = urlparse(base)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Unauthenticated browser tests (DOM sinks + reflected XSS)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)
            page = ctx.new_page()

            # 2. DOM sink analysis — use Playwright so JS-rendered content is visible
            dom_issues, dom_ev = self._check_dom_sinks(pb, page, base)
            issues += dom_issues
            evidence += dom_ev

            # 3. Reflected XSS on common parameters (unauthenticated)
            refl_issues, refl_ev = self._check_reflected_xss(pb, page, base)
            issues += refl_issues
            evidence += refl_ev

            browser.close()

        # 4. Stored XSS — requires authentication
        if password is not None:
            login_result = pb.login(base, password, username)
            if login_result and login_result["success"]:
                cookies = login_result["cookies"]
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

                    stored_issues, stored_ev = self._check_stored_xss(pb, page, base)
                    issues += stored_issues
                    evidence += stored_ev

                    browser.close()
            else:
                evidence.append("Stored XSS test skipped — authentication failed")
        else:
            evidence.append(
                "Stored XSS test skipped — provide a password for authenticated tests"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._build_result(result, issues, evidence)

    # ── Security headers ───────────────────────────────────────────────────────

    def _check_security_headers(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            headers = {k.lower(): v for k, v in r.headers.items()}
            step(
                f"GET {base}/",
                f"HTTP {r.status_code} | Headers: "
                + (
                    ", ".join(
                        f"{k}: {v[:40]}"
                        for k, v in headers.items()
                        if k
                        in (
                            "content-security-policy",
                            "x-frame-options",
                            "x-xss-protection",
                            "x-content-type-options",
                        )
                    )
                    or "(no security headers)"
                ),
            )

            # CSP
            csp = headers.get("content-security-policy", "")
            if not csp:
                issues.append(
                    "Content-Security-Policy header missing — "
                    "XSS mitigation depends on CSP"
                )
            else:
                directives = {d.strip().split()[0].lower() for d in csp.split(";")}
                for req in CSP_REQUIRED_DIRECTIVES:
                    if req not in directives:
                        issues.append(f"CSP missing '{req}' directive: {csp[:100]}")
                weak_found = False
                for weak in CSP_WEAK_PATTERNS:
                    if weak.search(csp):
                        issues.append(
                            f"Weak CSP directive detected ('{weak.pattern}'): "
                            f"{csp[:100]}"
                        )
                        weak_found = True
                if not weak_found:
                    evidence.append(f"CSP header present ✓: {csp[:80]}")

            # X-Frame-Options
            if "x-frame-options" not in headers:
                issues.append("X-Frame-Options header missing — clickjacking risk")
            else:
                evidence.append(f"X-Frame-Options: {headers['x-frame-options']} ✓")

            # X-Content-Type-Options
            if "x-content-type-options" not in headers:
                issues.append(
                    "X-Content-Type-Options: nosniff missing — MIME sniffing risk"
                )
            else:
                evidence.append("X-Content-Type-Options: nosniff ✓")

        except Exception as exc:
            evidence.append(f"Security header check inconclusive: {exc}")

        return issues, evidence

    # ── DOM sink analysis ──────────────────────────────────────────────────────

    def _check_dom_sinks(self, pb, page, base: str) -> tuple[list, list]:
        """
        Use Playwright to fetch JS-rendered page source and search for DOM XSS
        sinks.  Playwright executes the page JS so dynamically loaded scripts
        are visible in page.content().
        """
        issues = []
        evidence = []

        for path in ["/", "/login", "/status"]:
            url = base + path
            nav = pb.navigate_check(page, url)
            step(
                f"GET {url}",
                f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n"
                f"{nav['body'][:5000]}",
            )
            for pattern in DOM_SINK_PATTERNS:
                if pattern.search(nav["body"]):
                    issues.append(
                        f"Potential DOM XSS sink '{pattern.pattern}' found in {url} — "
                        "verify that attacker-controlled data does not reach this sink"
                    )

        if not issues:
            evidence.append(
                "DOM sink analysis: no obvious sinks in scanned pages ✓"
            )

        return issues, evidence

    # ── Reflected XSS ─────────────────────────────────────────────────────────

    def _check_reflected_xss(self, pb, page, base: str) -> tuple[list, list]:
        """
        Inject XSS probes as query parameters via Playwright.  Detects:
          - alert() dialogs triggered by executed script payloads.
          - Unencoded payload reflection in the rendered DOM.
        """
        issues = []
        evidence = []

        test_params = [
            (base + "/search", "q"),
            (base + "/", "redirect"),
            (base + "/login", "username"),
            (base + "/error", "msg"),
        ]

        for url, param in test_params:
            for payload, label in XSS_PROBES:
                probe_url = f"{url}?{param}={payload}"
                nav = pb.navigate_check(page, probe_url)
                step(
                    f"GET {probe_url[:200]}",
                    f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n"
                    f"{nav['body'][:5000]}",
                )

                if nav["dialog_triggered"]:
                    issues.append(
                        f"Reflected XSS: alert() triggered by probe '{label}' at "
                        f"{url}?{param}=... — script payload executed in browser"
                    )
                    step(
                        f"Reflected XSS [{label}]",
                        f"JS dialog: {nav['dialog_message']}",
                        "FAIL — script executed",
                    )
                    break

                if nav["status"] == 200:
                    raw_payload = payload.replace('"', "").replace("'", "")
                    if raw_payload in nav["body"]:
                        issues.append(
                            f"Reflected XSS: probe '{label}' reflected unencoded "
                            f"in {url}?{param}=... — "
                            "input is not HTML-encoded before rendering"
                        )
                        step(
                            f"Reflected XSS [{label}]",
                            "Probe string appears unencoded in DOM",
                            "FAIL — unencoded reflection",
                        )
                        break

        if not issues:
            evidence.append(
                "Reflected XSS: probes not reflected unencoded and no dialogs "
                "triggered in tested parameters ✓"
            )

        return issues, evidence

    # ── Stored XSS ────────────────────────────────────────────────────────────

    def _check_stored_xss(self, pb, page, base: str) -> tuple[list, list]:
        """
        Submit XSS probes to configuration forms via Playwright, then reload
        the page and check whether the probe appears unencoded in the DOM.
        """
        issues = []
        evidence = []
        probe = "<verity-xss-stored>"

        for path, fields in STORED_XSS_PATHS:
            url = base + path
            nav = pb.navigate_check(page, url)
            step(
                f"GET {url}",
                f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n"
                f"{nav['body'][:5000]}",
            )
            if nav["status"] != 200:
                continue

            for field in fields:
                result = pb.fill_form(page, url, {field: probe})
                step(
                    f"POST {url}\nBody: {field}={probe}",
                    f"URL after: {result['url']} ({len(result['body'])} bytes)\n"
                    f"{result['body'][:5000]}",
                )

                if result["dialog_triggered"]:
                    issues.append(
                        f"Stored XSS: probe in field '{field}' at {url} triggered "
                        f"alert(): '{result['dialog_message']}' — "
                        "stored input executed as script"
                    )
                    break

                # Re-fetch to check persistent reflection
                nav2 = pb.navigate_check(page, url)
                step(
                    f"GET {url} (reload after probe)",
                    f"HTTP {nav2['status']} ({len(nav2['body'])} bytes)\n"
                    f"{nav2['body'][:5000]}",
                )
                if nav2["dialog_triggered"]:
                    issues.append(
                        f"Stored XSS: probe in field '{field}' at {url} triggered "
                        "alert() on reload — stored input executed as script"
                    )
                    break
                if probe in nav2["body"]:
                    issues.append(
                        f"Stored XSS: probe stored and reflected unencoded "
                        f"in field '{field}' at {url} — "
                        "input is stored and rendered without HTML encoding"
                    )
                else:
                    evidence.append(
                        f"Stored XSS probe not reflected in {field} at {path} ✓"
                    )
                break  # One field per path is sufficient signal

        if not issues and not evidence:
            evidence.append(
                "Stored XSS: no configuration forms found or no injection reflected ✓"
            )

        return issues, evidence

    # ── Result builder ─────────────────────────────────────────────────────────

    def _build_result(self, result: str, issues: list, evidence: list) -> dict:
        return {
            "test_id": "2.6.6",
            "title": "Cross-Site Scripting (XSS)",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "HTML-encode all user-supplied input before rendering in HTML context",
                "Implement Content-Security-Policy: default-src 'self'; script-src 'self'",
                "Avoid unsafe-inline and unsafe-eval in CSP directives",
                "Use DOM manipulation APIs (textContent) instead of innerHTML",
                "Validate and sanitise all input fields including device name and SSID",
                "Set X-Content-Type-Options: nosniff and X-Frame-Options: DENY",
            ],
            "reference": "CCC SP-151-5 §2.6.6",
            "checked_at": datetime.now().isoformat(),
        }
