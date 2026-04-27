"""
MTS 2.6.6 — Cross-Site Scripting (XSS)

Test ID: 2.6.6
MTS Reference: CLS SP-151-5 §2.6.6
Description:
    Test for reflected and stored XSS vulnerabilities in the web management
    interface. Checks:
      1. Security response headers (CSP, X-Frame-Options, X-Content-Type-Options).
      2. DOM sink patterns in JS-rendered page source (innerHTML, eval, etc.)
         across all pages discovered by the crawler (or a default set).
      3. Reflected XSS in GET parameters — Playwright detects triggered alert()
         dialogs and unencoded payload reflection in the DOM.
      4. Stored XSS in configuration fields via Playwright form submission and
         subsequent page inspection, using the crawler's form_map when available.

Dependencies: Optionally consumes _playwright_crawl (form_map + login_cookies
    + pages + home_url) from mts_2_6_1_endpoint_discovery.EndpointDiscovery
    to avoid a second login and to target actually-crawled pages.
"""

import re
import logging
from datetime import datetime
from urllib.parse import urlparse

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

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

# Fallback stored-XSS targets used when no form_map is available.
_FALLBACK_STORED_XSS_PATHS = [
    ("/setup", ["device_name", "ssid", "wan_hostname", "hostname"]),
    ("/wireless", ["ssid", "ap_name", "wifi_name"]),
    ("/network", ["hostname", "device_name"]),
    ("/config", ["hostname", "name", "label"]),
    ("/cgi-bin/setup.cgi", ["device_name", "ssid"]),
]


class XSSChecker:
    """
    MTS 2.6.6 — XSS testing on the web admin portal using Playwright.
    """

    def run_2_6_6(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
        prior_crawl: dict | None = None,
    ) -> dict:
        """
        Run XSS checks.

        Args:
            portal_url:  Base URL of the device admin portal.
            username:    Admin credentials (used only if prior_crawl has no cookies).
            password:    Admin credentials (used only if prior_crawl has no cookies).
            prior_crawl: Crawl result from 2.6.1. Expected keys: form_map,
                         login_cookies, pages, home_url.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        logger.debug("[2.6.6] Starting XSS checks for %s", portal_url)
        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # Prefer home_url from prior_crawl; fall back to portal_url.
        _pc = prior_crawl or {}
        home_url: str = _pc.get("home_url", base)
        crawled_pages: list[str] = _pc.get("pages", [])
        cookies: dict = _pc.get("login_cookies", {})

        # Prefer classifier output; compute inline if only form_map is available.
        if _pc.get("classified"):
            classified_xss = _pc["classified"].get("xss", [])
        elif _pc.get("form_map"):
            from api.core.checks.portal.field_classifier import classify_form_map
            classified_xss = classify_form_map(_pc["form_map"]).get("xss", [])
        else:
            classified_xss = []

        logger.debug(
            "[2.6.6] home_url=%s | crawled_pages=%d | classified_xss=%d",
            home_url, len(crawled_pages), len(classified_xss),
        )

        logger.debug("[2.6.6] Checking security headers at %s", base)
        hdr_issues, hdr_ev = self._check_security_headers(base, requests)
        issues += hdr_issues
        evidence += hdr_ev

        try:
            from playwright.sync_api import sync_playwright
            from api.core.checks.authentication.portal_crawler import PortalCrawler
        except ImportError:
            evidence.append(
                "Playwright not available — DOM, reflected, and stored XSS tests skipped. "
                "Install: pip install playwright && playwright install chromium"
            )
            result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
            return self._build_result(result, issues, evidence)

        pb = PortalCrawler()
        parsed = urlparse(base)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Reuse prior session cookies when available; otherwise log in fresh.
        if not cookies and password is not None:
            try:
                from api.core.checks.authentication.portal_authenticator import (
                    PortalAuthenticator,
                )
                auth = PortalAuthenticator()
                login_result = auth.login(base, password, username)
                if login_result and login_result["success"]:
                    cookies = login_result["cookies"]
                    home_url = login_result["current_url"]
                    evidence.append(
                        f"Authenticated as '{username or '(password-only)'}' "
                        "for stored XSS test"
                    )
                elif login_result:
                    evidence.append("Authentication failed — stored XSS test skipped")
            except Exception as exc:
                evidence.append(f"Login error — stored XSS test skipped: {exc}")

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)
            page = ctx.new_page()

            # DOM sink scan: use crawled pages when available, else default set.
            dom_targets = crawled_pages if crawled_pages else [
                home_url,
                base + "/login",
                base + "/status",
            ]
            logger.debug("[2.6.6] DOM sink scan: %d page(s) to scan", len(dom_targets))
            dom_issues, dom_ev = self._check_dom_sinks(pb, page, dom_targets)
            issues += dom_issues
            evidence += dom_ev

            logger.debug("[2.6.6] Reflected XSS scan (home_url=%s)", home_url)
            refl_issues, refl_ev = self._check_reflected_xss(pb, page, home_url, origin)
            issues += refl_issues
            evidence += refl_ev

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

                logger.debug(
                    "[2.6.6] Stored XSS scan: %d classified XSS field(s)", len(classified_xss)
                )
                stored_issues, stored_ev = self._check_stored_xss(
                    pb, page, home_url, origin, classified_xss
                )
                issues += stored_issues
                evidence += stored_ev

                browser.close()
        else:
            evidence.append(
                "Stored XSS test skipped — provide credentials or a prior_crawl session"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._build_result(result, issues, evidence)

    def _check_security_headers(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            headers = {k.lower(): v for k, v in r.headers.items()}
            step(
                f"GET {base}/",
                "HTTP {} | Headers: {}".format(
                    r.status_code,
                    ", ".join(
                        f"{k}: {v[:40]}"
                        for k, v in headers.items()
                        if k in (
                            "content-security-policy",
                            "x-frame-options",
                            "x-xss-protection",
                            "x-content-type-options",
                        )
                    ) or "(no security headers)",
                ),
            )

            csp = headers.get("content-security-policy", "")
            if not csp:
                issues.append(
                    "Content-Security-Policy header missing — XSS mitigation depends on CSP"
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
                            f"Weak CSP directive detected ('{weak.pattern}'): {csp[:100]}"
                        )
                        weak_found = True
                if not weak_found:
                    evidence.append(f"CSP header present ✓: {csp[:80]}")

            if "x-frame-options" not in headers:
                issues.append("X-Frame-Options header missing — clickjacking risk")
            else:
                evidence.append(f"X-Frame-Options: {headers['x-frame-options']} ✓")

            if "x-content-type-options" not in headers:
                issues.append("X-Content-Type-Options: nosniff missing — MIME sniffing risk")
            else:
                evidence.append("X-Content-Type-Options: nosniff ✓")

        except Exception as exc:
            evidence.append(f"Security header check inconclusive: {exc}")

        return issues, evidence

    def _check_dom_sinks(
        self, pb, page, targets: list[str]
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        for url in targets:
            logger.debug("[2.6.6] DOM sink scan: %s", url)
            nav = pb.navigate_check(page, url)
            step(f"GET {url}", f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:5000]}")
            for pattern in DOM_SINK_PATTERNS:
                if pattern.search(nav["body"]):
                    issues.append(
                        f"Potential DOM XSS sink '{pattern.pattern}' found in {url} — "
                        "verify that attacker-controlled data does not reach this sink"
                    )

        if not issues:
            evidence.append(
                f"DOM sink analysis: no obvious sinks across {len(targets)} scanned page(s) ✓"
            )

        return issues, evidence

    def _check_reflected_xss(
        self, pb, page, home_url: str, origin: str
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        test_params = [
            (home_url + "/search" if "?" not in home_url else home_url, "q"),
            (home_url, "redirect"),
            (origin + "/login", "username"),
            (origin + "/error", "msg"),
        ]

        for url, param in test_params:
            logger.debug("[2.6.6] Reflected XSS: probing %s?%s=...", url, param)
            for payload, label in XSS_PROBES:
                logger.debug("[2.6.6]   Probe: %s (%s)", label, payload[:40])
                probe_url = f"{url}{'&' if '?' in url else '?'}{param}={payload}"
                nav = pb.navigate_check(page, probe_url)
                step(
                    f"GET {probe_url[:200]}",
                    f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:5000]}",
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
                            f"in {url}?{param}=... — input is not HTML-encoded before rendering"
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

    def _check_stored_xss(
        self, pb, page, home_url: str, origin: str, classified_xss: list
    ) -> tuple[list, list]:
        issues = []
        evidence = []
        probe = "<celos-xss-stored>"

        # Build targets from classifier output; fall back to hardcoded paths.
        if classified_xss:
            url_fields: dict[str, list[str]] = {}
            for page_url, field_name in classified_xss:
                url_fields.setdefault(page_url, []).append(field_name)
            targets: list[tuple[str, list[str]]] = list(url_fields.items())
        else:
            logger.debug("[2.6.6] No classified XSS fields — using fallback paths")
            targets = [
                (origin + path, fields)
                for path, fields in _FALLBACK_STORED_XSS_PATHS
            ]

        logger.debug("[2.6.6] Stored XSS: %d target URL(s)", len(targets))

        for url, fields in targets:
            logger.debug("[2.6.6] Stored XSS: checking %s (fields: %s)", url, fields)
            nav = pb.navigate_check(page, url)
            step(
                f"GET {url}",
                f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:5000]}",
            )
            if nav["status"] != 200:
                continue

            for field in fields:
                logger.debug("[2.6.6]   Injecting probe into field '%s'", field)
                result = pb.fill_form(page, url, {field: probe})
                step(
                    f"POST {url}\nBody: {field}={probe}",
                    f"URL after: {result['url']} ({len(result['body'])} bytes)\n{result['body'][:5000]}",
                )

                if result["dialog_triggered"]:
                    issues.append(
                        f"Stored XSS: probe in field '{field}' at {url} triggered "
                        f"alert(): '{result['dialog_message']}' — stored input executed as script"
                    )
                    break

                nav2 = pb.navigate_check(page, url)
                step(
                    f"GET {url} (reload after probe)",
                    f"HTTP {nav2['status']} ({len(nav2['body'])} bytes)\n{nav2['body'][:5000]}",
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
                    evidence.append(f"Stored XSS probe not reflected in '{field}' at {url} ✓")
                break

        if not issues and not evidence:
            evidence.append("Stored XSS: no configuration forms found or no injection reflected ✓")

        return issues, evidence

    def _build_result(self, result: str, issues: list, evidence: list) -> dict:
        return {
            "test_id": "2.6.6",
            "section": "2.6",
            "section_label": "Portal / Web Interface",
            "title": "Cross-Site Scripting (XSS)",
            "cls_provision": "5.13-1",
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
