"""
checks.portal.mts_2_6_1_endpoint_discovery
==================================================
MTS-2-6-1  ·  Web Management Interface Endpoint Discovery

Input  : CONTEXT — portal_url (required), username (optional), password (optional)
Result : PASS | FAIL | MANUAL

Produces prior_crawl output consumed by MTS-2-6-3, 2-6-4, 2-6-6:
    {"form_map": dict, "login_cookies": dict, "pages": list, "home_url": str, "classified": dict}
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


COMMON_PATHS = [
    "/", "/login", "/login.asp", "/login.html", "/login.cgi",
    "/admin", "/admin/", "/admin/login", "/administrator",
    "/setup", "/setup.asp", "/setup.cgi", "/setup.html",
    "/index.asp", "/index.cgi", "/index.html", "/home.asp", "/home.cgi",
    "/config", "/configuration", "/settings",
    "/status", "/status.asp", "/status.cgi", "/status.html",
    "/info", "/about", "/version", "/sysinfo",
    "/cgi-bin/sysinfo.cgi", "/cgi-bin/status.cgi",
    "/upgrade", "/upgrade.asp", "/upgrade.cgi", "/firmware",
    "/cgi-bin/upgrade.cgi", "/cgi-bin/firmwareupgrade.cgi",
    "/update", "/fwupgrade",
    "/wireless", "/wifi", "/wlan", "/network",
    "/wireless.asp", "/wlan.asp", "/network.asp", "/cgi-bin/wireless.cgi",
    "/security", "/firewall", "/acl", "/access",
    "/management", "/advanced", "/system", "/cgi-bin/management.cgi",
    "/diagnostic", "/diagnostics", "/ping", "/traceroute", "/cgi-bin/diagnostic.cgi",
    "/debug", "/debug.asp", "/shell",
    "/api", "/api/v1", "/api/v2", "/api/status", "/api/device", "/api/config", "/api/login",
    "/HNAP1/", "/cgi-bin/HNAP1.cgi", "/goform/", "/cgi-bin/goform/",
    "/backup", "/restore", "/factory_reset",
    "/log", "/logs", "/syslog", "/eventlog",
]


class EndpointDiscoveryCheck(AuditCheck):
    check_id = "MTS-2-6-1"
    title = "Web Management Interface Endpoint Discovery"
    description = (
        "Discover hidden web management interface endpoints. Steps: (1) authenticate and crawl "
        "the portal via Playwright PortalCrawler; (2) brute-force directory wordlist with the "
        "authenticated session, reporting paths not found by the crawler as hidden endpoints. "
        "Without credentials, performs an unauthenticated wordlist probe."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.MEDIUM
    references = ["CCC SP-151-5 §2.6.1"]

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
            description="Admin username for authenticated crawl",
            required=False,
        ),
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="Admin password for authenticated crawl",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs.get("portal_url", "")
        username: str | None = inputs.get("username")
        password: str | None = inputs.get("password")

        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence("no_requests", "requests library not available", source=self.check_id)
            outcome.result = CheckResult.MANUAL
            return outcome

        base = portal_url.rstrip("/")
        playwright_crawl: dict = {}
        crawled_pages: list[str] = []

        if password is not None:
            try:
                from checks.portal.portal_crawler import PortalCrawler
            except ImportError:
                outcome.add_evidence(
                    "no_playwright",
                    "Playwright not available — install: pip install playwright && playwright install chromium",
                    source=self.check_id,
                )
                outcome.result = CheckResult.MANUAL
                return outcome

            auth_crawl = PortalCrawler().crawl_authenticated(base, password, username)
            login_result = auth_crawl.get("login")

            if login_result is None:
                outcome.add_evidence("playwright_unavailable", "Step 1: Playwright unavailable — skipping authenticated scan", source=self.check_id)
            elif not login_result["success"]:
                outcome.add_evidence("login_failed", "Step 1: Authentication failed — skipping authenticated scan", source=self.check_id)
            else:
                login_cookies = login_result["cookies"]
                home_url = login_result["current_url"]
                outcome.add_evidence(
                    "auth_ok",
                    f"Step 1: Authenticated as '{username or '(password-only)'}' via {login_result['login_method']} — landed at {home_url}",
                    source="playwright",
                )

                crawled_pages = list(auth_crawl.get("pages", {}).keys())
                form_map = auth_crawl.get("form_map", {})

                if auth_crawl.get("tree_text"):
                    outcome.add_evidence("portal_tree", "Step 2: Portal URL directory tree:\n" + auth_crawl["tree_text"], source="playwright")
                outcome.add_evidence("crawl_done", f"Step 2: Crawler discovered {len(crawled_pages)} pages starting from {home_url}", source="playwright")

                try:
                    from api.core.checks.portal.field_classifier import classify_form_map
                    classified = classify_form_map(form_map)
                except ImportError:
                    classified = {}

                playwright_crawl = {
                    "form_map": form_map,
                    "login_cookies": login_cookies,
                    "pages": crawled_pages,
                    "home_url": home_url,
                    "classified": classified,
                }

                brute_found = self._brute_force(base, requests, login_cookies)
                crawled_norm = {u.rstrip("/") for u in crawled_pages}
                hidden = [u for u in brute_found if u.rstrip("/") not in crawled_norm]

                outcome.add_evidence(
                    "brute_result",
                    f"Step 3: Brute-forced {len(COMMON_PATHS)} paths — {len(brute_found)} responded, {len(hidden)} not found by crawler",
                    source="http",
                )

                for url in hidden:
                    outcome.add_issue(f"Hidden endpoint found by brute force (not linked from portal): {url}")
                    outcome.add_test_step(f"GET {url} [authenticated]", "HTTP 200 — endpoint exists but was not discovered by crawler", "FAIL — hidden endpoint")

                if not hidden:
                    outcome.add_evidence("no_hidden", "Step 3: No hidden endpoints found — all brute-forced paths already discovered by crawler ✓", source="http")

                if outcome.issues:
                    outcome.result = CheckResult.FAIL
                elif outcome.evidence:
                    outcome.result = CheckResult.PASS
                else:
                    outcome.result = CheckResult.MANUAL

                for rem in [
                    "Remove or protect unlisted admin endpoints discovered by brute force",
                    "Require authentication on all management interface paths",
                    "Disable debug/diagnostic pages (/debug, /shell) in production firmware",
                ]:
                    outcome.add_remediation(rem)
                return outcome
        else:
            outcome.add_evidence("no_creds", "No credentials provided — running unauthenticated wordlist probe", source=self.check_id)

        unauth_found = self._brute_force(base, requests, cookies={})
        if unauth_found:
            outcome.add_evidence("unauth_found", f"Unauthenticated probe: {len(unauth_found)} paths responded", source="http")
            for url in unauth_found:
                outcome.add_evidence("path_found", f"  {url}", source="http")
        else:
            outcome.add_evidence("unauth_none", "Unauthenticated probe: no paths responded", source="http")

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Remove or protect unlisted admin endpoints discovered by brute force",
            "Require authentication on all management interface paths",
            "Disable debug/diagnostic pages (/debug, /shell) in production firmware",
        ]:
            outcome.add_remediation(rem)

        return outcome

    @staticmethod
    def _brute_force(base: str, requests, cookies: dict) -> list[str]:
        found = []
        session = requests.Session()
        for name, value in cookies.items():
            session.cookies.set(name, value)

        for path in COMMON_PATHS:
            url = base + path
            try:
                r = session.get(url, timeout=4, verify=False, allow_redirects=False)
                if r.status_code in (200, 401, 403):
                    found.append(url)
            except Exception:
                pass
        return found
