"""
MTS 2.6.1 — Web Management Interface Endpoint Discovery

Test ID: 2.6.1
MTS Reference: CLS SP-151-5 §2.6.1
Description:
    Discover hidden web management interface endpoints in three steps:
      Step 1 — Authenticate and crawl the portal in the same browser context
                via PortalCrawler.crawl_authenticated().  Authentication hands
                the live browser directly to the crawler so no second browser
                context is opened and no cookie extraction occurs.
      Step 2 — Results of the crawl (pages, forms) from the same session.
      Step 3 — Brute-force directory wordlist with the authenticated session.
                Only endpoints found here but NOT by the crawler are reported
                as findings (hidden endpoints not linked from the portal).

    Without credentials, performs an unauthenticated wordlist probe and
    reports any responsive paths.

Produces _playwright_crawl consumed by mts_2_6_3, mts_2_6_4, mts_2_6_6:
    {
        "form_map":     dict,   # {url: [form_dict]} from the crawler
        "login_cookies": dict,  # session cookies
        "pages":        list,   # all URLs visited by the crawler
        "home_url":     str,    # post-login landing URL
    }
"""

import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

COMMON_PATHS = [
    "/",
    "/login",
    "/login.asp",
    "/login.html",
    "/login.cgi",
    "/admin",
    "/admin/",
    "/admin/login",
    "/administrator",
    "/setup",
    "/setup.asp",
    "/setup.cgi",
    "/setup.html",
    "/index.asp",
    "/index.cgi",
    "/index.html",
    "/home.asp",
    "/home.cgi",
    "/config",
    "/configuration",
    "/settings",
    "/status",
    "/status.asp",
    "/status.cgi",
    "/status.html",
    "/info",
    "/about",
    "/version",
    "/sysinfo",
    "/cgi-bin/sysinfo.cgi",
    "/cgi-bin/status.cgi",
    "/upgrade",
    "/upgrade.asp",
    "/upgrade.cgi",
    "/firmware",
    "/cgi-bin/upgrade.cgi",
    "/cgi-bin/firmwareupgrade.cgi",
    "/update",
    "/fwupgrade",
    "/wireless",
    "/wifi",
    "/wlan",
    "/network",
    "/wireless.asp",
    "/wlan.asp",
    "/network.asp",
    "/cgi-bin/wireless.cgi",
    "/security",
    "/firewall",
    "/acl",
    "/access",
    "/management",
    "/advanced",
    "/system",
    "/cgi-bin/management.cgi",
    "/diagnostic",
    "/diagnostics",
    "/ping",
    "/traceroute",
    "/cgi-bin/diagnostic.cgi",
    "/debug",
    "/debug.asp",
    "/shell",
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/status",
    "/api/device",
    "/api/config",
    "/api/login",
    "/HNAP1/",
    "/cgi-bin/HNAP1.cgi",
    "/goform/",
    "/cgi-bin/goform/",
    "/backup",
    "/restore",
    "/factory_reset",
    "/log",
    "/logs",
    "/syslog",
    "/eventlog",
]


class EndpointDiscovery:
    """
    MTS 2.6.1 — Authenticated directory brute-forcing for the admin portal.
    Reports only endpoints not already discovered by the portal crawler.
    """

    def run_2_6_1(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
    ) -> dict:
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        logger.debug("[2.6.1] Starting endpoint discovery for %s", portal_url)
        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        crawled_pages: list[str] = []
        form_map: dict = {}
        login_cookies: dict = {}
        home_url: str = base
        playwright_crawl: dict = {}

        if password is not None:
            try:
                from api.core.checks.authentication.portal_crawler import PortalCrawler
            except ImportError:
                evidence.append(
                    "Playwright not available — install: "
                    "pip install playwright && playwright install chromium"
                )
                return self._build_result(issues, evidence, [], playwright_crawl)

            # ── Steps 1 + 2: Authenticate then crawl in the same browser context ──
            logger.debug("[2.6.1] Step 1: Authenticating at %s", base)
            auth_crawl = PortalCrawler().crawl_authenticated(base, password, username)
            login_result = auth_crawl.get("login")

            if login_result is None:
                evidence.append("Step 1: Playwright unavailable — skipping authenticated scan")
                logger.debug("[2.6.1] Step 1: Playwright unavailable")
            elif not login_result["success"]:
                evidence.append("Step 1: Authentication failed — skipping authenticated scan")
                logger.debug("[2.6.1] Step 1: Authentication failed")
            else:
                login_cookies = login_result["cookies"]
                home_url = login_result["current_url"]
                logger.debug(
                    "[2.6.1] Step 1: Authenticated via %s — home_url=%s",
                    login_result["login_method"], home_url,
                )
                evidence.append(
                    f"Step 1: Authenticated as '{username or '(password-only)'}' "
                    f"via {login_result['login_method']} — landed at {home_url}"
                )

                # ── Step 2: Crawl results (collected in the same browser session) ──
                crawled_pages = list(auth_crawl.get("pages", {}).keys())
                form_map = auth_crawl.get("form_map", {})
                logger.debug(
                    "[2.6.1] Step 2: Crawler finished — %d page(s), %d with forms",
                    len(crawled_pages), len(form_map),
                )

                if auth_crawl.get("tree_text"):
                    evidence.append(
                        "Step 2: Portal URL directory tree:\n" + auth_crawl["tree_text"]
                    )
                evidence.append(
                    f"Step 2: Crawler discovered {len(crawled_pages)} pages "
                    f"starting from {home_url}"
                )

                from api.core.checks.portal.field_classifier import classify_form_map
                classified = classify_form_map(form_map)
                logger.debug(
                    "[2.6.1] Step 2: Classification — sql=%d cmd=%d xss=%d pw_change=%d",
                    len(classified.get("sql", [])), len(classified.get("cmd", [])),
                    len(classified.get("xss", [])), len(classified.get("pw_change", [])),
                )

                playwright_crawl = {
                    "form_map": form_map,
                    "login_cookies": login_cookies,
                    "pages": crawled_pages,
                    "home_url": home_url,
                    "classified": classified,
                }

                # ── Step 3: Authenticated brute-force ─────────────────────────
                logger.debug(
                    "[2.6.1] Step 3: Brute-forcing %d paths (authenticated)",
                    len(COMMON_PATHS),
                )
                brute_found = self._brute_force(base, requests, login_cookies)
                crawled_norm = {u.rstrip("/") for u in crawled_pages}
                hidden = [u for u in brute_found if u.rstrip("/") not in crawled_norm]
                logger.debug(
                    "[2.6.1] Step 3: %d path(s) responded, %d hidden (not in crawl)",
                    len(brute_found), len(hidden),
                )

                evidence.append(
                    f"Step 3: Brute-forced {len(COMMON_PATHS)} paths — "
                    f"{len(brute_found)} responded, "
                    f"{len(hidden)} not found by crawler"
                )

                for url in hidden:
                    logger.debug("[2.6.1] Step 3: Hidden endpoint: %s", url)
                    issues.append(
                        f"Hidden endpoint found by brute force (not linked from portal): {url}"
                    )
                    step(
                        f"GET {url} [authenticated]",
                        "HTTP 200 — endpoint exists but was not discovered by crawler",
                        "FAIL — hidden endpoint",
                    )

                if not hidden:
                    evidence.append(
                        "Step 3: No hidden endpoints found — "
                        "all brute-forced paths already discovered by crawler ✓"
                    )

                all_endpoints = list(
                    dict.fromkeys(crawled_pages + brute_found)
                )
                return self._build_result(
                    issues, evidence, all_endpoints, playwright_crawl
                )
        else:
            logger.debug("[2.6.1] No credentials — running unauthenticated probe")
            evidence.append(
                "No credentials provided — running unauthenticated wordlist probe"
            )

        # ── Unauthenticated fallback ──────────────────────────────────────────
        logger.debug("[2.6.1] Unauthenticated brute-force of %d paths", len(COMMON_PATHS))
        unauth_found = self._brute_force(base, requests, cookies={})
        logger.debug("[2.6.1] Unauthenticated probe: %d path(s) responded", len(unauth_found))
        if unauth_found:
            evidence.append(
                f"Unauthenticated probe: {len(unauth_found)} paths responded"
            )
            for url in unauth_found:
                evidence.append(f"  {url}")
        else:
            evidence.append("Unauthenticated probe: no paths responded")

        return self._build_result(issues, evidence, unauth_found, playwright_crawl)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _brute_force(
        self, base: str, requests, cookies: dict
    ) -> list[str]:
        """
        Probe each path in COMMON_PATHS and return URLs that respond with
        HTTP 200, 401, or 403. Uses the provided cookies for authentication.
        """
        found = []
        session = requests.Session()
        for name, value in cookies.items():
            session.cookies.set(name, value)

        for path in COMMON_PATHS:
            url = base + path
            try:
                logger.debug("[2.6.1] Probing %s", url)
                r = session.get(url, timeout=4, verify=False, allow_redirects=False)
                if r.status_code in (200, 401, 403):
                    logger.debug("[2.6.1] Found %s (HTTP %d)", url, r.status_code)
                    found.append(url)
                    step(
                        f"GET {url}",
                        f"HTTP {r.status_code}",
                        "Found" if r.status_code == 200 else "Auth required",
                    )
            except Exception:
                pass

        return found

    def _build_result(
        self,
        issues: list,
        evidence: list,
        endpoints_discovered: list,
        playwright_crawl: dict,
    ) -> dict:
        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.6.1",
            "section": "2.6",
            "section_label": "Portal / Web Interface",
            "title": "Web Management Interface Endpoint Discovery",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "endpoints_discovered": endpoints_discovered,
            "_playwright_crawl": playwright_crawl,
            "remediation": [
                "Ensure all admin endpoints are reachable via authenticated navigation — "
                "hidden endpoints suggest incomplete UI coverage or forgotten debug paths",
                "Remove debug/diagnostic endpoints (/debug, /shell) from production builds",
                "Require authentication on all admin endpoints",
                "Implement RBAC so low-privilege users cannot reach sensitive endpoints",
            ],
            "reference": "CCC SP-151-5 §2.6.1",
            "checked_at": datetime.now().isoformat(),
        }
