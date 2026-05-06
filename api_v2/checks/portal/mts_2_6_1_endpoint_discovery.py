"""
checks.portal.mts_2_6_1_endpoint_discovery
==================================================
MTS-2-6-1  ·  Web Management Interface Endpoint Discovery

Input  : CONTEXT    — portal_url (required)
         TOOL_OUTPUT — exploration_report from TOOL-PORTAL-EXPLORER (required)
Result : PASS | FAIL | MANUAL

Takes the set of pages already discovered by the portal explorer and brute-forces
a curated wordlist with the explorer's authenticated session. Any path that responds
but was not in the explorer's page list is reported as a hidden endpoint.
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
        "Discover hidden web management interface endpoints not found by the portal explorer. "
        "Uses the authenticated session and known page list from TOOL-PORTAL-EXPLORER, then "
        "brute-forces a curated wordlist and reports any path that responds but was absent "
        "from the explorer's page map."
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
            name="exploration_report",
            kind=InputKind.TOOL_OUTPUT,
            description="ExplorationReport from TOOL-PORTAL-EXPLORER providing known pages and session cookies.",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs["portal_url"]
        report: dict = inputs["exploration_report"]

        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence("no_requests", "requests library not available", source=self.check_id)
            outcome.result = CheckResult.MANUAL
            return outcome

        base = portal_url.rstrip("/")
        login_cookies: dict = report.get("login_cookies", {})
        pages_visited: list[str] = report.get("pages_visited", [])
        known = {u.rstrip("/") for u in pages_visited}

        outcome.add_evidence(
            "known_pages",
            f"Portal explorer discovered {len(pages_visited)} pages — brute-forcing {len(COMMON_PATHS)} paths",
            source="agent",
        )

        brute_found = self._brute_force(base, requests, login_cookies)
        hidden = [u for u in brute_found if u.rstrip("/") not in known]

        outcome.add_evidence(
            "brute_result",
            f"Brute-forced {len(COMMON_PATHS)} paths — {len(brute_found)} responded, {len(hidden)} not in explorer report",
            source="http",
        )
        for url in hidden:
            outcome.add_issue(f"Hidden endpoint found by brute force (not discovered by portal explorer): {url}")
            outcome.add_test_step(
                f"GET {url} [authenticated]",
                "Endpoint responds but was absent from portal explorer page map",
                "FAIL — hidden endpoint",
            )
        if not hidden:
            outcome.add_evidence(
                "no_hidden",
                "No hidden endpoints found — all brute-forced paths already known to portal explorer ✓",
                source="http",
            )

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
