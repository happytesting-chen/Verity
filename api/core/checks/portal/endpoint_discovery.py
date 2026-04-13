"""
portal/endpoint_discovery.py — CLS SP-151-5 §8 Test CP-1

CP-1: Discover all web management interface endpoints, including:
  - Phase 1 (blind unauthenticated): probe 50+ common IoT/router paths.
  - Phase 2 (authenticated spider): login and crawl all reachable links/forms.
  - Phase 3 (unauthenticated replay): replay Phase 2 URLs without session to
    check for missing authentication controls.

Requires portal_url (base URL of the admin interface).
username / password are optional but required for Phase 2 and 3.
"""

import re
import logging
from datetime import datetime
from urllib.parse import urljoin, urlparse

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# Phase 1: Common IoT/router admin paths to probe
COMMON_PATHS = [
    # Root / login
    "/",
    "/login",
    "/login.asp",
    "/login.html",
    "/login.cgi",
    "/admin",
    "/admin/",
    "/admin/login",
    "/administrator",
    # Setup / configuration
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
    # Device info / status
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
    # Firmware / update
    "/upgrade",
    "/upgrade.asp",
    "/upgrade.cgi",
    "/firmware",
    "/cgi-bin/upgrade.cgi",
    "/cgi-bin/firmwareupgrade.cgi",
    "/update",
    "/fwupgrade",
    # Network / wireless
    "/wireless",
    "/wifi",
    "/wlan",
    "/network",
    "/wireless.asp",
    "/wlan.asp",
    "/network.asp",
    "/cgi-bin/wireless.cgi",
    # Security
    "/security",
    "/firewall",
    "/acl",
    "/access",
    # Management
    "/management",
    "/advanced",
    "/system",
    "/cgi-bin/management.cgi",
    # Diagnostic / debug
    "/diagnostic",
    "/diagnostics",
    "/ping",
    "/traceroute",
    "/cgi-bin/diagnostic.cgi",
    "/debug",
    "/debug.asp",
    "/shell",
    # API / data endpoints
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
    # Backup / restore
    "/backup",
    "/restore",
    "/factory_reset",
    # Logs
    "/log",
    "/logs",
    "/syslog",
    "/eventlog",
]

# CSS/JS/Image extensions to skip during spider
SKIP_EXTENSIONS = {
    ".css",
    ".js",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".svg",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
}


class EndpointDiscovery:
    """
    CP-1 — Three-phase web endpoint discovery for the admin portal.
    """

    def run_2_6_1(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
    ) -> dict:
        """
        Run CP-1 endpoint discovery.

        Args:
            portal_url: Base URL of the device admin portal.
            username: Admin username for Phase 2 authenticated spider.
            password: Admin password for Phase 2 authenticated spider.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # Phase 1: Blind unauthenticated probe
        phase1_found, phase1_ev = self._phase1_probe(base, requests)
        evidence += phase1_ev
        evidence.append(f"Phase 1: {len(phase1_found)} endpoints found unauthenticated")

        # Phase 2: Authenticated spider (if credentials provided)
        phase2_found = []
        if username and password:
            session = requests.Session()
            session.verify = False
            logged_in = self._login(session, base, username, password)
            if logged_in:
                evidence.append(
                    f"Phase 2: Authenticated as '{username}' — spidering portal"
                )
                phase2_found, phase2_ev = self._phase2_spider(session, base)
                evidence += phase2_ev
                evidence.append(
                    f"Phase 2: {len(phase2_found)} endpoints discovered authenticated"
                )
            else:
                evidence.append("Phase 2: Authentication failed — skipping spider")
        else:
            evidence.append(
                "Phase 2 skipped — provide username/password for authenticated spider"
            )

        # Phase 3: Unauthenticated replay of Phase 2 URLs
        all_discovered = list(dict.fromkeys(phase1_found + phase2_found))
        if phase2_found:
            phase3_issues, phase3_ev = self._phase3_replay(base, phase2_found, requests)
            issues += phase3_issues
            evidence += phase3_ev
        else:
            evidence.append("Phase 3 skipped — no Phase 2 URLs to replay")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.6.1",
            "title": "Web Management Interface Endpoint Discovery",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "endpoints_discovered": all_discovered,
            "remediation": [
                "Require authentication on all admin endpoints (no unauthenticated access)",
                "Return 401 or redirect to login for unauthenticated requests to protected paths",
                "Remove debug/diagnostic endpoints (/debug, /shell) from production builds",
                "Implement RBAC so low-privilege users cannot reach sensitive endpoints",
            ],
            "reference": "CCC SP-151-5 §2.6.1",
            "checked_at": datetime.now().isoformat(),
        }

    # ── Phase 1: Blind probe ───────────────────────────────────────────────────

    def _phase1_probe(self, base: str, requests) -> tuple[list, list]:
        found = []
        evidence = []

        for path in COMMON_PATHS:
            url = base + path
            try:
                r = requests.get(url, timeout=4, verify=False, allow_redirects=False)
                if r.status_code in (200, 401, 403):
                    found.append(url)
                    evidence.append(f"P1 {r.status_code}: {url}")
                    step(
                        f"GET {url}",
                        f"HTTP {r.status_code}",
                        "Found" if r.status_code == 200 else "Auth required",
                    )
            except Exception:
                pass

        return found, evidence

    # ── Phase 2: Authenticated spider ─────────────────────────────────────────

    def _phase2_spider(
        self, session, base: str, max_pages: int = 100
    ) -> tuple[list, list]:
        found = []
        evidence = []
        visited = set()
        queue = [base + "/"]
        parsed_base = urlparse(base)

        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)

            try:
                r = session.get(url, timeout=5, allow_redirects=True)
                step(
                    f"GET {url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code != 200:
                    continue

                found.append(url)

                # Extract links and form actions
                links = re.findall(
                    r'(?:href|action|src)=["\']([^"\'#?]+)["\']', r.text, re.IGNORECASE
                )
                for link in links:
                    abs_url = urljoin(url, link)
                    parsed = urlparse(abs_url)
                    # Only follow same-host links
                    if parsed.netloc != parsed_base.netloc:
                        continue
                    if any(abs_url.endswith(ext) for ext in SKIP_EXTENSIONS):
                        continue
                    if abs_url not in visited:
                        queue.append(abs_url)

            except Exception as exc:
                evidence.append(f"Spider error on {url}: {exc}")

        evidence.append(
            f"Spider visited {len(visited)} pages, found {len(found)} endpoints"
        )
        return list(dict.fromkeys(found)), evidence

    # ── Phase 3: Unauthenticated replay ───────────────────────────────────────

    def _phase3_replay(
        self, base: str, phase2_urls: list, requests
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        for url in phase2_urls:
            try:
                r = requests.get(
                    url,
                    timeout=4,
                    verify=False,
                    allow_redirects=False,  # Don't follow — we want the raw response
                )
                if r.status_code == 200:
                    # Check body isn't just a login page
                    body = r.text.lower()
                    is_login_page = any(
                        kw in body
                        for kw in ["password", "login", "sign in", "authenticate"]
                    )
                    if not is_login_page:
                        issues.append(
                            f"Unauthenticated access to protected endpoint: {url} "
                            f"(HTTP 200, not a login page)"
                        )
                        step(
                            f"GET {url} [no session]",
                            "HTTP 200 — admin content returned without auth",
                            "FAIL — missing auth check",
                        )
                    else:
                        evidence.append(f"P3 {url} → 200 (login page — OK) ✓")
                        step(f"GET {url} [no session]", "HTTP 200 — login page", "PASS")
                elif r.status_code in (401, 403):
                    evidence.append(f"P3 {url} → {r.status_code} (auth required ✓)")
                    step(
                        f"GET {url} [no session]",
                        f"HTTP {r.status_code} — auth enforced",
                        "PASS",
                    )
                elif r.status_code in (301, 302, 307, 308):
                    loc = r.headers.get("Location", "")
                    if "login" in loc.lower() or "auth" in loc.lower():
                        evidence.append(
                            f"P3 {url} → {r.status_code} → login redirect ✓"
                        )
                        step(
                            f"GET {url} [no session]",
                            f"HTTP {r.status_code} → {loc}",
                            "PASS — redirects to login",
                        )
                    else:
                        evidence.append(f"P3 {url} → {r.status_code} → {loc}")
            except Exception:
                pass

        if not issues:
            evidence.append(
                "Phase 3 replay: all authenticated endpoints require auth ✓"
            )

        return issues, evidence

    # ── Login helper ───────────────────────────────────────────────────────────

    def _login(self, session, base: str, username: str, password: str) -> bool:
        login_paths = ["/login", "/admin/login", "/", "/admin", "/cgi-bin/login.cgi"]
        for path in login_paths:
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
