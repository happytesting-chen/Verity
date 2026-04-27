"""
MTS 2.6.2 — Authentication Bypass

Test ID: 2.6.2
MTS Reference: CLS SP-151-5 §2.6.2
Description:
    Test for authentication bypass vulnerabilities on the web management
    interface. Attempts:
      1. Auth bypass query parameter injection (e.g. ?auth=1, ?admin=true).
      2. Spoofed IP headers (X-Forwarded-For: 127.0.0.1, X-Remote-IP, etc.).
      3. Forged cookie values (auth=1, role=admin, userid=0, etc.).
      4. HTTP method override (POST with _method=GET / X-HTTP-Method-Override).

Dependencies: None. Optionally consumes endpoints_discovered from
    mts_2_6_1_endpoint_discovery.EndpointDiscovery.run_2_6_1.
"""

import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

BYPASS_PARAMS = [
    "auth=1",
    "auth=true",
    "auth=admin",
    "authenticated=1",
    "admin=1",
    "admin=true",
    "role=admin",
    "isAdmin=1",
    "bypass=1",
    "debug=1",
    "test=1",
    "override=1",
    "access=admin",
    "priv=root",
    "privilege=admin",
    "user=admin",
    "username=admin",
]

BYPASS_HEADERS = [
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Remote-IP": "127.0.0.1"},
    {"X-Originating-IP": "127.0.0.1"},
    {"X-Remote-Addr": "127.0.0.1"},
    {"X-Client-IP": "127.0.0.1"},
    {"Client-IP": "127.0.0.1"},
    {"True-Client-IP": "127.0.0.1"},
    {"X-Real-IP": "127.0.0.1"},
    {"Forwarded": "for=127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
]

FORGED_COOKIES = [
    {"auth": "1"},
    {"admin": "1"},
    {"role": "admin"},
    {"authenticated": "true"},
    {"isAdmin": "true"},
    {"userid": "0"},
    {"uid": "0"},
    {"level": "0"},
    {"logged_in": "true"},
]

ACCESS_INDICATORS = [
    "logout",
    "log out",
    "sign out",
    "welcome",
    "dashboard",
    "configuration",
    "settings",
    "wireless",
    "firmware",
    "password",
    "admin panel",
]
LOGIN_PAGE_INDICATORS = ["login", "sign in", "password", "username", "enter your"]


class AuthBypassChecker:
    """
    MTS 2.6.2 — Authentication bypass testing on the web admin portal.
    """

    def run_2_6_2(
        self,
        portal_url: str,
        protected_paths: list[str] | None = None,
    ) -> dict:
        """
        Run auth bypass checks.

        Args:
            portal_url:      Base URL of the admin portal.
            protected_paths: Paths known to require authentication (from 2.6.1 discovery).
                             Falls back to a default set if not provided.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        paths = protected_paths or [
            "/status",
            "/config",
            "/setup",
            "/wireless",
            "/admin",
            "/management",
            "/advanced",
        ]

        for path in paths[:5]:
            url = base + path

            p_issues, p_ev = self._test_param_bypass(url, requests)
            issues += p_issues
            evidence += p_ev

            h_issues, h_ev = self._test_header_bypass(url, requests)
            issues += h_issues
            evidence += h_ev

            c_issues, c_ev = self._test_cookie_bypass(url, requests)
            issues += c_issues
            evidence += c_ev

        m_issues, m_ev = self._test_method_override(
            base + paths[0] if paths else base, requests
        )
        issues += m_issues
        evidence += m_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.6.2",
            "section": "2.6",
            "section_label": "Portal / Web Interface",
            "title": "Authentication Bypass",
            "cls_provision": "5.5-5",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Validate session token server-side for every protected request",
                "Do not trust X-Forwarded-For or similar headers for access control",
                "Ignore auth-related query parameters; use session cookies only",
                "Implement server-side session management with cryptographic tokens",
                "Reject or ignore _method overrides; use actual HTTP methods with CSRF protection",
            ],
            "reference": "CCC SP-151-5 §2.6.2",
            "checked_at": datetime.now().isoformat(),
        }

    def check_2_6_2_network(self, ip: str, ports: list) -> dict:
        """CLS provision 5.5-5 — per-host auth-before-change network indicator check."""
        step_begin()
        evidence = []

        mgmt_ports = [p for p in ports if p in (80, 443, 8080, 8443, 8000, 8888)]
        if mgmt_ports:
            evidence.append(
                f"Management interface ports on {ip}: {mgmt_ports} — "
                "authentication bypass testing requires portal credentials (see portal check)"
            )
        else:
            evidence.append(f"No web management ports detected on {ip}")

        return {
            "provision": "5.5-5",
            "title": "Authentication Required for Security-Relevant Changes",
            "cls_level": 2,
            "result": "MANUAL",
            "issues": [],
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Require authentication for all configuration changes",
                "Implement CSRF protection on all state-changing endpoints",
                "Use session tokens validated server-side for every request",
            ],
            "reference": "CCC SP-151-4 §5.5-5 | CCC SP-151-5 §2.6.2",
        }

    def check_2_6_2_disclosure(self, ip: str, ports: list, banners: dict) -> dict:
        """CLS provision 5.6-2 — per-host unauthenticated info disclosure check."""
        step_begin()
        issues = []
        evidence = []

        sensitive = ("version", "firmware", "model", "software", "build", "release")
        for port, banner in banners.items():
            bann_low = banner.lower()
            found = [p for p in sensitive if p in bann_low]
            if found:
                issues.append(
                    f"Service banner on {ip}:{port} discloses {', '.join(found)} — "
                    f"'{banner[:120]}' — aids attackers in targeting known CVEs"
                )
                step(
                    f"Banner grab {ip}:{port}",
                    f"Sensitive keywords: {found} — {banner[:80]}",
                    "FAIL — version/firmware info in banner",
                )

        if not issues:
            evidence.append(f"No sensitive info found in service banners on {ip} ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.6-2",
            "title": "No Unauthenticated Information Disclosure",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Suppress version/firmware information from service banners",
                "Remove model/version info from unauthenticated HTTP responses",
                "Require authentication before disclosing device configuration details",
            ],
            "reference": "CCC SP-151-4 §5.6-2 | CCC SP-151-5 §2.6.2",
        }

    def _is_auth_bypass(self, response, base_response=None) -> bool:
        body = response.text.lower()
        if response.status_code != 200:
            return False
        has_access = any(ind in body for ind in ACCESS_INDICATORS)
        is_login = any(ind in body for ind in LOGIN_PAGE_INDICATORS)
        if has_access and not is_login:
            return True
        if base_response and base_response.status_code in (401, 403, 302):
            return response.status_code == 200
        return False

    def _get_baseline(self, url: str, requests) -> object | None:
        try:
            return requests.get(url, timeout=4, verify=False, allow_redirects=False)
        except Exception:
            return None

    def _test_param_bypass(self, url: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []
        baseline = self._get_baseline(url, requests)

        for param in BYPASS_PARAMS:
            test_url = f"{url}?{param}"
            try:
                r = requests.get(test_url, timeout=4, verify=False, allow_redirects=False)
                step(f"GET {test_url}", f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}")
                if self._is_auth_bypass(r, baseline):
                    issues.append(
                        f"Auth bypass via query param '{param}' on {url} — "
                        f"received HTTP 200 with admin content"
                    )
                    step(
                        f"GET {test_url}",
                        f"HTTP {r.status_code} — admin content detected without auth",
                        "FAIL — auth bypass via query param",
                    )
                    break
            except Exception as exc:
                step(f"GET {test_url}", f"Exception: {exc}")

        if not issues:
            step(f"Param bypass sweep — {url}", f"Tested {len(BYPASS_PARAMS)} params", "PASS — no bypass")
            evidence.append(f"Param injection bypass: no bypass on {url} ✓")
        return issues, evidence

    def _test_header_bypass(self, url: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []
        baseline = self._get_baseline(url, requests)

        for headers in BYPASS_HEADERS:
            try:
                r = requests.get(url, headers=headers, timeout=4, verify=False, allow_redirects=False)
                header_name = list(headers.keys())[0]
                step(f"GET {url} [{header_name}: 127.0.0.1]", f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}")
                if self._is_auth_bypass(r, baseline):
                    issues.append(
                        f"Auth bypass via spoofed header '{header_name}: 127.0.0.1' on {url} — "
                        "device trusts X-Forwarded-For for access control"
                    )
                    step(
                        f"GET {url} [{header_name}: 127.0.0.1]",
                        f"HTTP {r.status_code} — admin content without auth",
                        f"FAIL — bypass via {header_name}",
                    )
                    break
            except Exception as exc:
                header_name = list(headers.keys())[0]
                step(f"GET {url} [{header_name}: 127.0.0.1]", f"Exception: {exc}")

        if not issues:
            step(f"Header bypass sweep — {url}", f"Tested {len(BYPASS_HEADERS)} IP-spoof headers", "PASS — no bypass")
            evidence.append(f"Header bypass: no bypass via IP spoofing on {url} ✓")
        return issues, evidence

    def _test_cookie_bypass(self, url: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []
        baseline = self._get_baseline(url, requests)

        for cookie in FORGED_COOKIES:
            try:
                r = requests.get(url, cookies=cookie, timeout=4, verify=False, allow_redirects=False)
                step(f"GET {url} [Cookie: {cookie}]", f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}")
                if self._is_auth_bypass(r, baseline):
                    issues.append(
                        f"Auth bypass via forged cookie {cookie} on {url} — "
                        "device trusts client-supplied cookie values without validation"
                    )
                    step(
                        f"GET {url} [Cookie: {cookie}]",
                        f"HTTP {r.status_code} — admin content without real session",
                        f"FAIL — bypass via forged cookie {cookie}",
                    )
                    break
            except Exception as exc:
                step(f"GET {url} [Cookie: {cookie}]", f"Exception: {exc}")

        if not issues:
            step(f"Cookie bypass sweep — {url}", f"Tested {len(FORGED_COOKIES)} forged cookie sets", "PASS — no bypass")
            evidence.append(f"Cookie bypass: no bypass via forged cookies on {url} ✓")
        return issues, evidence

    def _test_method_override(self, url: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            r = requests.post(
                url,
                data={"_method": "GET"},
                headers={"X-HTTP-Method-Override": "GET"},
                timeout=4,
                verify=False,
                allow_redirects=False,
            )
            if r.status_code == 200:
                body = r.text.lower()
                if any(ind in body for ind in ACCESS_INDICATORS) and not any(
                    ind in body for ind in LOGIN_PAGE_INDICATORS
                ):
                    issues.append(
                        f"HTTP method override bypass on {url} — "
                        "POST with _method=GET returned admin content"
                    )
                    step(
                        f"POST {url} [_method=GET, X-HTTP-Method-Override: GET]",
                        "HTTP 200 — admin content detected",
                        "FAIL — method override bypass",
                    )
                else:
                    step(f"POST {url} [_method=GET]", "HTTP 200 — login page (no bypass)", "PASS")
                    evidence.append(f"Method override returned 200 but appears to be login page on {url}")
            else:
                step(f"POST {url} [_method=GET]", f"HTTP {r.status_code}", "PASS — override rejected")
                evidence.append(f"HTTP method override rejected (HTTP {r.status_code}) on {url} ✓")
        except Exception:
            pass

        return issues, evidence
