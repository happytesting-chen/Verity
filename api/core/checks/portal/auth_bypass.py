"""
portal/auth_bypass.py — CLS SP-151-5 §8 Test CP-2

CP-2: Test for authentication bypass vulnerabilities on the web management
      interface. Attempts:
  1. Direct URL access without session cookie.
  2. Common auth bypass parameter injections (e.g. ?auth=1, ?admin=true).
  3. HTTP header manipulation (X-Forwarded-For: 127.0.0.1, X-Remote-IP, etc.).
  4. Cookie tampering (empty, forged, role-escalation values).
  5. HTTP method override (POST with _method=GET to bypass GET-only guards).
"""

import re
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# Auth bypass query-string parameters to inject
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

# Spoofed headers that some devices trust for local-only access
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

# Forged cookie values that may grant admin access on weak implementations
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

# Indicators that a bypass succeeded (access to protected content)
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
    CP-2 — Authentication bypass testing on the web admin portal.
    """

    def run_2_6_2(
        self,
        portal_url: str,
        protected_paths: list[str] | None = None,
    ) -> dict:
        """
        Run CP-2 auth bypass checks.

        Args:
            portal_url: Base URL of the admin portal.
            protected_paths: List of paths known to require authentication
                             (from CP-1 discovery). Falls back to defaults.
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

        for path in paths[:5]:  # Limit to 5 paths to avoid long test runs
            url = base + path

            # Test 1: Bypass query parameters
            p_issues, p_ev = self._test_param_bypass(url, requests)
            issues += p_issues
            evidence += p_ev

            # Test 2: Spoofed IP headers
            h_issues, h_ev = self._test_header_bypass(url, requests)
            issues += h_issues
            evidence += h_ev

            # Test 3: Forged cookies
            c_issues, c_ev = self._test_cookie_bypass(url, requests)
            issues += c_issues
            evidence += c_ev

        # Test 4: HTTP method override
        m_issues, m_ev = self._test_method_override(
            base + paths[0] if paths else base, requests
        )
        issues += m_issues
        evidence += m_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.6.2",
            "title": "Authentication Bypass",
            "cls_provision": "N/A",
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

    def _is_auth_bypass(self, response, base_response=None) -> bool:
        """Heuristic: did we get access to protected content?"""
        body = response.text.lower()
        if response.status_code != 200:
            return False
        has_access = any(ind in body for ind in ACCESS_INDICATORS)
        is_login = any(ind in body for ind in LOGIN_PAGE_INDICATORS)
        if has_access and not is_login:
            return True
        # If baseline was a redirect/401 but now we get 200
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
                r = requests.get(
                    test_url, timeout=4, verify=False, allow_redirects=False
                )
                step(
                    f"GET {test_url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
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
            step(
                f"Param bypass sweep — {url}",
                f"Tested {len(BYPASS_PARAMS)} params",
                "PASS — no bypass",
            )
            evidence.append(f"Param injection bypass: no bypass on {url} ✓")
        return issues, evidence

    def _test_header_bypass(self, url: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []
        baseline = self._get_baseline(url, requests)

        for headers in BYPASS_HEADERS:
            try:
                r = requests.get(
                    url, headers=headers, timeout=4, verify=False, allow_redirects=False
                )
                header_name = list(headers.keys())[0]
                step(
                    f"GET {url} [{header_name}: 127.0.0.1]",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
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
            step(
                f"Header bypass sweep — {url}",
                f"Tested {len(BYPASS_HEADERS)} IP-spoof headers",
                "PASS — no bypass",
            )
            evidence.append(f"Header bypass: no bypass via IP spoofing on {url} ✓")
        return issues, evidence

    def _test_cookie_bypass(self, url: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []
        baseline = self._get_baseline(url, requests)

        for cookie in FORGED_COOKIES:
            try:
                r = requests.get(
                    url, cookies=cookie, timeout=4, verify=False, allow_redirects=False
                )
                step(
                    f"GET {url} [Cookie: {cookie}]",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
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
            step(
                f"Cookie bypass sweep — {url}",
                f"Tested {len(FORGED_COOKIES)} forged cookie sets",
                "PASS — no bypass",
            )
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
                        f"HTTP 200 — admin content detected",
                        "FAIL — method override bypass",
                    )
                else:
                    step(
                        f"POST {url} [_method=GET]",
                        f"HTTP 200 — login page (no bypass)",
                        "PASS",
                    )
                    evidence.append(
                        f"Method override returned 200 but appears to be login page on {url}"
                    )
            else:
                step(
                    f"POST {url} [_method=GET]",
                    f"HTTP {r.status_code}",
                    "PASS — override rejected",
                )
                evidence.append(
                    f"HTTP method override rejected (HTTP {r.status_code}) on {url} ✓"
                )
        except Exception:
            pass

        return issues, evidence

    # ── SP-151-5 §2.6.2: Auth required for config changes (network-scan level) ─

    def check_2_6_2_network(self, ip: str, ports: list) -> dict:
        """
        2.6.2 — Verify authentication is required before security-relevant
        configuration changes. Network-scan level check used by CLS assessment.
        """
        import ssl as _ssl
        import urllib.request
        import urllib.error

        issues = []
        evidence = []

        SENSITIVE_PATHS = [
            "/admin",
            "/config",
            "/settings",
            "/management",
            "/cgi-bin/admin.cgi",
            "/setup",
            "/network",
            "/wireless",
            "/password",
            "/firmware",
        ]

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        for port in http_ports[:2]:
            scheme = "https" if port in (443, 8443) else "http"
            for path in SENSITIVE_PATHS:
                try:
                    url = f"{scheme}://{ip}:{port}{path}"
                    req = urllib.request.Request(
                        url, headers={"User-Agent": "Mozilla/5.0"}
                    )
                    ctx = _ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = _ssl.CERT_NONE
                    resp = urllib.request.urlopen(
                        req,
                        timeout=3,
                        context=ctx if scheme == "https" else None,
                    )
                    if resp.status == 200:
                        content = resp.read(512).decode(errors="ignore").lower()
                        if any(
                            k in content
                            for k in ["login", "password", "signin", "auth"]
                        ):
                            evidence.append(f"Auth prompt at {path} (port {port}) ✓")
                        else:
                            issues.append(
                                f"Config page {path} accessible without auth "
                                f"(port {port}, HTTP {resp.status})"
                            )
                    elif resp.status in (401, 403):
                        evidence.append(
                            f"Auth enforced at {path} (HTTP {resp.status}) ✓"
                        )
                except urllib.error.HTTPError as e:
                    if e.code in (401, 403):
                        evidence.append(f"Auth enforced at {path} (HTTP {e.code}) ✓")
                except Exception:
                    pass

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.5-5",
            "title": "Authentication Required for Security-Relevant Changes",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Require authentication before any security-relevant configuration change",
                "Return HTTP 401/403 for unauthenticated access to admin/config paths",
            ],
            "reference": "CCC SP-151-4 §5.5-5 | CCC SP-151-5 §2.6.2",
        }

    def check_2_6_2_disclosure(self, ip: str, ports: list, banners: dict) -> dict:
        """
        2.6.2 — Verify no sensitive info is disclosed without authentication.
        Network-scan level check used by the CLS compliance assessment.
        """
        import re as _re
        import ssl as _ssl
        import urllib.request
        import urllib.error

        ADMIN_PATHS = ["/admin", "/cgi-bin/", "/api/", "/info", "/status", "/system"]
        SENSITIVE_PATTERNS = [
            (_re.compile(r"firmware[\s:]+[\d.]+", _re.I), "firmware version"),
            (_re.compile(r"(admin|root|user)\s*:", _re.I), "credential hint"),
            (_re.compile(r"\b192\.168\.\d+\.\d+\b"), "internal IP"),
            (_re.compile(r"serial[\s:_]+\w+", _re.I), "serial number"),
            (_re.compile(r"model[\s:]+[\w-]+", _re.I), "model number"),
        ]

        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        for port in http_ports[:2]:
            scheme = "https" if port in (443, 8443) else "http"
            for path in ADMIN_PATHS[:5]:
                try:
                    url = f"{scheme}://{ip}:{port}{path}"
                    req = urllib.request.Request(
                        url, headers={"User-Agent": "Mozilla/5.0"}
                    )
                    ctx = _ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = _ssl.CERT_NONE
                    resp = urllib.request.urlopen(
                        req,
                        timeout=3,
                        context=ctx if scheme == "https" else None,
                    )
                    content = resp.read(1024).decode(errors="ignore")
                    for pattern, label in SENSITIVE_PATTERNS:
                        if pattern.search(content):
                            issues.append(
                                f"Sensitive info ({label}) disclosed without auth "
                                f"at {path} (port {port})"
                            )
                            break
                    else:
                        evidence.append(f"No sensitive info at {path} (port {port}) ✓")
                except urllib.error.HTTPError as e:
                    if e.code in (401, 403):
                        evidence.append(f"Auth enforced at {path} (HTTP {e.code}) ✓")
                except Exception:
                    pass

        # Banner disclosure
        for port, banner in banners.items():
            if banner and any(
                k in banner.lower() for k in ["version", "firmware", "model"]
            ):
                issues.append(
                    f"Port {port} banner discloses version/model info: {banner[:80]}"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.6-2",
            "title": "No Unauthenticated Disclosure of Security-Relevant Information",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Suppress firmware/version info from unauthenticated HTTP responses",
                "Remove version details from service banners",
                "Return generic error pages before authentication",
            ],
            "reference": "CCC SP-151-4 §5.6-2 | CCC SP-151-5 §2.6.2",
        }
