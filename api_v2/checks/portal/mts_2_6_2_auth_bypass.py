"""
checks.portal.mts_2_6_2_auth_bypass
==================================================
MTS-2-6-2  ·  Authentication Bypass

Input  : CONTEXT — portal_url (required), protected_paths (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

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


class AuthBypassCheck(AuditCheck):
    check_id = "MTS-2-6-2"
    title = "Authentication Bypass"
    description = (
        "Test for authentication bypass vulnerabilities on the web management interface. "
        "Attempts: (1) auth bypass query parameter injection, (2) spoofed IP headers, "
        "(3) forged cookie values, (4) HTTP method override (POST _method=GET)."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.6.2"]

    input_specs = [
        InputSpec(
            name="portal_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the admin portal",
            required=True,
        ),
        InputSpec(
            name="exploration_report",
            kind=InputKind.TOOL_OUTPUT,
            description="ExplorationReport from TOOL-PORTAL-EXPLORER; pages_visited are used as protected paths to probe.",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs["portal_url"]
        from urllib.parse import urlparse

        _report: dict = inputs["exploration_report"]
        protected_paths = [
            urlparse(u).path
            for u in _report.get("pages_visited", [])
            if urlparse(u).path not in ("/", "")
        ]

        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning

            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence(
                "no_requests", "requests library not available", source=self.check_id
            )
            outcome.result = CheckResult.MANUAL
            return outcome

        base = portal_url.rstrip("/")
        paths = protected_paths

        for path in paths[:5]:
            url = base + path
            self._test_param_bypass(url, requests, outcome)
            self._test_header_bypass(url, requests, outcome)
            self._test_cookie_bypass(url, requests, outcome)

        self._test_method_override(
            base + paths[0] if paths else base, requests, outcome
        )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Validate session token server-side for every protected request",
            "Do not trust X-Forwarded-For or similar headers for access control",
            "Ignore auth-related query parameters; use session cookies only",
            "Implement server-side session management with cryptographic tokens",
            "Reject or ignore _method overrides; use actual HTTP methods with CSRF protection",
        ]:
            outcome.add_remediation(rem)

        return outcome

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

    def _get_baseline(self, url: str, requests):
        try:
            return requests.get(url, timeout=4, verify=False, allow_redirects=False)
        except Exception:
            return None

    def _test_param_bypass(self, url: str, requests, outcome: CheckOutcome) -> None:
        baseline = self._get_baseline(url, requests)
        for param in BYPASS_PARAMS:
            test_url = f"{url}?{param}"
            try:
                r = requests.get(
                    test_url, timeout=4, verify=False, allow_redirects=False
                )
                outcome.add_test_step(
                    f"GET {test_url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:300]}",
                )
                if self._is_auth_bypass(r, baseline):
                    outcome.add_issue(
                        f"Auth bypass via query param '{param}' on {url} — received HTTP 200 with admin content"
                    )
                    outcome.add_test_step(
                        f"GET {test_url}",
                        f"HTTP {r.status_code} — admin content detected without auth",
                        "FAIL — auth bypass via query param",
                    )
                    return
            except Exception as exc:
                outcome.add_test_step(f"GET {test_url}", f"Exception: {exc}")
        outcome.add_test_step(
            f"Param bypass sweep — {url}",
            f"Tested {len(BYPASS_PARAMS)} params",
            "PASS — no bypass",
        )
        outcome.add_evidence(
            "param_ok", f"Param injection bypass: no bypass on {url} ✓", source="http"
        )

    def _test_header_bypass(self, url: str, requests, outcome: CheckOutcome) -> None:
        baseline = self._get_baseline(url, requests)
        for headers in BYPASS_HEADERS:
            try:
                r = requests.get(
                    url, headers=headers, timeout=4, verify=False, allow_redirects=False
                )
                header_name = list(headers.keys())[0]
                outcome.add_test_step(
                    f"GET {url} [{header_name}: 127.0.0.1]",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:300]}",
                )
                if self._is_auth_bypass(r, baseline):
                    outcome.add_issue(
                        f"Auth bypass via spoofed header '{header_name}: 127.0.0.1' on {url} — device trusts X-Forwarded-For for access control"
                    )
                    outcome.add_test_step(
                        f"GET {url} [{header_name}: 127.0.0.1]",
                        f"HTTP {r.status_code} — admin content without auth",
                        f"FAIL — bypass via {header_name}",
                    )
                    return
            except Exception as exc:
                header_name = list(headers.keys())[0]
                outcome.add_test_step(
                    f"GET {url} [{header_name}: 127.0.0.1]", f"Exception: {exc}"
                )
        outcome.add_test_step(
            f"Header bypass sweep — {url}",
            f"Tested {len(BYPASS_HEADERS)} IP-spoof headers",
            "PASS — no bypass",
        )
        outcome.add_evidence(
            "header_ok",
            f"Header bypass: no bypass via IP spoofing on {url} ✓",
            source="http",
        )

    def _test_cookie_bypass(self, url: str, requests, outcome: CheckOutcome) -> None:
        baseline = self._get_baseline(url, requests)
        for cookie in FORGED_COOKIES:
            try:
                r = requests.get(
                    url, cookies=cookie, timeout=4, verify=False, allow_redirects=False
                )
                outcome.add_test_step(
                    f"GET {url} [Cookie: {cookie}]",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:300]}",
                )
                if self._is_auth_bypass(r, baseline):
                    outcome.add_issue(
                        f"Auth bypass via forged cookie {cookie} on {url} — device trusts client-supplied cookie values without validation"
                    )
                    outcome.add_test_step(
                        f"GET {url} [Cookie: {cookie}]",
                        f"HTTP {r.status_code} — admin content without real session",
                        f"FAIL — bypass via forged cookie {cookie}",
                    )
                    return
            except Exception as exc:
                outcome.add_test_step(
                    f"GET {url} [Cookie: {cookie}]", f"Exception: {exc}"
                )
        outcome.add_test_step(
            f"Cookie bypass sweep — {url}",
            f"Tested {len(FORGED_COOKIES)} forged cookie sets",
            "PASS — no bypass",
        )
        outcome.add_evidence(
            "cookie_ok",
            f"Cookie bypass: no bypass via forged cookies on {url} ✓",
            source="http",
        )

    def _test_method_override(self, url: str, requests, outcome: CheckOutcome) -> None:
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
                    outcome.add_issue(
                        f"HTTP method override bypass on {url} — POST with _method=GET returned admin content"
                    )
                    outcome.add_test_step(
                        f"POST {url} [_method=GET, X-HTTP-Method-Override: GET]",
                        "HTTP 200 — admin content detected",
                        "FAIL — method override bypass",
                    )
                else:
                    outcome.add_test_step(
                        f"POST {url} [_method=GET]",
                        "HTTP 200 — login page (no bypass)",
                        "PASS",
                    )
                    outcome.add_evidence(
                        "method_ok",
                        f"Method override returned 200 but appears to be login page on {url}",
                        source="http",
                    )
            else:
                outcome.add_test_step(
                    f"POST {url} [_method=GET]",
                    f"HTTP {r.status_code}",
                    "PASS — override rejected",
                )
                outcome.add_evidence(
                    "method_ok",
                    f"HTTP method override rejected (HTTP {r.status_code}) on {url} ✓",
                    source="http",
                )
        except Exception:
            pass
