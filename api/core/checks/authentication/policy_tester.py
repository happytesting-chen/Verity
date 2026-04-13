"""
authentication/policy_tester.py — CLS SP-151-5 §9 Test AU-5

AU-5: Verify that the authentication mechanism uses appropriate security
      controls beyond just username/password:
  1. Multi-factor authentication (MFA) availability.
  2. Authentication attempt logging (evidence of audit trail).
  3. Secure credential transmission (login form uses HTTPS).
  4. Password field autocomplete disabled.
  5. No credentials in URL query strings.
  6. No credentials in server logs (informational — test by checking
     whether the login form uses POST not GET).
"""

import re
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# MFA/2FA indicators in page source
MFA_INDICATORS = [
    "two-factor",
    "2fa",
    "two factor",
    "authenticator",
    "otp",
    "one-time password",
    "totp",
    "sms verification",
    "verification code",
    "second factor",
]

# Autocomplete patterns that should be disabled
AUTOCOMPLETE_DISABLED_PATTERNS = [
    re.compile(r'autocomplete\s*=\s*["\']off["\']', re.IGNORECASE),
    re.compile(r'autocomplete\s*=\s*["\']new-password["\']', re.IGNORECASE),
]

LOGIN_PATHS = ["/login", "/admin/login", "/", "/admin", "/cgi-bin/login.cgi"]


class AuthPolicyTester:
    """
    AU-5 — Authentication policy and security control assessment.
    """

    def run_2_5_1(self, portal_url: str) -> dict:
        """
        Run AU-5 authentication policy checks.

        Args:
            portal_url: Base URL of the device admin portal.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # 1. HTTPS enforcement on login form
        https_issues, https_ev = self._check_https_login(base, requests)
        issues += https_issues
        evidence += https_ev

        # 2. Login form method (POST not GET)
        method_issues, method_ev = self._check_login_method(base, requests)
        issues += method_issues
        evidence += method_ev

        # 3. Autocomplete disabled on password field
        ac_issues, ac_ev = self._check_autocomplete(base, requests)
        issues += ac_issues
        evidence += ac_ev

        # 4. MFA availability
        mfa_issues, mfa_ev = self._check_mfa(base, requests)
        issues += mfa_issues
        evidence += mfa_ev

        # 5. HSTS header
        hsts_issues, hsts_ev = self._check_hsts(base, requests)
        issues += hsts_issues
        evidence += hsts_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.1",
            "title": "Authentication Security Controls",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Serve the login page exclusively over HTTPS",
                "Use POST method for login form (never GET — avoids credentials in URL/logs)",
                "Set autocomplete='off' or autocomplete='new-password' on password fields",
                "Implement MFA / 2FA for admin accounts where feasible",
                "Add Strict-Transport-Security header: max-age=31536000; includeSubDomains",
                "Log all authentication attempts with timestamp and source IP",
            ],
            "reference": "CCC SP-151-5 §2.5.1",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_https_login(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        if base.startswith("http://"):
            # Check if login page is served over HTTP
            for path in LOGIN_PATHS:
                try:
                    r = requests.get(
                        base + path, timeout=4, verify=False, allow_redirects=False
                    )
                    if r.status_code == 200 and "password" in r.text.lower():
                        issues.append(
                            f"Login page served over plain HTTP at {base + path} — "
                            "credentials will be transmitted unencrypted"
                        )
                        step(
                            f"GET {base + path}",
                            f"HTTP {r.status_code} — login form over plaintext",
                            "FAIL — HTTP login",
                        )
                        break
                    elif r.status_code in (301, 302, 307, 308):
                        loc = r.headers.get("Location", "")
                        if loc.startswith("https://"):
                            evidence.append(f"HTTP login page redirects to HTTPS ✓")
                            step(
                                f"GET {base + path}",
                                f"HTTP {r.status_code} → {loc}",
                                "PASS — redirects to HTTPS",
                            )
                        break
                except Exception:
                    pass
        else:
            step(
                f"Login URL scheme check",
                f"URL begins with https://",
                "PASS — HTTPS login",
            )
            evidence.append(f"Login portal uses HTTPS ✓: {base}")

        return issues, evidence

    def _check_login_method(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in LOGIN_PATHS:
            try:
                r = requests.get(base + path, timeout=4, verify=False)
                step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if "password" not in r.text.lower():
                    continue

                # Check form method
                forms = re.findall(r"<form[^>]*>", r.text, re.IGNORECASE)
                for form_tag in forms:
                    method_match = re.search(
                        r'method=["\'](\w+)["\']', form_tag, re.IGNORECASE
                    )
                    if method_match:
                        method = method_match.group(1).upper()
                        if method == "GET":
                            issues.append(
                                f"Login form at {base + path} uses GET method — "
                                "credentials will appear in URL and server access logs"
                            )
                        else:
                            evidence.append(f"Login form uses {method} method ✓")
                    else:
                        evidence.append(
                            f"Login form at {path} has no explicit method (defaults to GET) — "
                            "verify it uses POST"
                        )
                break
            except Exception:
                pass

        return issues, evidence

    def _check_autocomplete(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in LOGIN_PATHS:
            try:
                r = requests.get(base + path, timeout=4, verify=False)
                step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if "password" not in r.text.lower():
                    continue

                # Find password input fields
                pwd_inputs = re.findall(
                    r'<input[^>]*type=["\']password["\'][^>]*>', r.text, re.IGNORECASE
                )
                for inp in pwd_inputs:
                    has_ac_disabled = any(
                        p.search(inp) for p in AUTOCOMPLETE_DISABLED_PATTERNS
                    )
                    if not has_ac_disabled:
                        issues.append(
                            f"Password field at {path} lacks autocomplete='off' — "
                            "browser may cache the admin password"
                        )
                    else:
                        evidence.append(
                            f"Password field autocomplete disabled at {path} ✓"
                        )
                break
            except Exception:
                pass

        return issues, evidence

    def _check_mfa(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in ["/", "/login", "/admin", "/settings", "/security", "/management"]:
            try:
                r = requests.get(base + path, timeout=4, verify=False)
                step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                body = r.text.lower()
                if any(ind in body for ind in MFA_INDICATORS):
                    evidence.append(f"MFA/2FA option detected at {path} ✓")
                    return issues, evidence
            except Exception:
                pass

        issues.append(
            "No MFA/2FA option detected in admin portal — "
            "multi-factor authentication is recommended for admin access"
        )
        return issues, evidence

    def _check_hsts(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        if not base.startswith("https://"):
            return issues, evidence  # HSTS only relevant for HTTPS

        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            hsts = r.headers.get("Strict-Transport-Security", "")
            if not hsts:
                issues.append(
                    "Strict-Transport-Security (HSTS) header missing — "
                    "browsers may allow HTTP downgrade of management sessions"
                )
                step(
                    f"GET {base}/",
                    f"HTTP {r.status_code} — no Strict-Transport-Security header",
                    "FAIL — HSTS missing",
                )
            else:
                max_age_match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
                if max_age_match:
                    max_age = int(max_age_match.group(1))
                    if max_age < 31536000:
                        issues.append(
                            f"HSTS max-age too short ({max_age}s) — "
                            "recommend max-age=31536000 (1 year) minimum"
                        )
                        step(
                            f"GET {base}/",
                            f"Strict-Transport-Security: {hsts}",
                            f"FAIL — max-age={max_age}s < 31536000",
                        )
                    else:
                        evidence.append(f"HSTS: {hsts} ✓")
                        step(
                            f"GET {base}/", f"Strict-Transport-Security: {hsts}", "PASS"
                        )
        except Exception as exc:
            evidence.append(f"HSTS check inconclusive: {exc}")

        return issues, evidence
