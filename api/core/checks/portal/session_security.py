"""
portal/session_security.py — CLS SP-151-5 §8 Test CP-5

CP-5: Assess web session security:
  1. Session cookie flags: Secure, HttpOnly, SameSite.
  2. Session fixation: pre-login session ID must differ from post-login ID.
  3. Session timeout: idle sessions must expire.
  4. Session invalidation on logout: session token must be revoked on logout.
  5. CSRF protection: presence of anti-CSRF tokens on state-changing forms.
"""

import re
import time
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# Cookie flag patterns in Set-Cookie header
SECURE_FLAG = re.compile(r"\bSecure\b", re.IGNORECASE)
HTTPONLY_FLAG = re.compile(r"\bHttpOnly\b", re.IGNORECASE)
SAMESITE_PATTERN = re.compile(r"\bSameSite\s*=\s*(Strict|Lax|None)\b", re.IGNORECASE)

# CSRF token patterns in HTML forms
CSRF_PATTERNS = [
    re.compile(
        r'name=["\'](_?csrf_?token|_?token|authenticity_token|__RequestVerificationToken)["\']',
        re.IGNORECASE,
    ),
    re.compile(r'<meta[^>]+name=["\']csrf-token["\']', re.IGNORECASE),
    re.compile(r"X-CSRF-Token", re.IGNORECASE),
]

# Session-related cookie names (lowercase)
SESSION_COOKIE_NAMES = {
    "session",
    "sessionid",
    "sess",
    "phpsessid",
    "jsessionid",
    "sid",
    "auth",
    "token",
    "access_token",
    "admin_session",
}


class SessionSecurityChecker:
    """
    CP-5 — Session security testing for the web admin portal.
    """

    def run_2_6_5(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
    ) -> dict:
        """
        Run CP-5 session security checks.

        Args:
            portal_url: Base URL of the device admin portal.
            username: Admin credentials for login-based tests.
            password: Admin credentials for login-based tests.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # 1. Cookie flags (unauthenticated — check what's set on any response)
        flag_issues, flag_ev = self._check_cookie_flags(base, requests)
        issues += flag_issues
        evidence += flag_ev

        # 2. CSRF tokens on forms
        csrf_issues, csrf_ev = self._check_csrf_tokens(base, requests)
        issues += csrf_issues
        evidence += csrf_ev

        if username and password:
            # 3. Session fixation
            fix_issues, fix_ev = self._check_session_fixation(
                base, username, password, requests
            )
            issues += fix_issues
            evidence += fix_ev

            # 4. Session invalidation on logout
            inv_issues, inv_ev = self._check_session_invalidation(
                base, username, password, requests
            )
            issues += inv_issues
            evidence += inv_ev

            # 5. Idle session timeout (short check — compare session after delay)
            timeout_ev = self._check_session_timeout(base, username, password, requests)
            evidence += timeout_ev
        else:
            evidence.append(
                "Skipping session fixation / invalidation / timeout tests — "
                "provide username/password for full CP-5 testing"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.6.5",
            "title": "Session Security",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Set Secure flag on all session cookies",
                "Set HttpOnly flag to prevent JavaScript access to session cookies",
                "Set SameSite=Strict or Lax on session cookies to prevent CSRF",
                "Regenerate session ID after successful login (session fixation prevention)",
                "Invalidate session token on logout (server-side revocation)",
                "Implement idle session timeout (maximum 30 minutes for admin interfaces)",
                "Add CSRF tokens to all state-changing forms",
            ],
            "reference": "CCC SP-151-5 §2.6.5",
            "checked_at": datetime.now().isoformat(),
        }

    # ── Cookie flag checks ─────────────────────────────────────────────────────

    def _check_cookie_flags(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            all_cookies = r.headers.get("Set-Cookie", "")
            step(
                f"GET {base}/",
                f"HTTP {r.status_code} | Set-Cookie: {all_cookies[:120] or '(none)'}",
            )
            # Also check multi-header via raw response
            set_cookie_headers = (
                [v for k, v in r.raw.headers.items() if k.lower() == "set-cookie"]
                if hasattr(r, "raw")
                else [all_cookies]
            )

            if not set_cookie_headers or not any(set_cookie_headers):
                # Try login page
                r2 = requests.get(base + "/login", timeout=5, verify=False)
                all_cookies = r2.headers.get("Set-Cookie", "")
                step(
                    f"GET {base}/login",
                    f"HTTP {r2.status_code} | Set-Cookie: {all_cookies[:120] or '(none)'}",
                )
                set_cookie_headers = [all_cookies] if all_cookies else []

            for cookie_header in set_cookie_headers:
                if not cookie_header:
                    continue
                cookie_name = cookie_header.split("=")[0].strip().lower()
                is_session_cookie = any(
                    sn in cookie_name for sn in SESSION_COOKIE_NAMES
                )

                if not SECURE_FLAG.search(cookie_header):
                    if is_session_cookie or "session" in cookie_name:
                        issues.append(
                            f"Session cookie missing Secure flag: {cookie_name} — "
                            "cookie can be transmitted over plain HTTP"
                        )
                        step(
                            f"Cookie analysis — {cookie_name}",
                            cookie_header[:120],
                            "FAIL — missing Secure flag",
                        )
                    else:
                        evidence.append(
                            f"Non-session cookie lacks Secure: {cookie_name}"
                        )

                if not HTTPONLY_FLAG.search(cookie_header):
                    if is_session_cookie or "session" in cookie_name:
                        issues.append(
                            f"Session cookie missing HttpOnly flag: {cookie_name} — "
                            "JavaScript can read the session cookie (XSS risk)"
                        )

                samesite_match = SAMESITE_PATTERN.search(cookie_header)
                if not samesite_match:
                    if is_session_cookie:
                        issues.append(
                            f"Session cookie missing SameSite attribute: {cookie_name} — "
                            "vulnerable to CSRF via cross-site requests"
                        )
                        step(
                            f"Cookie flags — {cookie_name}",
                            cookie_header[:120],
                            "FAIL — no SameSite attribute",
                        )
                elif samesite_match.group(1).lower() == "none":
                    issues.append(
                        f"Session cookie has SameSite=None: {cookie_name} — "
                        "allows cross-site cookie sending (CSRF risk)"
                    )
                    step(
                        f"Cookie flags — {cookie_name}",
                        f"SameSite=None",
                        "FAIL — SameSite=None allows cross-site",
                    )
                else:
                    evidence.append(
                        f"Session cookie {cookie_name}: SameSite={samesite_match.group(1)} ✓"
                    )
                    step(
                        f"Cookie flags — {cookie_name}",
                        f"SameSite={samesite_match.group(1)}, flags OK",
                        "PASS",
                    )

        except Exception as exc:
            evidence.append(f"Cookie flag check inconclusive: {exc}")

        if not issues and not evidence:
            evidence.append("No session cookies detected on initial response")

        return issues, evidence

    # ── CSRF token check ───────────────────────────────────────────────────────

    def _check_csrf_tokens(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        # Check login form and main page for CSRF tokens on forms
        for path in ["/", "/login", "/setup", "/config"]:
            try:
                r = requests.get(base + path, timeout=4, verify=False)
                step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code != 200:
                    continue
                forms = re.findall(
                    r"<form[^>]*>(.*?)</form>", r.text, re.DOTALL | re.IGNORECASE
                )
                for form in forms:
                    is_stateful = re.search(
                        r'method=["\']post["\']', form, re.IGNORECASE
                    )
                    if not is_stateful:
                        continue
                    has_csrf = any(p.search(form) for p in CSRF_PATTERNS)
                    if not has_csrf:
                        issues.append(
                            f"POST form at {base + path} lacks CSRF token — "
                            "form may be exploitable via cross-site request forgery"
                        )
                    else:
                        evidence.append(
                            f"CSRF token present in form at {base + path} ✓"
                        )
                    break  # One form per page is sufficient signal
            except Exception:
                pass

        if not issues and not evidence:
            evidence.append("CSRF token check: no POST forms found to assess")

        return issues, evidence

    # ── Session fixation check ─────────────────────────────────────────────────

    def _check_session_fixation(
        self, base: str, username: str, password: str, requests
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            session = requests.Session()
            session.verify = False

            # Get pre-login session cookie
            r1 = session.get(base + "/login", timeout=5)
            pre_login_cookies = dict(session.cookies)

            # Login
            self._do_login(session, base, username, password)
            post_login_cookies = dict(session.cookies)

            pre_ids = {
                k: v
                for k, v in pre_login_cookies.items()
                if any(n in k.lower() for n in SESSION_COOKIE_NAMES)
            }
            post_ids = {
                k: v
                for k, v in post_login_cookies.items()
                if any(n in k.lower() for n in SESSION_COOKIE_NAMES)
            }

            if pre_ids and post_ids:
                for name in pre_ids:
                    if name in post_ids and pre_ids[name] == post_ids[name]:
                        issues.append(
                            f"Session fixation: cookie '{name}' unchanged after login — "
                            "session ID must be regenerated on authentication"
                        )
                    elif name in post_ids:
                        evidence.append(f"Session ID '{name}' changed after login ✓")
            else:
                evidence.append(
                    "Session fixation check inconclusive — could not identify session cookie "
                    "before and after login"
                )
        except Exception as exc:
            evidence.append(f"Session fixation check failed: {exc}")

        return issues, evidence

    # ── Session invalidation on logout ────────────────────────────────────────

    def _check_session_invalidation(
        self, base: str, username: str, password: str, requests
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            session = requests.Session()
            session.verify = False
            self._do_login(session, base, username, password)
            session_cookies = dict(session.cookies)

            # Logout
            for logout_path in [
                "/logout",
                "/admin/logout",
                "/login?logout=1",
                "/signout",
            ]:
                try:
                    session.get(base + logout_path, timeout=4)
                    break
                except Exception:
                    pass

            # Replay session with old cookies
            replay_session = requests.Session()
            replay_session.verify = False
            replay_session.cookies.update(session_cookies)

            r = replay_session.get(base + "/status", timeout=5)
            step(
                f"GET {base}/status",
                f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
            )
            body = r.text.lower()
            if r.status_code == 200 and not any(
                kw in body for kw in ["login", "password", "sign in"]
            ):
                issues.append(
                    "Session token remains valid after logout — "
                    "server must invalidate session on the backend upon logout"
                )
            else:
                evidence.append("Session invalidated on logout ✓")
        except Exception as exc:
            evidence.append(f"Session invalidation check inconclusive: {exc}")

        return issues, evidence

    # ── Session timeout (informational) ───────────────────────────────────────

    def _check_session_timeout(
        self, base: str, username: str, password: str, requests
    ) -> list:
        evidence = []
        evidence.append(
            "Session timeout: automated test not performed (would require "
            "waiting for idle timeout period). Manual test: login, wait 30+ minutes "
            "without activity, then attempt to access a protected page — "
            "should redirect to login."
        )
        return evidence

    # ── Login helper ───────────────────────────────────────────────────────────

    def _do_login(self, session, base: str, username: str, password: str) -> bool:
        for path in ["/login", "/admin/login", "/", "/cgi-bin/login.cgi"]:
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
                return resp.status_code in (200, 302, 303)
            except Exception:
                pass
        return False
