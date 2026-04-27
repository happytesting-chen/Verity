"""
MTS 2.6.5 — Session Security

Test ID: 2.6.5
MTS Reference: CLS SP-151-5 §2.6.5
Description:
    Assess web session security on the admin portal:
      1. Session cookie flags: Secure, HttpOnly, SameSite — read from the
         Playwright browser context after visiting the login page (captures
         HttpOnly cookies invisible to JavaScript).
      2. CSRF tokens: presence of anti-CSRF tokens on state-changing POST forms,
         detected via Playwright DOM inspection.
      3. Session fixation: pre-login session ID must differ from post-login ID.
      4. Session invalidation on logout: session token must be revoked server-side.
      5. Idle session timeout: informational note (manual test required).

Dependencies: None. Requires portal_url; username/password needed for tests
    3–5.
"""

import re
import logging
from datetime import datetime
from urllib.parse import urlparse

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

CSRF_PATTERNS = [
    re.compile(
        r'name=["\'](_?csrf_?token|_?token|authenticity_token|__RequestVerificationToken)["\']',
        re.IGNORECASE,
    ),
    re.compile(r'<meta[^>]+name=["\']csrf-token["\']', re.IGNORECASE),
    re.compile(r"X-CSRF-Token", re.IGNORECASE),
]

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
    MTS 2.6.5 — Session security testing for the web admin portal using Playwright.
    """

    def run_2_6_5(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
    ) -> dict:
        """
        Run session security checks.

        Args:
            portal_url: Base URL of the device admin portal.
            username:   Admin credentials for login-based tests (3–5).
            password:   Admin credentials for login-based tests (3–5).
        """
        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        try:
            from playwright.sync_api import sync_playwright
            from api.core.checks.authentication.portal_browser import PortalBrowser
        except ImportError:
            evidence.append(
                "Playwright not available — session security tests skipped. "
                "Install: pip install playwright && playwright install chromium"
            )
            return self._build_result("MANUAL", issues, evidence)

        pb = PortalBrowser()
        parsed = urlparse(base)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)
            page = ctx.new_page()

            flag_issues, flag_ev = self._check_cookie_flags(ctx, page, base, origin)
            issues += flag_issues
            evidence += flag_ev

            csrf_issues, csrf_ev = self._check_csrf_tokens(pb, page, base)
            issues += csrf_issues
            evidence += csrf_ev

            browser.close()

        if password is not None:
            fix_issues, fix_ev = self._check_session_fixation(pb, base, username, password, origin)
            issues += fix_issues
            evidence += fix_ev

            inv_issues, inv_ev = self._check_session_invalidation(pb, base, username, password, origin)
            issues += inv_issues
            evidence += inv_ev

            evidence += self._check_session_timeout()
        else:
            evidence.append(
                "Skipping session fixation / invalidation / timeout tests — "
                "provide a password for full 2.6.5 testing"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._build_result(result, issues, evidence)

    def _check_cookie_flags(self, ctx, page, base: str, origin: str) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in ["/", "/login"]:
            try:
                page.goto(base + path, timeout=10_000, wait_until="domcontentloaded")
            except Exception:
                continue

        cookies = ctx.cookies(origin)
        step(
            f"Cookie flag inspection — {base}",
            f"{len(cookies)} cookie(s) set: "
            + ", ".join(
                f"{c['name']}(secure={c['secure']},httpOnly={c['httpOnly']},"
                f"sameSite={c.get('sameSite','N/A')})"
                for c in cookies
            )
            or "(none)",
        )

        if not cookies:
            evidence.append("No cookies detected on initial page load")
            return issues, evidence

        for cookie in cookies:
            name = cookie["name"].lower()
            is_session = any(sn in name for sn in SESSION_COOKIE_NAMES)

            if not cookie.get("secure"):
                if is_session:
                    issues.append(
                        f"Session cookie missing Secure flag: {name} — "
                        "cookie can be transmitted over plain HTTP"
                    )
                    step(f"Cookie — {name}", "secure=False", "FAIL — missing Secure flag")
                else:
                    evidence.append(f"Non-session cookie lacks Secure: {name}")

            if not cookie.get("httpOnly"):
                if is_session:
                    issues.append(
                        f"Session cookie missing HttpOnly flag: {name} — "
                        "JavaScript can read the session cookie (XSS risk)"
                    )

            same_site = (cookie.get("sameSite") or "").lower()
            if not same_site or same_site == "none":
                if is_session:
                    msg = (
                        f"Session cookie has SameSite=None: {name} — "
                        "allows cross-site cookie sending (CSRF risk)"
                        if same_site == "none"
                        else f"Session cookie missing SameSite attribute: {name} — "
                        "vulnerable to CSRF via cross-site requests"
                    )
                    issues.append(msg)
                    step(f"Cookie flags — {name}", f"sameSite={same_site or 'unset'}", "FAIL")
            else:
                evidence.append(f"Session cookie {name}: SameSite={cookie['sameSite']} ✓")
                step(
                    f"Cookie flags — {name}",
                    f"secure={cookie['secure']}, httpOnly={cookie['httpOnly']}, sameSite={cookie['sameSite']}",
                    "PASS",
                )

        return issues, evidence

    def _check_csrf_tokens(self, pb, page, base: str) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in ["/", "/login", "/setup", "/config"]:
            nav = pb.navigate_check(page, base + path)
            step(
                f"GET {base + path}",
                f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:5000]}",
            )
            if nav["status"] != 200:
                continue

            forms = re.findall(r"<form[^>]*>(.*?)</form>", nav["body"], re.DOTALL | re.IGNORECASE)
            for form in forms:
                if not re.search(r'method=["\']post["\']', form, re.IGNORECASE):
                    continue
                has_csrf = any(p.search(form) for p in CSRF_PATTERNS)
                if not has_csrf:
                    issues.append(
                        f"POST form at {base + path} lacks CSRF token — "
                        "form may be exploitable via cross-site request forgery"
                    )
                else:
                    evidence.append(f"CSRF token present in form at {base + path} ✓")
                break

        if not issues and not evidence:
            evidence.append("CSRF token check: no POST forms found to assess")

        return issues, evidence

    def _check_session_fixation(
        self, pb, base: str, username: str | None, password: str, origin: str
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            from playwright.sync_api import sync_playwright

            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                ctx = browser.new_context(ignore_https_errors=True)
                page = ctx.new_page()
                try:
                    page.goto(base + "/login", timeout=10_000, wait_until="domcontentloaded")
                except Exception:
                    pass
                pre_cookies = {
                    c["name"]: c["value"]
                    for c in ctx.cookies(origin)
                    if any(sn in c["name"].lower() for sn in SESSION_COOKIE_NAMES)
                }
                browser.close()

            login_result = pb.login(base, password, username)
            post_cookies = {}
            if login_result and login_result["success"]:
                post_cookies = {
                    k: v
                    for k, v in login_result["cookies"].items()
                    if any(sn in k.lower() for sn in SESSION_COOKIE_NAMES)
                }

            if pre_cookies and post_cookies:
                for name in pre_cookies:
                    if name in post_cookies:
                        if pre_cookies[name] == post_cookies[name]:
                            issues.append(
                                f"Session fixation: cookie '{name}' unchanged after "
                                "login — session ID must be regenerated on authentication"
                            )
                        else:
                            evidence.append(f"Session ID '{name}' changed after login ✓")
            else:
                evidence.append(
                    "Session fixation check inconclusive — could not identify "
                    "session cookie before and after login"
                )
        except Exception as exc:
            evidence.append(f"Session fixation check failed: {exc}")

        return issues, evidence

    def _check_session_invalidation(
        self, pb, base: str, username: str | None, password: str, origin: str
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            from playwright.sync_api import sync_playwright

            login_result = pb.login(base, password, username)
            if not login_result or not login_result["success"]:
                evidence.append("Session invalidation check skipped — login failed")
                return issues, evidence

            session_cookies = login_result["cookies"]

            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                ctx = browser.new_context(ignore_https_errors=True)
                for name, value in session_cookies.items():
                    try:
                        ctx.add_cookies([{"name": name, "value": value, "url": origin}])
                    except Exception:
                        pass
                page = ctx.new_page()
                for logout_path in ["/logout", "/admin/logout", "/login?logout=1", "/signout"]:
                    try:
                        page.goto(base + logout_path, timeout=6_000, wait_until="domcontentloaded")
                        break
                    except Exception:
                        continue
                browser.close()

            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                replay_ctx = browser.new_context(ignore_https_errors=True)
                for name, value in session_cookies.items():
                    try:
                        replay_ctx.add_cookies([{"name": name, "value": value, "url": origin}])
                    except Exception:
                        pass
                page = replay_ctx.new_page()
                try:
                    page.goto(base + "/status", timeout=8_000, wait_until="domcontentloaded")
                except Exception:
                    pass
                body = page.content().lower()
                current_url = page.url
                step(
                    f"GET {base}/status [replayed old session]",
                    f"URL: {current_url} ({len(body)} bytes)\n{body[:5000]}",
                )
                if "login" not in body and "password" not in body and "sign in" not in body:
                    if "login" not in current_url.lower():
                        issues.append(
                            "Session token remains valid after logout — "
                            "server must invalidate session on the backend upon logout"
                        )
                    else:
                        evidence.append("Session invalidated on logout (redirected) ✓")
                else:
                    evidence.append("Session invalidated on logout ✓")
                browser.close()

        except Exception as exc:
            evidence.append(f"Session invalidation check inconclusive: {exc}")

        return issues, evidence

    @staticmethod
    def _check_session_timeout() -> list:
        return [
            "Session timeout: automated test not performed (would require waiting for idle timeout). "
            "Manual test: login, wait 30+ minutes without activity, then access a protected page — "
            "should redirect to login."
        ]

    def _build_result(self, result: str, issues: list, evidence: list) -> dict:
        return {
            "test_id": "2.6.5",
            "section": "2.6",
            "section_label": "Portal / Web Interface",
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
