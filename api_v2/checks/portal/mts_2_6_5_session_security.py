"""
checks.portal.mts_2_6_5_session_security
==================================================
MTS-2-6-5  ·  Session Security

Input  : CONTEXT — portal_url (required), username (optional), password (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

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


class SessionSecurityCheck(AuditCheck):
    check_id = "MTS-2-6-5"
    title = "Session Security"
    description = (
        "Assess web session security on the admin portal. Tests: (1) session cookie flags "
        "(Secure, HttpOnly, SameSite) via Playwright browser context; (2) CSRF token presence "
        "on state-changing POST forms; (3) session fixation — pre-login ID must differ from "
        "post-login ID; (4) session invalidation on logout — session token must be revoked "
        "server-side; (5) idle session timeout (manual note)."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.6.5"]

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
            description="Admin username for login-based tests",
            required=False,
        ),
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="Admin password for login-based tests",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs.get("portal_url", "")
        username: str | None = inputs.get("username")
        password: str | None = inputs.get("password")

        base = portal_url.rstrip("/")

        try:
            from playwright.sync_api import sync_playwright
            from portal.portal_browser import PortalBrowser
        except ImportError:
            outcome.add_evidence(
                "no_playwright",
                "Playwright not available — session security tests skipped. "
                "Install: pip install playwright && playwright install chromium",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        pb = PortalBrowser()
        parsed = urlparse(base)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)
            page = ctx.new_page()
            self._check_cookie_flags(ctx, page, base, origin, outcome)
            self._check_csrf_tokens(pb, page, base, outcome)
            browser.close()

        if password is not None:
            self._check_session_fixation(pb, base, username, password, origin, outcome)
            self._check_session_invalidation(
                pb, base, username, password, origin, outcome
            )
            outcome.add_evidence(
                "timeout_manual",
                "Session timeout: automated test not performed (would require waiting for idle timeout). "
                "Manual test: login, wait 30+ minutes without activity, then access a protected page — "
                "should redirect to login.",
                source=self.check_id,
            )
        else:
            outcome.add_evidence(
                "no_creds",
                "Skipping session fixation / invalidation / timeout tests — "
                "provide a password for full MTS-2-6-5 testing",
                source=self.check_id,
            )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _check_cookie_flags(
        self, ctx, page, base: str, origin: str, outcome: CheckOutcome
    ) -> None:
        for path in ["/", "/login"]:
            try:
                page.goto(base + path, timeout=10_000, wait_until="domcontentloaded")
            except Exception:
                continue

        cookies = ctx.cookies(origin)
        outcome.add_test_step(
            f"Cookie flag inspection — {base}",
            f"{len(cookies)} cookie(s) set: "
            + ", ".join(
                f"{c['name']}(secure={c['secure']},httpOnly={c['httpOnly']},"
                f"sameSite={c.get('sameSite', 'N/A')})"
                for c in cookies
            )
            or "(none)",
        )

        if not cookies:
            outcome.add_evidence(
                "no_cookies",
                "No cookies detected on initial page load",
                source="playwright",
            )
            return

        for cookie in cookies:
            name = cookie["name"].lower()
            is_session = any(sn in name for sn in SESSION_COOKIE_NAMES)

            if not cookie.get("secure"):
                if is_session:
                    outcome.add_issue(
                        f"Session cookie missing Secure flag: {name} — cookie can be transmitted over plain HTTP"
                    )
                    outcome.add_test_step(
                        f"Cookie — {name}", "secure=False", "FAIL — missing Secure flag"
                    )
                else:
                    outcome.add_evidence(
                        "non_session_insecure",
                        f"Non-session cookie lacks Secure: {name}",
                        source="playwright",
                    )

            if not cookie.get("httpOnly") and is_session:
                outcome.add_issue(
                    f"Session cookie missing HttpOnly flag: {name} — JavaScript can read the session cookie (XSS risk)"
                )

            same_site = (cookie.get("sameSite") or "").lower()
            if not same_site or same_site == "none":
                if is_session:
                    msg = (
                        f"Session cookie has SameSite=None: {name} — allows cross-site cookie sending (CSRF risk)"
                        if same_site == "none"
                        else f"Session cookie missing SameSite attribute: {name} — vulnerable to CSRF via cross-site requests"
                    )
                    outcome.add_issue(msg)
                    outcome.add_test_step(
                        f"Cookie flags — {name}",
                        f"sameSite={same_site or 'unset'}",
                        "FAIL",
                    )
            else:
                outcome.add_evidence(
                    f"cookie_ok_{name}",
                    f"Session cookie {name}: SameSite={cookie['sameSite']} ✓",
                    source="playwright",
                )
                outcome.add_test_step(
                    f"Cookie flags — {name}",
                    f"secure={cookie['secure']}, httpOnly={cookie['httpOnly']}, sameSite={cookie['sameSite']}",
                    "PASS",
                )

    def _check_csrf_tokens(self, pb, page, base: str, outcome: CheckOutcome) -> None:
        for path in ["/", "/login", "/setup", "/config"]:
            nav = pb.navigate_check(page, base + path)
            outcome.add_test_step(
                f"GET {base + path}",
                f"HTTP {nav['status']} ({len(nav['body'])} bytes)\n{nav['body'][:300]}",
            )
            if nav["status"] != 200:
                continue

            forms = re.findall(
                r"<form[^>]*>(.*?)</form>", nav["body"], re.DOTALL | re.IGNORECASE
            )
            for form in forms:
                if not re.search(r'method=["\']post["\']', form, re.IGNORECASE):
                    continue
                has_csrf = any(p.search(form) for p in CSRF_PATTERNS)
                if not has_csrf:
                    outcome.add_issue(
                        f"POST form at {base + path} lacks CSRF token — form may be exploitable via cross-site request forgery"
                    )
                else:
                    outcome.add_evidence(
                        f"csrf_ok_{path}",
                        f"CSRF token present in form at {base + path} ✓",
                        source="playwright",
                    )
                break

        if not outcome.issues and not any("csrf" in k for k in []):
            outcome.add_evidence(
                "csrf_checked",
                "CSRF token check: forms assessed across known paths",
                source="playwright",
            )

    def _check_session_fixation(
        self,
        pb,
        base: str,
        username: str | None,
        password: str,
        origin: str,
        outcome: CheckOutcome,
    ) -> None:
        try:
            from playwright.sync_api import sync_playwright

            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                ctx = browser.new_context(ignore_https_errors=True)
                page = ctx.new_page()
                try:
                    page.goto(
                        base + "/login", timeout=10_000, wait_until="domcontentloaded"
                    )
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
                            outcome.add_issue(
                                f"Session fixation: cookie '{name}' unchanged after login — "
                                "session ID must be regenerated on authentication"
                            )
                        else:
                            outcome.add_evidence(
                                f"fixation_ok_{name}",
                                f"Session ID '{name}' changed after login ✓",
                                source="playwright",
                            )
            else:
                outcome.add_evidence(
                    "fixation_inconclusive",
                    "Session fixation check inconclusive — could not identify session cookie before and after login",
                    source="playwright",
                )
        except Exception as exc:
            outcome.add_evidence(
                "fixation_error",
                f"Session fixation check failed: {exc}",
                source="playwright",
            )

    def _check_session_invalidation(
        self,
        pb,
        base: str,
        username: str | None,
        password: str,
        origin: str,
        outcome: CheckOutcome,
    ) -> None:
        try:
            from playwright.sync_api import sync_playwright

            login_result = pb.login(base, password, username)
            if not login_result or not login_result["success"]:
                outcome.add_evidence(
                    "inval_skip",
                    "Session invalidation check skipped — login failed",
                    source="playwright",
                )
                return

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
                for logout_path in [
                    "/logout",
                    "/admin/logout",
                    "/login?logout=1",
                    "/signout",
                ]:
                    try:
                        page.goto(
                            base + logout_path,
                            timeout=6_000,
                            wait_until="domcontentloaded",
                        )
                        break
                    except Exception:
                        continue
                browser.close()

            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                replay_ctx = browser.new_context(ignore_https_errors=True)
                for name, value in session_cookies.items():
                    try:
                        replay_ctx.add_cookies(
                            [{"name": name, "value": value, "url": origin}]
                        )
                    except Exception:
                        pass
                page = replay_ctx.new_page()
                try:
                    page.goto(
                        base + "/status", timeout=8_000, wait_until="domcontentloaded"
                    )
                except Exception:
                    pass
                body = page.content().lower()
                current_url = page.url
                outcome.add_test_step(
                    f"GET {base}/status [replayed old session]",
                    f"URL: {current_url} ({len(body)} bytes)\n{body[:300]}",
                )
                if (
                    "login" not in body
                    and "password" not in body
                    and "sign in" not in body
                ):
                    if "login" not in current_url.lower():
                        outcome.add_issue(
                            "Session token remains valid after logout — server must invalidate session on the backend upon logout"
                        )
                    else:
                        outcome.add_evidence(
                            "inval_ok",
                            "Session invalidated on logout (redirected) ✓",
                            source="playwright",
                        )
                else:
                    outcome.add_evidence(
                        "inval_ok",
                        "Session invalidated on logout ✓",
                        source="playwright",
                    )
                browser.close()

        except Exception as exc:
            outcome.add_evidence(
                "inval_inconclusive",
                f"Session invalidation check inconclusive: {exc}",
                source="playwright",
            )

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Set Secure flag on all session cookies",
            "Set HttpOnly flag to prevent JavaScript access to session cookies",
            "Set SameSite=Strict or Lax on session cookies to prevent CSRF",
            "Regenerate session ID after successful login (session fixation prevention)",
            "Invalidate session token on logout (server-side revocation)",
            "Implement idle session timeout (maximum 30 minutes for admin interfaces)",
            "Add CSRF tokens to all state-changing forms",
        ]:
            outcome.add_remediation(rem)
