"""
authentication/password_checks.py — CLS SP-151-5 §9 Tests AU-2, AU-3, AU-4

AU-2: Verify that the device requires users to change default / initial passwords.
      Detect if factory default credentials are still accepted after setup.

AU-3: Verify that new passwords meet complexity requirements (length, character
      classes). Test by attempting to set weak passwords via the change-password
      form.

AU-4: Verify that passwords are not required to be changed on a fixed schedule
      (forced rotation is counter-productive). This is informational — CLS
      requires that forced rotation is NOT mandated (it degrades security per
      NCSC guidance). Also check that the device does not prevent users from
      choosing strong passwords.

Also checks the HIBP (Have I Been Pwned) k-anonymity API for whether
provided test passwords appear in known breach lists.
"""

import base64
import re
import hashlib
import logging
import ssl
import urllib.request
import urllib.error
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# ── Fallback web credentials ──────────────────────────────────────────────────
# Used when no Routersploit creds module matches the device fingerprint.
_FALLBACK_WEB_CREDS: list[tuple[str, str]] = [
    ("admin",   "admin"),
    ("admin",   ""),
    ("admin",   "1234"),
    ("admin",   "12345"),
    ("admin",   "password"),
    ("root",    ""),
    ("root",    "root"),
    ("user",    "user"),
    ("guest",   "guest"),
    ("guest",   ""),
    ("admin",   "admin123"),
    ("telecomadmin", "admintelecom"),
    ("ubnt",    "ubnt"),
    ("support", ""),
]

# Common default passwords for portals that only require a password (no username).
_FALLBACK_DEFAULT_PASSWORDS: list[str] = [
    "",
    "admin",
    "1234",
    "12345",
    "password",
    "admin123",
    "123456",
    "1234567890",
    "default",
    "0000",
    "00000000",
]

# Common weak / breached passwords to test rejection of
WEAK_PASSWORD_TEST_CASES = [
    ("password", "dictionary word"),
    ("123456", "numeric sequence"),
    ("admin", "same as username"),
    ("1234", "short numeric"),
    ("abc123", "simple alphanumeric"),
    ("qwerty", "keyboard sequence"),
    ("letmein", "common phrase"),
    ("", "empty password"),
    ("a", "single character"),
    ("12345678", "numeric only"),
]

# Minimum complexity indicators in rejection messages
COMPLEXITY_REJECTION_INDICATORS = [
    "too short",
    "too simple",
    "minimum",
    "at least",
    "must contain",
    "complexity",
    "requirement",
    "invalid password",
    "not strong",
    "weak",
    "special character",
    "uppercase",
    "lowercase",
]

# Password change form paths
PASSWORD_CHANGE_PATHS = [
    "/admin/password",
    "/password",
    "/change_password",
    "/admin/change_password",
    "/settings/password",
    "/cgi-bin/password.cgi",
    "/management/password",
    "/setup/password",
    "/user/password",
]

# HIBP API endpoint for k-anonymity prefix lookup
HIBP_API_URL = "https://api.pwnedpasswords.com/range/"



class PasswordPolicyChecker:
    """
    AU-2 / AU-3 / AU-4 — Password policy and default credential checks.
    """

    def run_2_8_2(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
        current_password: str | None = None,
        credentials: list[tuple[str, str]] | None = None,
    ) -> dict:
        """
        Run AU-2, AU-3, AU-4 checks.

        Args:
            portal_url: Base URL of the device admin portal.
            username: Admin username.
            password: Current admin password (needed for change-password form).
            current_password: Same as password (used when testing default creds).
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")
        # Preserve empty-string passwords — `or` would coerce "" to None.
        cur_pass = current_password if current_password is not None else password

        # AU-2: Default password change enforcement
        au2_issues, au2_ev = self._check_default_password_change(
            base, username=username, credentials=credentials
        )
        issues += au2_issues
        evidence += au2_ev

        # AU-3 / AU-4: Require at least a password (may be empty string for
        # portals that accept blank passwords).
        if cur_pass is not None:
            session = requests.Session()
            session.verify = False
            logged_in = self._login(session, base, username, cur_pass)
            if logged_in:
                who = f"'{username}'" if username else "password-only"
                evidence.append(
                    f"Authenticated as {who} for password policy tests"
                )

                # Crawl the portal to discover its pages and forms
                form_map: dict = {}
                try:
                    from api.core.checks.authentication.portal_browser import (
                        PortalBrowser,
                    )

                    crawl = PortalBrowser().crawl(base, dict(session.cookies))
                    form_map = crawl.get("form_map", {})
                    if crawl.get("tree_text"):
                        evidence.append(
                            "Portal URL directory tree:\n" + crawl["tree_text"]
                        )
                except ImportError:
                    pass

                au3_issues, au3_ev = self._check_password_complexity(
                    session, base, form_map
                )
                issues += au3_issues
                evidence += au3_ev

                # AU-4: Check for forced rotation messaging
                au4_issues, au4_ev = self._check_forced_rotation(session, base)
                issues += au4_issues
                evidence += au4_ev

                # HIBP check on the current password
                if cur_pass is not None:
                    hibp_issues, hibp_ev = self._check_hibp(cur_pass)
                    issues += hibp_issues
                    evidence += hibp_ev
            else:
                evidence.append(
                    "Authentication failed — AU-3/AU-4 complexity tests skipped"
                )
        else:
            evidence.append(
                "No password provided — AU-3/AU-4 tests require a password "
                "(use the 'Use empty string as password' option if the portal "
                "accepts a blank password). AU-2 (default credential detection) "
                "still attempted."
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.8.2 / 2.8.3 / 2.8.4",
            "title": "Password Policy Enforcement",
            "cls_provision": "5.1-1",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Force password change on first login if factory default is in use",
                "Require passwords to be at least 8 characters with mixed character classes",
                "Reject passwords present in common breach lists (HIBP k-anonymity API)",
                "Do not mandate periodic password rotation (per NCSC/NIST guidance)",
                "Allow passwords up to at least 64 characters",
                "Do not restrict special character usage in passwords",
            ],
            "reference": "CCC SP-151-5 §2.8.2 / §2.8.3 / §2.8.4",
            "checked_at": datetime.now().isoformat(),
        }

    # ── AU-2: Default password change enforcement ──────────────────────────────

    def _check_default_password_change(
        self,
        base: str,
        username: str | None = None,
        credentials: list[tuple[str, str]] | None = None,
    ) -> tuple[list, list]:
        """
        AU-2: Verify the portal does not still accept factory-default credentials.

        Two strategies depending on portal type:
        - Password-only portal (username is None, no custom credentials):
            Test common default passwords via form-based POST — HTTP Basic Auth
            is irrelevant for portals with no username field.
        - Username + password portal:
            Try HTTP Basic Auth (fast, works for devices that support it) with
            the provided credential list.  Falls back to the same form-based
            approach if Basic Auth never returns HTTP 200.
        """
        import requests as _req
        from urllib3.exceptions import InsecureRequestWarning
        _req.packages.urllib3.disable_warnings(InsecureRequestWarning)

        issues = []
        evidence = []

        # ── Password-only portal ───────────────────────────────────────────────
        if username is None and not credentials:
            passwords = _FALLBACK_DEFAULT_PASSWORDS
            step(
                f"AU-2 default password sweep — {base}",
                f"Password-only portal — testing {len(passwords)} common default "
                "passwords via form login",
            )
            for pwd in passwords:
                try:
                    sess = _req.Session()
                    sess.verify = False
                    if self._form_login(sess, base, None, pwd):
                        issues.append(
                            f"Default password accepted: '{pwd or '(blank)'}' — "
                            "portal accepted a common factory-default password (AU-2)"
                        )
                        step(
                            f"Form login {base} [password={pwd!r}]",
                            "Login succeeded",
                            "FAIL — default password accepted (AU-2)",
                        )
                        break
                    step(
                        f"Form login {base} [password={pwd!r}]",
                        "Login rejected",
                    )
                except Exception as exc:
                    step(f"Form login {base} [password={pwd!r}]", f"Exception: {exc}")

            if not issues:
                step(
                    f"AU-2 default password sweep — {base}",
                    f"Tested {len(passwords)} default passwords, none accepted",
                    "PASS",
                )
                evidence.append(
                    "Default password check (password-only portal): "
                    "no common default passwords accepted ✓"
                )
            return issues, evidence

        # ── Username + password portal ─────────────────────────────────────────
        creds_to_test = credentials if credentials else _FALLBACK_WEB_CREDS
        cred_source = (
            f"RS creds ({len(creds_to_test)} pairs)"
            if credentials
            else f"fallback ({len(creds_to_test)} pairs)"
        )
        step(f"AU-2 default credential sweep — {base}", f"Source: {cred_source}")

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        basic_auth_hit = False
        for user, pwd in creds_to_test:
            if not user:
                continue
            try:
                cred_str = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                req = urllib.request.Request(
                    base + "/",
                    headers={
                        "Authorization": f"Basic {cred_str}",
                        "User-Agent": "Mozilla/5.0",
                    },
                )
                resp = urllib.request.urlopen(req, timeout=3, context=ctx)
                if resp.status == 200:
                    body_preview = resp.read(4096).decode(errors="ignore").lower()
                    if not any(
                        kw in body_preview
                        for kw in ("password", "login", "sign in", "username")
                    ):
                        basic_auth_hit = True
                        issues.append(
                            f"Default credential accepted via HTTP Basic Auth: "
                            f"{user}:{pwd or '(blank)'} — "
                            "device did not enforce password change from factory default (AU-2)"
                        )
                        step(
                            f"HTTP Basic Auth {base}/ [{user}:{pwd or '(blank)'}]",
                            "HTTP 200 — authenticated",
                            "FAIL — default credential accepted (AU-2)",
                        )
                        break
            except urllib.error.HTTPError as e:
                if e.code == 200:
                    basic_auth_hit = True
                    issues.append(
                        f"Default credential accepted via HTTP Basic Auth: "
                        f"{user}:{pwd or '(blank)'}"
                    )
                    break
            except Exception:
                pass

        # If Basic Auth never succeeded (form-based portal), also try form login
        if not basic_auth_hit and not issues:
            for user, pwd in creds_to_test[:6]:  # Limit to first 6 for speed
                try:
                    sess = _req.Session()
                    sess.verify = False
                    if self._form_login(sess, base, user or None, pwd):
                        issues.append(
                            f"Default credential accepted via form login: "
                            f"{user or '(none)'}:{pwd or '(blank)'} — "
                            "device did not enforce password change from factory default (AU-2)"
                        )
                        step(
                            f"Form login {base} [{user or '(none)'}:{pwd or '(blank)'}]",
                            "Login succeeded",
                            "FAIL — default credential accepted (AU-2)",
                        )
                        break
                    step(
                        f"Form login {base} [{user or '(none)'}:{pwd or '(blank)'}]",
                        "Login rejected",
                    )
                except Exception as exc:
                    step(
                        f"Form login {base} [{user or '(none)'}:{pwd or '(blank)'}]",
                        f"Exception: {exc}",
                    )

        if not issues:
            step(
                f"AU-2 default credential sweep — {base}",
                f"Tested {len(creds_to_test)} credential pairs, none accepted",
                "PASS",
            )
            evidence.append("Web default credential check: no common defaults accepted ✓")
        return issues, evidence

    # ── AU-3: Password complexity ──────────────────────────────────────────────

    def _check_password_complexity(
        self, session, base: str, form_map: dict | None = None
    ) -> tuple[list, list]:
        issues = []
        evidence = []
        tested = False

        # Prefer a form discovered by the portal crawl: look for a form that has
        # at least two password-type inputs (current + new password).
        target_url: str | None = None
        new_pw_field = "new_password"
        confirm_pw_field = "confirm_password"

        if form_map:
            for url, forms in form_map.items():
                for form in forms:
                    pw_fields = [
                        f for f in form["fields"] if f.get("type") == "password"
                    ]
                    if len(pw_fields) >= 2:
                        target_url = url
                        # Heuristic: the last password field is usually the confirm,
                        # the second-to-last is the new password.
                        new_pw_field = pw_fields[-2]["name"] if len(pw_fields) >= 2 else pw_fields[0]["name"]
                        confirm_pw_field = pw_fields[-1]["name"]
                        break
                if target_url:
                    break

        # Fall back to guessed paths if the crawl did not find a suitable form
        search_urls = (
            [target_url] if target_url else [base + p for p in PASSWORD_CHANGE_PATHS]
        )

        for url in search_urls:
            try:
                r = session.get(url, timeout=4)
                step(
                    f"GET {url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code != 200:
                    continue
                if "password" not in r.text.lower():
                    continue
                tested = True

                # Try setting weak passwords using the real field names where known
                weak_accepted = []
                for weak_pwd, label in WEAK_PASSWORD_TEST_CASES:
                    post_data = {
                        new_pw_field: weak_pwd,
                        confirm_pw_field: weak_pwd,
                    }
                    try:
                        resp = session.post(url, data=post_data, timeout=5)
                        step(
                            f"POST {url}\nBody: {new_pw_field}={weak_pwd!r}",
                            f"HTTP {resp.status_code} ({len(resp.content)} bytes)\n{resp.text[:5000]}",
                        )
                        body = resp.text.lower()
                        rejected = any(
                            ind in body for ind in COMPLEXITY_REJECTION_INDICATORS
                        )
                        if not rejected and resp.status_code == 200:
                            weak_accepted.append((weak_pwd, label))
                    except Exception as exc:
                        step(
                            f"POST {url}\nBody: {new_pw_field}={weak_pwd!r}",
                            f"Exception: {exc}",
                        )

                if weak_accepted:
                    for pwd, label in weak_accepted:
                        issues.append(
                            f"Weak password accepted: '{pwd}' ({label}) — "
                            "password complexity enforcement is insufficient"
                        )
                        step(
                            f"POST {url} [{new_pw_field}={pwd!r}]",
                            "HTTP 200 — no rejection message",
                            f"FAIL — weak password accepted ({label})",
                        )
                else:
                    step(
                        f"Password complexity — {url}",
                        f"Tested {len(WEAK_PASSWORD_TEST_CASES)} weak passwords",
                        "PASS — all rejected",
                    )
                    evidence.append(
                        "Password complexity enforcement: weak passwords rejected ✓"
                    )
                break
            except Exception:
                pass

        if not tested:
            evidence.append(
                "Password change form not found — AU-3 complexity test requires manual testing"
            )
        return issues, evidence

    # ── AU-4: Forced rotation check ───────────────────────────────────────────

    def _check_forced_rotation(self, session, base: str) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in PASSWORD_CHANGE_PATHS + ["/settings", "/admin/settings"]:
            try:
                r = session.get(base + path, timeout=4)
                step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code != 200:
                    continue
                body = r.text.lower()
                # Check for forced rotation indicators
                if any(
                    kw in body
                    for kw in [
                        "password expiry",
                        "password expires",
                        "must change password",
                        "days until password",
                        "password rotation",
                    ]
                ):
                    issues.append(
                        f"Forced password rotation detected at {path} — "
                        "per NCSC/NIST guidance, mandatory rotation should not be enforced "
                        "as it leads to weaker passwords; use breach detection instead"
                    )
                elif "password" in body:
                    evidence.append(f"No forced rotation indicators found at {path} ✓")
                break
            except Exception:
                pass

        return issues, evidence

    # ── HIBP k-anonymity check ─────────────────────────────────────────────────

    def _check_hibp(self, password: str) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
            prefix, suffix = sha1[:5], sha1[5:]

            req = urllib.request.Request(
                HIBP_API_URL + prefix,
                headers={"User-Agent": "verity-cls-checker/1.0 (security audit tool)"},
            )
            resp = urllib.request.urlopen(req, timeout=5)
            body = resp.read().decode()
            step(
                f"GET {HIBP_API_URL + prefix}",
                f"HTTP {resp.status} ({len(body)} bytes)",
            )

            for line in body.splitlines():
                hash_suffix, count = line.strip().split(":")
                if hash_suffix.upper() == suffix:
                    issues.append(
                        f"Current/test password found in {int(count):,} breach records "
                        "(HIBP k-anonymity check) — device should reject breached passwords"
                    )
                    step(
                        f"HIBP k-anonymity check [SHA1 prefix: {prefix}]",
                        f"Found in breach database ({int(count):,} occurrences)",
                        "FAIL — breached password",
                    )
                    return issues, evidence

            evidence.append("Password not found in HIBP breach database ✓")
            step(
                f"HIBP k-anonymity check [SHA1 prefix: {prefix}]",
                "Not found in breach database",
                "PASS",
            )
        except Exception as exc:
            evidence.append(f"HIBP check inconclusive (API unreachable): {exc}")
            step(f"HIBP k-anonymity check", f"Exception: {exc}", "INCONCLUSIVE")

        return issues, evidence

    # ── Login helpers ──────────────────────────────────────────────────────────

    def _form_login(
        self, session, base: str, username: str | None, password: str
    ) -> bool:
        """
        Lightweight requests-only form login — no Playwright.
        Used for credential sweep loops where speed matters.
        Parses actual form field names from the HTML so portals with non-standard
        field names (e.g. "passwd" instead of "password") are handled correctly.
        Returns True if the response looks like a successful login.
        """
        try:
            r = session.get(base, timeout=5, verify=False)
            if "password" not in r.text.lower():
                return False

            action_match = re.search(
                r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE
            )
            action = action_match.group(1) if action_match else base
            if not action.startswith("http"):
                action = base.rstrip("/") + "/" + action.lstrip("/")

            csrf_match = re.search(
                r'name=["\'](_?csrf_?token|_?token)["\'].*?value=["\']([^"\']+)["\']',
                r.text,
                re.IGNORECASE,
            )

            # Determine actual password field name from HTML
            pw_field = "password"
            pw_input_m = re.search(
                r'<input[^>]+type=["\']password["\'][^>]*>', r.text, re.IGNORECASE
            )
            if pw_input_m:
                name_m = re.search(r'\bname=["\']([^"\']+)["\']', pw_input_m.group(0))
                if name_m:
                    pw_field = name_m.group(1)

            # Determine actual username field name from HTML (text/email input)
            user_field = "username"
            if username is not None:
                user_input_m = re.search(
                    r'<input[^>]+type=["\'](?:text|email)["\'][^>]*>',
                    r.text,
                    re.IGNORECASE,
                )
                if user_input_m:
                    name_m = re.search(
                        r'\bname=["\']([^"\']+)["\']', user_input_m.group(0)
                    )
                    if name_m:
                        user_field = name_m.group(1)

            data: dict = {pw_field: password}
            if username is not None:
                data[user_field] = username
            if csrf_match:
                data[csrf_match.group(1)] = csrf_match.group(2)

            resp = session.post(
                action, data=data, timeout=5, allow_redirects=True, verify=False
            )
            # Treat as success if we get a non-login page back
            body_lower = resp.text.lower()
            if resp.status_code in (302, 303):
                return True
            if resp.status_code == 200 and not any(
                kw in body_lower for kw in ("password", "login", "sign in")
            ):
                return True
            return False
        except Exception:
            return False

    def _login(self, session, base: str, username: str, password: str) -> bool:
        """
        Authenticate against the portal.  Uses Playwright to detect which fields
        the login form actually has before submitting, so portals with only a
        password field (no username input) are handled correctly.

        Falls back to a regex-based approach when Playwright is unavailable.
        """
        # ── Playwright path ────────────────────────────────────────────────────
        try:
            from api.core.checks.authentication.portal_browser import PortalBrowser

            result = PortalBrowser().login(base, password, username)
            if result is not None:
                # Log each HTTP response in the redirect chain (302s + final 200)
                for nav in result.get("nav_responses", []):
                    loc = f" → {nav['location']}" if nav.get("location") else ""
                    step(
                        f"HTTP {nav['status']} {nav['url']}{loc}",
                        "Navigation response during login submission",
                    )
                # Log the final page content
                final_url = result.get("current_url", base)
                final_body = result.get("final_body", "")
                if final_body:
                    step(
                        f"Final page — {final_url}",
                        final_body[:3000],
                    )
                if result["success"]:
                    session.cookies.update(result["cookies"])
                    return True
                return False
        except ImportError:
            pass

        # ── Fallback: regex-based approach on the base URL ─────────────────────
        try:
            r = session.get(base, timeout=5)
            if "password" not in r.text.lower():
                return False
            action_match = re.search(
                r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE
            )
            action = action_match.group(1) if action_match else base
            if not action.startswith("http"):
                action = base.rstrip("/") + "/" + action.lstrip("/")
            csrf_match = re.search(
                r'name=["\'](_?csrf_?token|_?token)["\'].*?value=["\']([^"\']+)["\']',
                r.text,
                re.IGNORECASE,
            )
            data: dict = {"password": password}
            if username:
                data["username"] = username
            if csrf_match:
                data[csrf_match.group(1)] = csrf_match.group(2)
            resp = session.post(action, data=data, timeout=5, allow_redirects=True)
            return resp.status_code in (200, 302, 303)
        except Exception:
            return False

    # ── SP-151-5 §2.8.2: Default password detection (network-scan level) ────────

    def check_2_8_2_network(self, ip: str, ports: list, banners: dict) -> dict:
        """
        2.8.2 — Detect default/common credentials on management interfaces.
        Network-scan level check used by the CLS compliance assessment.

        Strategy:
        1. HTTP Basic Auth sweep (fast; works for devices that honour it).
        2. Form-based login sweep on the first HTTP port (covers form-auth
           portals, including password-only devices).
        """
        import requests as _req
        from urllib3.exceptions import InsecureRequestWarning
        _req.packages.urllib3.disable_warnings(InsecureRequestWarning)

        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        for port in http_ports[:1]:
            scheme = "https" if port in (443, 8443) else "http"
            base = f"{scheme}://{ip}:{port}"

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            # ── 1. HTTP Basic Auth sweep ───────────────────────────────────────
            for user, pwd in _FALLBACK_WEB_CREDS:
                if not user:
                    continue
                try:
                    cred = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                    req = urllib.request.Request(
                        base + "/",
                        headers={
                            "Authorization": f"Basic {cred}",
                            "User-Agent": "Mozilla/5.0",
                        },
                    )
                    resp = urllib.request.urlopen(
                        req,
                        timeout=3,
                        context=ctx if scheme == "https" else None,
                    )
                    if resp.status == 200:
                        body_preview = resp.read(4096).decode(errors="ignore").lower()
                        if not any(
                            kw in body_preview
                            for kw in ("password", "login", "sign in", "username")
                        ):
                            issues.append(
                                f"Default credential accepted on {base} via HTTP Basic Auth: "
                                f"{user}:{pwd or '(blank)'}"
                            )
                            break
                except urllib.error.HTTPError as e:
                    if e.code == 200:
                        issues.append(
                            f"Default credential accepted: {user}:{pwd or '(blank)'}"
                        )
                        break
                except Exception:
                    pass

            # ── 2. Form-based sweep (username+password and password-only) ──────
            if not issues:
                # Detect whether the login page has a username field
                has_username_field = True
                try:
                    sess_probe = _req.Session()
                    sess_probe.verify = False
                    probe = sess_probe.get(base, timeout=4)
                    body_lc = probe.text.lower()
                    username_patterns = [
                        'type="text"', 'name="user', 'name="login',
                        'id="user', 'id="login', 'name="email',
                    ]
                    has_username_field = any(p in body_lc for p in username_patterns)
                except Exception:
                    pass

                if has_username_field:
                    creds_to_try = _FALLBACK_WEB_CREDS[:6]
                else:
                    # Password-only portal: only test password column
                    creds_to_try = [(None, pwd) for pwd in _FALLBACK_DEFAULT_PASSWORDS]

                for user, pwd in creds_to_try:
                    try:
                        sess = _req.Session()
                        sess.verify = False
                        if self._form_login(sess, base, user or None, pwd):
                            label = (
                                f"{user}:{pwd or '(blank)'}"
                                if user
                                else f"password={pwd!r}"
                            )
                            issues.append(
                                f"Default credential accepted on {base} via form login: "
                                f"{label}"
                            )
                            break
                    except Exception:
                        pass

        # Telnet — check for login prompt
        for tport in [p for p in ports if p in (23, 2323)]:
            banner = banners.get(tport, "")
            if any(kw in banner.lower() for kw in ["login:", "password:", "user:"]):
                issues.append(
                    f"Telnet on port {tport} presents login prompt — "
                    "default credential test required"
                )
                evidence.append(f"Telnet login prompt on port {tport}: {banner[:80]}")

        if not issues and (http_ports or any(p in ports for p in (23, 2323))):
            evidence.append("No default credentials accepted on tested interfaces ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.1-1",
            "title": "No Default Passwords on Management Interfaces",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Change all factory-default credentials before deployment",
                "Enforce unique per-device credentials at manufacturing",
                "Force credential change on first boot",
            ],
            "reference": "CCC SP-151-4 §5.1-1 | CCC SP-151-5 §2.8.2",
        }
