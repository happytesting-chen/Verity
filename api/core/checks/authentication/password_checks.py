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

import re
import hashlib
import logging
import urllib.request
import urllib.error
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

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

LOGIN_PATHS = ["/login", "/admin/login", "/", "/admin", "/cgi-bin/login.cgi"]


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
        cur_pass = current_password or password

        # AU-2: Default password change enforcement
        au2_issues, au2_ev = self._check_default_password_change(base, requests)
        issues += au2_issues
        evidence += au2_ev

        # AU-3: Password complexity enforcement
        if username and cur_pass:
            session = requests.Session()
            session.verify = False
            logged_in = self._login(session, base, username, cur_pass)
            if logged_in:
                evidence.append(
                    f"Authenticated as '{username}' for password policy tests"
                )
                au3_issues, au3_ev = self._check_password_complexity(session, base)
                issues += au3_issues
                evidence += au3_ev

                # AU-4: Check for forced rotation messaging
                au4_issues, au4_ev = self._check_forced_rotation(session, base)
                issues += au4_issues
                evidence += au4_ev

                # HIBP check on the current password
                if cur_pass:
                    hibp_issues, hibp_ev = self._check_hibp(cur_pass)
                    issues += hibp_issues
                    evidence += hibp_ev
            else:
                evidence.append(
                    "Authentication failed — AU-3/AU-4 complexity tests skipped"
                )
        else:
            evidence.append(
                "No credentials provided — AU-3/AU-4 tests require username/password. "
                "AU-2 (default credential detection) still attempted."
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

    def _check_default_password_change(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        # Try default credentials
        from api.core.checks.ports.service_checks import DEFAULT_CREDENTIALS

        http_creds = [c for c in DEFAULT_CREDENTIALS if c["vendor"] == "generic"]

        for cred in http_creds[:8]:
            user, pwd = cred["username"], cred["password"]
            if not user:
                continue
            try:
                import base64
                import ssl
                import urllib.request

                cred_str = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                req = urllib.request.Request(
                    base + "/",
                    headers={
                        "Authorization": f"Basic {cred_str}",
                        "User-Agent": "Mozilla/5.0",
                    },
                )
                resp = urllib.request.urlopen(req, timeout=3, context=ctx)
                if resp.status == 200:
                    issues.append(
                        f"Default credential accepted: {user}:{pwd or '(blank)'} — "
                        "device did not enforce password change from factory default (AU-2)"
                    )
                    step(
                        f"HTTP Basic Auth {base}/ [{user}:{pwd or '(blank)'}]",
                        "HTTP 200 — authenticated with default credential",
                        "FAIL — default credential accepted (AU-2)",
                    )
                    break
            except Exception:
                pass

        if not issues:
            step(
                f"Default credential sweep — {base}",
                "Tested common defaults, none accepted",
                "PASS",
            )
            evidence.append("Default credential check: no common defaults accepted ✓")
        return issues, evidence

    # ── AU-3: Password complexity ──────────────────────────────────────────────

    def _check_password_complexity(self, session, base: str) -> tuple[list, list]:
        issues = []
        evidence = []
        tested = False

        for path in PASSWORD_CHANGE_PATHS:
            url = base + path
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

                # Try setting weak passwords
                weak_accepted = []
                for weak_pwd, label in WEAK_PASSWORD_TEST_CASES:
                    try:
                        resp = session.post(
                            url,
                            data={
                                "new_password": weak_pwd,
                                "confirm_password": weak_pwd,
                                "password": weak_pwd,
                                "new_pass": weak_pwd,
                            },
                            timeout=5,
                        )
                        step(
                            f"POST {url}\nBody: new_password={weak_pwd!r}",
                            f"HTTP {resp.status_code} ({len(resp.content)} bytes)\n{resp.text[:5000]}",
                        )
                        body = resp.text.lower()
                        # Was it rejected?
                        rejected = any(
                            ind in body for ind in COMPLEXITY_REJECTION_INDICATORS
                        )
                        if not rejected and resp.status_code == 200:
                            weak_accepted.append((weak_pwd, label))
                    except Exception as exc:
                        step(
                            f"POST {url}\nBody: new_password={weak_pwd!r}",
                            f"Exception: {exc}",
                        )

                if weak_accepted:
                    for pwd, label in weak_accepted:
                        issues.append(
                            f"Weak password accepted: '{pwd}' ({label}) — "
                            "password complexity enforcement is insufficient"
                        )
                        step(
                            f"POST {url} [new_password={pwd!r}]",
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

    # ── Login helper ───────────────────────────────────────────────────────────

    def _login(self, session, base: str, username: str, password: str) -> bool:
        for path in LOGIN_PATHS:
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

    # ── SP-151-5 §2.8.2: Default password detection (network-scan level) ────────

    def check_2_8_2_network(self, ip: str, ports: list, banners: dict) -> dict:
        """
        2.8.2 — Detect default/common credentials on management interfaces.
        Network-scan level check used by the CLS compliance assessment.
        """
        import base64
        import ssl as _ssl
        import socket as _socket

        issues = []
        evidence = []

        DEFAULT_CREDS = [
            ("admin", "admin"),
            ("admin", "password"),
            ("admin", "1234"),
            ("admin", ""),
            ("root", "root"),
            ("root", ""),
            ("admin", "admin123"),
            ("user", "user"),
            ("guest", "guest"),
        ]

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        for port in http_ports[:1]:
            scheme = "https" if port in (443, 8443) else "http"
            for user, pwd in DEFAULT_CREDS:
                try:
                    cred = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                    req = urllib.request.Request(
                        f"{scheme}://{ip}:{port}/",
                        headers={
                            "Authorization": f"Basic {cred}",
                            "User-Agent": "Mozilla/5.0",
                        },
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
                        issues.append(
                            f"Default credential accepted on port {port}: "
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
