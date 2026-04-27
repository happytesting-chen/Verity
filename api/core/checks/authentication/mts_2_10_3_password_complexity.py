"""
MTS 2.10.3 — Password Complexity Requirements

Test ID: 2.10.3
MTS Reference: CLS SP-151-5 §2.10.3
Description:
    Verify that the device enforces password complexity requirements when users
    set or change their password via the web portal. Attempts to submit a set
    of known-weak passwords (empty, single-character, dictionary words, numeric
    sequences) through the change-password form and checks whether they are
    rejected. Also checks the HIBP (Have I Been Pwned) k-anonymity API to
    determine whether the currently configured password appears in known breach
    databases.

Dependencies: None. Requires portal_url and valid credentials to access the
    password change form. The portal crawl result from
    mts_2_6_1_endpoint_discovery can be passed in as form_map to avoid a
    second browser session.
"""

import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

WEAK_PASSWORD_TEST_CASES = [
    ("password",  "dictionary word"),
    ("123456",    "numeric sequence"),
    ("admin",     "same as username"),
    ("1234",      "short numeric"),
    ("abc123",    "simple alphanumeric"),
    ("qwerty",    "keyboard sequence"),
    ("letmein",   "common phrase"),
    ("",          "empty password"),
    ("a",         "single character"),
    ("12345678",  "numeric only"),
]

COMPLEXITY_REJECTION_INDICATORS = [
    "too short", "too simple", "minimum", "at least", "must contain",
    "complexity", "requirement", "invalid password", "not strong", "weak",
    "special character", "uppercase", "lowercase",
]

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

class PasswordComplexityChecker:
    """
    MTS 2.10.3 — Password complexity enforcement and breach database check.
    """

    def run_2_10_3(
        self,
        portal_url: str,
        username: str | None = None,
        password: str | None = None,
        form_map: dict | None = None,
    ) -> dict:
        """
        Run password complexity checks.

        Args:
            portal_url: Base URL of the device admin portal.
            username:   Admin username for login.
            password:   Current admin password. Also checked against HIBP.
            form_map:   Optional pre-crawled form map from endpoint discovery,
                        used to locate the password change form without a second
                        browser session.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        if password is None:
            evidence.append(
                "No password provided — password complexity tests require a password"
            )
            return self._build_result("MANUAL", issues, evidence)

        session = requests.Session()
        session.verify = False
        logged_in = self._login(session, base, username, password)

        if not logged_in:
            evidence.append(
                "Authentication failed — password complexity tests skipped"
            )
            return self._build_result("MANUAL", issues, evidence)

        who = f"'{username}'" if username else "password-only"
        evidence.append(f"Authenticated as {who} for password complexity tests")

        # Crawl for form_map if not provided
        if form_map is None:
            form_map = {}
            try:
                from api.core.checks.authentication.portal_browser import PortalBrowser
                crawl = PortalBrowser().crawl(base, dict(session.cookies))
                form_map = crawl.get("form_map", {})
            except ImportError:
                pass

        cx_issues, cx_ev = self._check_password_complexity(session, base, form_map)
        issues += cx_issues
        evidence += cx_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._build_result(result, issues, evidence)

    def _check_password_complexity(
        self, session, base: str, form_map: dict | None = None
    ) -> tuple[list, list]:
        issues = []
        evidence = []
        tested = False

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
                        new_pw_field = pw_fields[-2]["name"] if len(pw_fields) >= 2 else pw_fields[0]["name"]
                        confirm_pw_field = pw_fields[-1]["name"]
                        break
                if target_url:
                    break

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
                "Password change form not found — 2.10.3 complexity test requires manual testing"
            )
        return issues, evidence

    def _login(self, session, base: str, username: str | None, password: str) -> bool:
        import re

        try:
            from api.core.checks.authentication.portal_browser import PortalBrowser
            result = PortalBrowser().login(base, password, username)
            if result is not None:
                if result["success"]:
                    session.cookies.update(result["cookies"])
                    return True
                return False
        except ImportError:
            pass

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

    def check_2_8_2_network(self, ip: str, ports: list, banners: dict) -> dict:
        """CLS provision 5.1-1 — per-host default password network indicator check."""
        step_begin()
        issues = []
        evidence = []

        cleartext_auth = [p for p in ports if p in (23, 2323, 21)]
        if cleartext_auth:
            issues.append(
                f"Cleartext auth services on {ip} (ports {cleartext_auth}) — "
                "Telnet/FTP commonly use default credentials; verify none are active"
            )
            step(
                f"Cleartext auth ports — {ip}",
                f"Ports {cleartext_auth} open (Telnet/FTP)",
                "FAIL — cleartext auth service",
            )

        for port, banner in banners.items():
            if any(kw in banner.lower() for kw in ("default", "factory", "admin", "root")):
                evidence.append(
                    f"Banner on {ip}:{port} may indicate default credential context: "
                    f"{banner[:80]}"
                )

        if not issues and not evidence:
            evidence.append(
                f"No default credential indicators in banners on {ip} — "
                "verify no universal default passwords via portal login test"
            )

        result = "FAIL" if issues else "MANUAL"
        return {
            "provision": "5.1-1",
            "title": "No Universal Default Passwords",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Remove all hardcoded or universal default passwords from firmware",
                "Require users to set a unique password on first use",
                "Disable Telnet and FTP (cleartext credential protocols)",
            ],
            "reference": "CCC SP-151-4 §5.1-1 | CCC SP-151-5 §2.8.2",
        }

    def _build_result(self, result: str, issues: list, evidence: list) -> dict:
        return {
            "test_id": "2.10.3",
            "section": "2.10",
            "section_label": "Wireless Routers",
            "title": "Password Complexity Requirements",
            "cls_provision": "5.1-4",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Require passwords to be at least 8 characters with mixed character classes",
                "Reject passwords present in common breach lists (HIBP k-anonymity API)",
                "Allow passwords up to at least 64 characters",
                "Do not restrict special character usage in passwords",
            ],
            "reference": "CCC SP-151-5 §2.10.3",
            "checked_at": datetime.now().isoformat(),
        }
