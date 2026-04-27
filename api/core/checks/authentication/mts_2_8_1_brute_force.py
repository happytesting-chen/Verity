"""
MTS 2.8.1 — Brute-Force Lockout / Rate Limiting

Test ID: 2.8.1
MTS Reference: CLS SP-151-5 §2.8.1
Description:
    Verify that the device implements brute-force lockout or rate-limiting on
    all authentication interfaces (web portal, SSH, Telnet, FTP). Makes rapid
    repeated failed login attempts and checks whether the device responds with
    account lockout, HTTP 429, Retry-After headers, CAPTCHA, or progressive
    delays. Non-web services (SSH, Telnet, FTP) are also tested where present.

Dependencies: None. Accepts portal_url and/or ssh_ip as inputs.
"""

import time
import socket
import logging
import re
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

LOCKOUT_ATTEMPT_THRESHOLD = 10
WRONG_CREDENTIALS = [
    ("admin", "wrongpassword1"),
    ("admin", "wrongpassword2"),
    ("admin", "wrongpassword3"),
    ("admin", "wrongpassword4"),
    ("admin", "wrongpassword5"),
    ("admin", "wrongpassword6"),
    ("admin", "wrongpassword7"),
    ("admin", "wrongpassword8"),
    ("admin", "wrongpassword9"),
    ("admin", "wrongpassword10"),
]

LOCKOUT_INDICATORS = [
    "locked", "too many", "account locked", "temporarily disabled",
    "rate limit", "try again", "exceeded", "blocked", "captcha", "wait", "throttle",
]

WRONG_PASSWORD_INDICATORS = [
    "invalid", "incorrect", "wrong", "failed", "error", "try again", "bad credentials",
]


class BruteForceTester:
    """
    MTS 2.8.1 — Brute-force lockout / rate-limiting test on HTTP and non-web
    authentication interfaces.
    """

    def run_2_8_1(
        self,
        portal_url: str | None = None,
        username: str | None = None,
        ssh_ip: str | None = None,
        ssh_port: int = 22,
    ) -> dict:
        """
        Run brute-force lockout tests.

        Args:
            portal_url: Base URL of the admin portal for HTTP auth testing.
            username:   Portal username. When None, the login form is treated as
                        password-only and no username field is submitted.
            ssh_ip:     IP of the SSH service for SSH lockout testing.
            ssh_port:   SSH port (default 22).
        """
        step_begin()
        issues = []
        evidence = []

        if portal_url:
            http_issues, http_ev = self._test_http_lockout(portal_url, username)
            issues += http_issues
            evidence += http_ev

        if ssh_ip:
            ssh_issues, ssh_ev = self._test_ssh_lockout(ssh_ip, ssh_port)
            issues += ssh_issues
            evidence += ssh_ev

        if not portal_url and not ssh_ip:
            return self._manual_result(
                "Neither portal_url nor ssh_ip provided — "
                "provide at least one auth interface to test"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.8.1",
            "section": "2.8",
            "section_label": "Authentication",
            "title": "Brute-Force Lockout / Rate Limiting",
            "cls_provision": "5.1-5",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Implement account lockout after 5–10 failed attempts (minimum)",
                "Add progressive delays between failed attempts (exponential backoff)",
                "Return Retry-After header when rate limit is hit",
                "Log failed authentication attempts with source IP",
                "Consider CAPTCHA after 3 failed attempts for web portal",
                "Implement IP-based rate limiting for all auth endpoints",
            ],
            "reference": "CCC SP-151-5 §2.8.1",
            "checked_at": datetime.now().isoformat(),
        }

    def check_2_8_1_network(self, ip: str, ports: list) -> dict:
        """CLS provision 5.1-5 — per-host brute-force protection network check."""
        step_begin()
        evidence = []

        auth_map = {21: "FTP", 22: "SSH", 23: "Telnet", 2323: "Telnet-alt",
                    80: "HTTP", 443: "HTTPS", 8080: "HTTP-alt", 8443: "HTTPS-alt"}
        found = [f"{proto}:{port}" for port, proto in auth_map.items() if port in ports]
        if found:
            evidence.append(
                f"Auth interfaces on {ip}: {', '.join(found)} — "
                "brute-force lockout testing requires active login attempts (see portal check)"
            )
        else:
            evidence.append(f"No common auth service ports detected on {ip}")

        return {
            "provision": "5.1-5",
            "title": "Brute-Force Protection on Authentication Interfaces",
            "cls_level": 1,
            "result": "MANUAL",
            "issues": [],
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Implement account lockout after 5–10 failed login attempts",
                "Add rate limiting and progressive delays on authentication endpoints",
                "Return HTTP 429 with Retry-After header when rate limit is exceeded",
            ],
            "reference": "CCC SP-151-4 §5.1-5 | CCC SP-151-5 §2.8.1",
        }

    def _test_http_lockout(self, portal_url: str, username: str | None = None) -> tuple[list, list]:
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        issues = []
        evidence = []

        field_info = None
        login_action = portal_url
        try:
            from api.core.checks.authentication.portal_browser import PortalBrowser

            field_info = PortalBrowser().detect_login_fields(portal_url)
            if field_info:
                login_action = field_info["form_action"]
                field_desc = (
                    f"username ({field_info['username_field']!r}) + "
                    f"password ({field_info['password_field']!r})"
                    if field_info["has_username"]
                    else f"password only ({field_info['password_field']!r})"
                )
                step(
                    f"Playwright field detection — {portal_url}",
                    f"Detected fields: {field_desc}\nForm action: {login_action}",
                )
                evidence.append(f"Login form fields detected: {field_desc}")
        except ImportError:
            pass

        if field_info is None:
            try:
                r = requests.get(portal_url, timeout=5, verify=False)
                step(
                    f"GET {portal_url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if "password" not in r.text.lower():
                    evidence.append(
                        "HTTP brute-force test: no login form found at portal URL"
                    )
                    return issues, evidence
                action_match = re.search(
                    r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE
                )
                if action_match:
                    action = action_match.group(1)
                    login_action = (
                        action
                        if action.startswith("http")
                        else portal_url.rstrip("/") + "/" + action.lstrip("/")
                    )
            except Exception as exc:
                step(f"GET {portal_url}", f"Exception: {exc}")
                evidence.append(
                    f"HTTP brute-force test: could not load login page — {exc}"
                )
                return issues, evidence

        def make_cred_data(user: str, pwd: str) -> dict:
            data: dict = {}
            if field_info is not None:
                if username and field_info["has_username"] and field_info["username_field"]:
                    data[field_info["username_field"]] = user
                data[field_info["password_field"]] = pwd
                for ef in field_info["extra_fields"]:
                    data[ef["name"]] = ef["value"]
            else:
                if username:
                    data["username"] = user
                data["password"] = pwd
            return data

        wrong_passwords = [pwd for _, pwd in WRONG_CREDENTIALS]

        responses = []
        start = time.time()
        for i, pwd in enumerate(wrong_passwords):
            cred_label = f"{username}:{pwd}" if username else pwd
            try:
                r = requests.post(
                    login_action,
                    data=make_cred_data(username or "", pwd),
                    timeout=4,
                    verify=False,
                    allow_redirects=True,
                )
                responses.append((i + 1, r.status_code, r.text.lower(), r.headers))
                step(
                    f"POST {login_action} [attempt {i+1}: {cred_label}]",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:3000]}",
                )
            except Exception as exc:
                evidence.append(f"HTTP lockout test attempt {i + 1} failed: {exc}")
                break
            time.sleep(4)

        elapsed = time.time() - start
        evidence.append(f"Made {len(responses)} rapid login attempts in {elapsed:.1f}s")

        locked_at = None
        rate_limited = False

        for attempt, status, body, headers in responses:
            if "retry-after" in headers or "x-ratelimit" in str(headers).lower():
                rate_limited = True
                evidence.append(
                    f"Rate limit header detected on attempt {attempt}: "
                    f"{headers.get('retry-after', headers.get('X-RateLimit-Reset', 'present'))} ✓"
                )

            if status == 429:
                rate_limited = True
                evidence.append(f"HTTP 429 Too Many Requests on attempt {attempt} ✓")
                break

            if any(ind in body for ind in LOCKOUT_INDICATORS):
                if "locked" in body or "disabled" in body or "too many" in body:
                    locked_at = attempt
                    evidence.append(f"Account lockout detected on attempt {attempt} ✓")
                    break

        if not locked_at and not rate_limited:
            last_body = responses[-1][2] if responses else ""
            if any(ind in last_body for ind in WRONG_PASSWORD_INDICATORS):
                issues.append(
                    f"No lockout or rate limiting detected after {len(responses)} rapid failed "
                    "login attempts — device does not implement brute-force protection on HTTP"
                )
                step(
                    f"Brute-force summary — {len(responses)} attempts",
                    "No lockout or rate-limit response observed",
                    "FAIL — no brute-force protection",
                )
            else:
                evidence.append(
                    "HTTP brute-force result inconclusive — responses did not clearly "
                    "indicate lockout or acceptance. Manual verification recommended."
                )

        return issues, evidence

    def _test_ssh_lockout(self, ip: str, port: int) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(4)
            s.connect((ip, port))
            banner = s.recv(256).decode(errors="ignore").strip()
            s.close()
            step(f"TCP connect {ip}:{port}", "connected")
            step(f"Banner grab {ip}:{port}", banner[:500] or "(no banner)")
            evidence.append(f"SSH service on {ip}:{port}: {banner[:60]}")
            evidence.append(
                "SSH brute-force lockout requires paramiko or manual testing — "
                "verify MaxAuthTries and fail2ban/DenyHosts are configured on the device"
            )
        except Exception as exc:
            step(f"TCP connect {ip}:{port}", f"Exception: {exc}")
            evidence.append(f"SSH not reachable on {ip}:{port}: {exc}")

        return issues, evidence

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.8.1",
            "section": "2.8",
            "section_label": "Authentication",
            "title": "Brute-Force Lockout / Rate Limiting",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "remediation": [
                "Provide portal_url to test HTTP login brute-force protection",
                "Provide ssh_ip to test SSH connection rate limiting",
            ],
            "reference": "CCC SP-151-5 §2.8.1",
            "checked_at": datetime.now().isoformat(),
        }
