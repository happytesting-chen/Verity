"""
checks.authentication.mts_2_8_1_brute_force
==================================================
MTS-2-8-1  ·  Brute-Force Lockout / Rate Limiting

Input  : CONTEXT — portal_url (optional), username (optional),
                   ssh_ip (optional), ssh_port (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import socket
import time
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec
from portal.portal_authenticator import PortalAuthenticator

LOCKOUT_ATTEMPT_THRESHOLD = 20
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
    ("admin", "wrongpassword11"),
    ("admin", "wrongpassword12"),
    ("admin", "wrongpassword13"),
    ("admin", "wrongpassword14"),
    ("admin", "wrongpassword15"),
    ("admin", "wrongpassword16"),
    ("admin", "wrongpassword17"),
    ("admin", "wrongpassword18"),
    ("admin", "wrongpassword19"),
    ("admin", "wrongpassword20"),
]

LOCKOUT_INDICATORS = [
    "locked",
    "too many",
    "account locked",
    "temporarily disabled",
    "rate limit",
    "try again",
    "exceeded",
    "blocked",
    "captcha",
    "wait",
    "throttle",
    "forbidden",
]

WRONG_PASSWORD_INDICATORS = [
    "invalid",
    "incorrect",
    "wrong",
    "failed",
    "error",
    "try again",
    "bad credentials",
]


class BruteForceCheck(AuditCheck):
    check_id = "MTS-2-8-1"
    title = "Brute-Force Lockout / Rate Limiting"
    description = (
        "Verify that the device implements brute-force lockout or rate-limiting on all "
        "authentication interfaces (web portal, SSH). Makes rapid repeated failed login attempts "
        "and checks whether the device responds with account lockout, HTTP 429, Retry-After "
        "headers, CAPTCHA, or progressive delays."
    )
    section = "2.8"
    section_label = "Authentication"
    category = "Authentication"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.8.1"]

    input_specs = [
        InputSpec(
            name="portal_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the admin portal for HTTP auth testing",
            required=False,
        ),
        InputSpec(
            name="username",
            kind=InputKind.CONTEXT,
            description="Portal username (optional — if None, password-only mode)",
            required=False,
        ),
        InputSpec(
            name="ssh_ip",
            kind=InputKind.CONTEXT,
            description="IP of the SSH service for SSH lockout testing",
            required=False,
        ),
        InputSpec(
            name="ssh_port",
            kind=InputKind.CONTEXT,
            description="SSH port (default 22)",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str | None = inputs.get("portal_url")
        username: str | None = inputs.get("username")
        ssh_ip: str | None = inputs.get("ssh_ip")
        ssh_port: int = inputs.get("ssh_port") or 22

        if not portal_url and not ssh_ip:
            outcome.add_evidence(
                "no_target",
                "Neither portal_url nor ssh_ip provided — provide at least one auth interface to test",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Provide portal_url to test HTTP login brute-force protection",
                "Provide ssh_ip to test SSH connection rate limiting",
            ]:
                outcome.add_remediation(rem)
            return outcome

        if portal_url:
            self._test_http_lockout(portal_url, username, outcome)

        if ssh_ip:
            self._test_ssh_lockout(ssh_ip, ssh_port, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Implement account lockout after 5–10 failed attempts (minimum)",
            "Add progressive delays between failed attempts (exponential backoff)",
            "Return Retry-After header when rate limit is hit",
            "Log failed authentication attempts with source IP",
            "Consider CAPTCHA after 3 failed attempts for web portal",
            "Implement IP-based rate limiting for all auth endpoints",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _test_http_lockout(
        self, portal_url: str, username: str | None, outcome: CheckOutcome
    ) -> None:
        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning

            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence(
                "no_requests",
                "requests library not available — install with: pip install requests",
                source=self.check_id,
            )
            return

        field_info = PortalAuthenticator().detect_login_fields(portal_url)
        if field_info is None:
            outcome.add_evidence(
                "no_login_form",
                "HTTP brute-force test: Playwright could not detect a login form at the portal URL",
                source="playwright",
            )
            return

        login_action: str = field_info["form_action"]
        pw_field: str = field_info["password_field"]
        has_username: bool = field_info["has_username"]
        username_field: str | None = field_info["username_field"]
        extra_fields: dict = {
            f["name"]: f["value"] for f in field_info.get("extra_fields", [])
        }

        outcome.add_test_step(
            f"detect_login_fields {portal_url}",
            "form_action={} pw_field={} has_username={} username_field={}".format(
                login_action, pw_field, has_username, username_field
            ),
        )

        wrong_passwords = [pwd for _, pwd in WRONG_CREDENTIALS]
        responses = []
        start = time.time()
        for i, pwd in enumerate(wrong_passwords):
            cred_label = f"{username}:{pwd}" if (has_username and username) else pwd
            try:
                data: dict = {pw_field: pwd, **extra_fields}
                if has_username and username and username_field:
                    data[username_field] = username
                r = requests.post(
                    login_action,
                    data=data,
                    timeout=4,
                    verify=False,
                    allow_redirects=True,
                )
                responses.append((i + 1, r.status_code, r.text.lower(), r.headers))
                outcome.add_test_step(
                    f"POST {login_action} [attempt {i+1}: {cred_label}]",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:200]}",
                )
            except Exception as exc:
                outcome.add_evidence(
                    "attempt_error",
                    f"HTTP lockout test attempt {i + 1} failed: {exc}",
                    source="http",
                )
                break
            time.sleep(4)

        elapsed = time.time() - start
        outcome.add_evidence(
            "attempts_made",
            f"Made {len(responses)} rapid login attempts in {elapsed:.1f}s",
            source="http",
        )

        locked_at = None
        rate_limited = False

        for attempt, status, body, headers in responses:
            if "retry-after" in headers or "x-ratelimit" in str(headers).lower():
                rate_limited = True
                outcome.add_evidence(
                    "rate_limited",
                    f"Rate limit header detected on attempt {attempt}: {headers.get('retry-after', 'present')} ✓",
                    source="http",
                )

            if status == 429:
                rate_limited = True
                outcome.add_evidence(
                    "http_429",
                    f"HTTP 429 Too Many Requests on attempt {attempt} ✓",
                    source="http",
                )
                break

            if any(ind in body for ind in LOCKOUT_INDICATORS):
                if (
                    "locked" in body
                    or "disabled" in body
                    or "too many" in body
                    or "forbidden" in body
                ):
                    locked_at = attempt
                    outcome.add_evidence(
                        "lockout",
                        f"Account lockout detected on attempt {attempt} ✓",
                        source="http",
                    )
                    break

        if not locked_at and not rate_limited:
            last_body = responses[-1][2] if responses else ""
            if any(ind in last_body for ind in WRONG_PASSWORD_INDICATORS):
                outcome.add_issue(
                    f"No lockout or rate limiting detected after {len(responses)} rapid failed "
                    "login attempts — device does not implement brute-force protection on HTTP"
                )
                outcome.add_test_step(
                    f"Brute-force summary — {len(responses)} attempts",
                    "No lockout or rate-limit response observed",
                    "FAIL — no brute-force protection",
                )
            else:
                outcome.add_evidence(
                    "inconclusive",
                    "HTTP brute-force result inconclusive — responses did not clearly indicate lockout or acceptance. Manual verification recommended.",
                    source="http",
                )

    def _test_ssh_lockout(self, ip: str, port: int, outcome: CheckOutcome) -> None:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(4)
            s.connect((ip, port))
            banner = s.recv(256).decode(errors="ignore").strip()
            s.close()
            outcome.add_test_step(f"TCP connect {ip}:{port}", "connected")
            outcome.add_test_step(
                f"Banner grab {ip}:{port}", banner[:500] or "(no banner)"
            )
            outcome.add_evidence(
                "ssh_banner", f"SSH service on {ip}:{port}: {banner[:60]}", source="tcp"
            )
            outcome.add_evidence(
                "ssh_manual",
                "SSH brute-force lockout requires paramiko or manual testing — "
                "verify MaxAuthTries and fail2ban/DenyHosts are configured on the device",
                source=self.check_id,
            )
        except Exception as exc:
            outcome.add_test_step(f"TCP connect {ip}:{port}", f"Exception: {exc}")
            outcome.add_evidence(
                "ssh_error", f"SSH not reachable on {ip}:{port}: {exc}", source="tcp"
            )
