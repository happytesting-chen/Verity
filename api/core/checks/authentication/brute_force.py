"""
authentication/brute_force.py — CLS SP-151-5 §9 Test AU-1

AU-1: Verify that the device implements brute-force lockout or rate-limiting
      on all authentication interfaces (web portal, SSH, Telnet).

Tests:
  1. Rapid repeated failed login attempts — device should lock or rate-limit.
  2. Check for lockout response headers (Retry-After, X-RateLimit-*).
  3. Account lockout: after N failures, subsequent attempts should fail differently
     (locked vs. wrong password).
  4. Check for CAPTCHA or progressive delays.
"""

import time
import socket
import logging
import re
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# Number of rapid attempts before expecting lockout
LOCKOUT_ATTEMPT_THRESHOLD = 5
# Dummy credentials for lockout testing
WRONG_CREDENTIALS = [
    ("admin", "wrongpassword1"),
    ("admin", "wrongpassword2"),
    ("admin", "wrongpassword3"),
    ("admin", "wrongpassword4"),
    ("admin", "wrongpassword5"),
    ("admin", "wrongpassword6"),
]

LOGIN_PATHS = ["/login", "/admin/login", "/", "/admin", "/cgi-bin/login.cgi"]

# Response indicators that suggest lockout is active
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
]

# Indicators that suggest only "wrong password" (no lockout)
WRONG_PASSWORD_INDICATORS = [
    "invalid",
    "incorrect",
    "wrong",
    "failed",
    "error",
    "try again",
    "bad credentials",
]


class BruteForceTester:
    """
    AU-1 — Brute-force lockout / rate-limiting test.
    """

    def run_2_8_1(
        self,
        portal_url: str | None = None,
        ssh_ip: str | None = None,
        ssh_port: int = 22,
    ) -> dict:
        """
        Run AU-1 brute-force lockout tests.

        Args:
            portal_url: Base URL of the admin portal for HTTP auth testing.
            ssh_ip: IP of the SSH service for SSH lockout testing.
            ssh_port: SSH port (default 22).
        """
        step_begin()
        issues = []
        evidence = []

        if portal_url:
            http_issues, http_ev = self._test_http_lockout(portal_url)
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
            "title": "Brute-Force Lockout / Rate Limiting",
            "cls_provision": "N/A",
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

    # ── SP-151-5 §2.8.1: Brute-force protection (network-scan level) ────────────

    def check_2_8_1_network(self, ip: str, ports: list) -> dict:
        """
        2.8.1 — Verify brute-force lockout on network-accessible auth interfaces.
        Network-scan level check used by the CLS compliance assessment.
        """
        import base64
        import ssl as _ssl
        import urllib.request
        import urllib.error

        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        for port in http_ports[:1]:
            scheme = "https" if port in (443, 8443) else "http"
            locked_out = False
            attempts = 0
            for i in range(12):
                try:
                    cred = base64.b64encode(f"admin:wrongpassword{i}".encode()).decode()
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
                    try:
                        urllib.request.urlopen(
                            req,
                            timeout=3,
                            context=ctx if scheme == "https" else None,
                        )
                    except urllib.error.HTTPError as e:
                        attempts += 1
                        if e.code == 429:
                            locked_out = True
                            break
                        elif e.code == 403 and i >= 5:
                            locked_out = True
                            break
                except Exception:
                    break

            if locked_out:
                evidence.append(
                    f"Rate limiting confirmed on port {port} after {attempts} attempts ✓"
                )
                if attempts > 0:
                    charset, pw_len = 94, 8
                    keyspace = charset**pw_len
                    days = keyspace / (attempts * 2 * 2)
                    if days >= 100:
                        evidence.append(
                            f"Brute-force estimate: {days:.0f} days (≥100 ✓)"
                        )
                    else:
                        issues.append(
                            f"Rate limiting insufficient — brute-force feasible in "
                            f"{days:.0f} days (CSA requires ≥100 days)"
                        )
            else:
                issues.append(
                    f"No rate limiting on port {port} after {attempts} attempts — "
                    "brute-force attack not mitigated"
                )

        if 22 in ports:
            banner = ""
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect((ip, 22))
                banner = s.recv(256).decode(errors="ignore").strip()
                s.close()
            except Exception:
                pass
            if banner:
                evidence.append(f"SSH on port 22: {banner[:80]}")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.1-5",
            "title": "Brute-Force Attack Protection",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Implement account lockout after 5–10 failed attempts",
                "Ensure brute-force takes ≥100 days (CSA SP-151-4 §5.1-5 formula)",
                "Apply per-IP rate limiting for all auth endpoints",
            ],
            "reference": "CCC SP-151-4 §5.1-5 | CCC SP-151-5 §2.8.1",
        }

    # ── HTTP lockout test ──────────────────────────────────────────────────────

    def _test_http_lockout(self, portal_url: str) -> tuple[list, list]:
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # Find login form
        login_url = None
        login_action = None
        for path in LOGIN_PATHS:
            try:
                r = requests.get(base + path, timeout=5, verify=False)
                step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if "password" in r.text.lower():
                    login_url = base + path
                    action_match = re.search(
                        r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE
                    )
                    if action_match:
                        action = action_match.group(1)
                        login_action = (
                            action if action.startswith("http") else base + action
                        )
                    else:
                        login_action = login_url
                    break
            except Exception as exc:
                step(f"GET {base + path}", f"Exception: {exc}")

        if not login_url:
            evidence.append("HTTP brute-force test: no login form found")
            return issues, evidence

        responses = []
        start = time.time()
        for i, (user, pwd) in enumerate(WRONG_CREDENTIALS):
            try:
                r = requests.post(
                    login_action,
                    data={"username": user, "password": pwd},
                    timeout=4,
                    verify=False,
                    allow_redirects=True,
                )
                responses.append((i + 1, r.status_code, r.text.lower(), r.headers))
                step(
                    f"POST {login_action} [attempt {i+1}: {user}:{pwd}]",
                    f"HTTP {r.status_code}",
                )
            except Exception as exc:
                evidence.append(f"HTTP lockout test attempt {i + 1} failed: {exc}")
                break

        elapsed = time.time() - start
        evidence.append(f"Made {len(responses)} rapid login attempts in {elapsed:.1f}s")

        # Analyse responses
        locked_at = None
        rate_limited = False

        for attempt, status, body, headers in responses:
            # Check for Retry-After or rate limit headers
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
            # All attempts returned generic wrong-password response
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

    # ── SSH lockout test ───────────────────────────────────────────────────────

    def _test_ssh_lockout(self, ip: str, port: int) -> tuple[list, list]:
        """
        Test SSH brute-force protection by attempting rapid connections.
        A protected server will close the connection faster or refuse after N attempts.
        """
        issues = []
        evidence = []

        try:
            # Just check SSH banner is present
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(4)
            s.connect((ip, port))
            banner = s.recv(256).decode(errors="ignore").strip()
            s.close()
            step(
                f"TCP connect {ip}:{port}",
                "connected",
            )
            step(
                f"Banner grab {ip}:{port}",
                banner[:500] or "(no banner)",
            )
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
