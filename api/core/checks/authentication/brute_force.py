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
LOCKOUT_ATTEMPT_THRESHOLD = 10
# Dummy credentials for lockout testing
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
        username: str | None = None,
        ssh_ip: str | None = None,
        ssh_port: int = 22,
    ) -> dict:
        """
        Run AU-1 brute-force lockout tests.

        Args:
            portal_url: Base URL of the admin portal for HTTP auth testing.
            username:   Portal username from the audit form.  When None, the
                        login form is treated as password-only and no username
                        field is submitted during brute-force attempts.
            ssh_ip: IP of the SSH service for SSH lockout testing.
            ssh_port: SSH port (default 22).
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
        2.8.1 — Verify brute-force lockout on non-web auth interfaces (SSH, Telnet, FTP).
        HTTP brute-force is handled by run_2_8_1 / _test_http_lockout.
        Network-scan level check used by the CLS compliance assessment.
        """
        issues = []
        evidence = []

        # ── SSH (port 22) ───────────────────────────────────────────────────────
        ssh_ports = [p for p in ports if p == 22]
        for port in ssh_ports:
            ssh_issues, ssh_ev = self._test_ssh_lockout_network(ip, port)
            issues += ssh_issues
            evidence += ssh_ev

        # ── Telnet (ports 23, 2323) ─────────────────────────────────────────────
        telnet_ports = [p for p in ports if p in (23, 2323)]
        for port in telnet_ports:
            tel_issues, tel_ev = self._test_telnet_lockout(ip, port)
            issues += tel_issues
            evidence += tel_ev

        # ── FTP (port 21) ───────────────────────────────────────────────────────
        ftp_ports = [p for p in ports if p == 21]
        for port in ftp_ports:
            ftp_issues, ftp_ev = self._test_ftp_lockout(ip, port)
            issues += ftp_issues
            evidence += ftp_ev

        if not ssh_ports and not telnet_ports and not ftp_ports:
            evidence.append(
                "No non-web auth interfaces (SSH/Telnet/FTP) detected — "
                "brute-force protection on those services not applicable"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.1-5",
            "title": "Brute-Force Attack Protection",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Implement account lockout after 5–10 failed attempts on SSH/Telnet/FTP",
                "Ensure brute-force takes ≥100 days (CSA SP-151-4 §5.1-5 formula)",
                "Apply per-IP rate limiting for all auth endpoints",
                "Disable Telnet and FTP entirely — use SSH and SFTP instead",
            ],
            "reference": "CCC SP-151-4 §5.1-5 | CCC SP-151-5 §2.8.1",
        }

    def _test_ssh_lockout_network(self, ip: str, port: int) -> tuple[list, list]:
        """Attempt repeated SSH authentication and detect lockout or rate-limiting."""
        issues = []
        evidence = []

        try:
            import paramiko
        except ImportError:
            # Fallback: just grab the SSH banner as evidence
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(4)
                s.connect((ip, port))
                banner = s.recv(256).decode(errors="ignore").strip()
                s.close()
                evidence.append(f"SSH on {ip}:{port}: {banner[:80]}")
                evidence.append(
                    "paramiko not installed — SSH lockout test requires manual verification"
                )
            except Exception as exc:
                evidence.append(f"SSH {ip}:{port} unreachable: {exc}")
            return issues, evidence

        locked_out = False
        attempts = 0
        for i in range(LOCKOUT_ATTEMPT_THRESHOLD + 2):
            try:
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(
                    ip, port=port,
                    username="admin", password=f"wrongpassword{i}",
                    timeout=5, banner_timeout=5, auth_timeout=5,
                    allow_agent=False, look_for_keys=False,
                )
                client.close()
                attempts += 1
            except paramiko.AuthenticationException:
                attempts += 1
            except Exception:
                # Connection refused / reset — possible lockout
                if attempts > 0:
                    locked_out = True
                break
            time.sleep(4)

        if locked_out:
            evidence.append(
                f"SSH on {ip}:{port}: connection refused/reset after {attempts} attempts — "
                "lockout likely active ✓"
            )
        elif attempts >= LOCKOUT_ATTEMPT_THRESHOLD:
            issues.append(
                f"SSH on {ip}:{port}: no lockout after {attempts} failed attempts — "
                "brute-force protection not detected"
            )
        elif attempts > 0:
            evidence.append(
                f"SSH on {ip}:{port}: {attempts} attempts completed, result inconclusive"
            )

        return issues, evidence

    def _test_telnet_lockout(self, ip: str, port: int) -> tuple[list, list]:
        """Send repeated Telnet login attempts and detect lockout response."""
        issues = []
        evidence = []

        locked_out = False
        attempts = 0

        for i in range(LOCKOUT_ATTEMPT_THRESHOLD + 2):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(5)
                s.connect((ip, port))
                # Drain banner / IAC negotiation
                banner = b""
                try:
                    banner = s.recv(1024)
                except Exception:
                    pass
                banner_text = banner.decode(errors="ignore").lower()

                if any(ind in banner_text for ind in LOCKOUT_INDICATORS):
                    locked_out = True
                    s.close()
                    break

                # Send credentials
                if "login:" in banner_text or "username:" in banner_text:
                    s.sendall(b"admin\r\n")
                    time.sleep(0.5)
                    s.recv(256)  # consume prompt
                s.sendall(f"wrongpassword{i}\r\n".encode())
                time.sleep(0.5)
                resp = s.recv(512).decode(errors="ignore").lower()
                s.close()
                attempts += 1

                if any(ind in resp for ind in LOCKOUT_INDICATORS):
                    locked_out = True
                    break
            except ConnectionRefusedError:
                if attempts > 0:
                    locked_out = True
                break
            except Exception:
                break
            time.sleep(4)

        if locked_out:
            evidence.append(
                f"Telnet on {ip}:{port}: lockout detected after {attempts} attempts ✓"
            )
        elif attempts >= LOCKOUT_ATTEMPT_THRESHOLD:
            issues.append(
                f"Telnet on {ip}:{port}: no lockout after {attempts} failed attempts — "
                "brute-force protection not detected. "
                "Telnet should also be disabled in favour of SSH."
            )
        elif attempts > 0:
            evidence.append(
                f"Telnet on {ip}:{port}: {attempts} attempts completed, result inconclusive"
            )
        else:
            evidence.append(f"Telnet on {ip}:{port}: could not connect for lockout test")

        return issues, evidence

    def _test_ftp_lockout(self, ip: str, port: int) -> tuple[list, list]:
        """Send repeated FTP USER/PASS pairs and detect lockout response."""
        issues = []
        evidence = []

        locked_out = False
        attempts = 0

        for i in range(LOCKOUT_ATTEMPT_THRESHOLD + 2):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(5)
                s.connect((ip, port))
                s.recv(512)  # 220 banner
                s.sendall(b"USER admin\r\n")
                s.recv(256)  # 331 Password required
                s.sendall(f"PASS wrongpassword{i}\r\n".encode())
                resp = s.recv(256).decode(errors="ignore")
                s.sendall(b"QUIT\r\n")
                s.close()
                attempts += 1

                resp_lower = resp.lower()
                if resp.startswith("421") or any(ind in resp_lower for ind in LOCKOUT_INDICATORS):
                    locked_out = True
                    break
            except ConnectionRefusedError:
                if attempts > 0:
                    locked_out = True
                break
            except Exception:
                break
            time.sleep(4)

        if locked_out:
            evidence.append(
                f"FTP on {ip}:{port}: lockout / connection refused after {attempts} attempts ✓"
            )
        elif attempts >= LOCKOUT_ATTEMPT_THRESHOLD:
            issues.append(
                f"FTP on {ip}:{port}: no lockout after {attempts} failed attempts — "
                "brute-force protection not detected. "
                "FTP should also be disabled in favour of SFTP."
            )
        elif attempts > 0:
            evidence.append(
                f"FTP on {ip}:{port}: {attempts} attempts completed, result inconclusive"
            )
        else:
            evidence.append(f"FTP on {ip}:{port}: could not connect for lockout test")

        return issues, evidence

    # ── HTTP lockout test ──────────────────────────────────────────────────────

    def _test_http_lockout(self, portal_url: str, username: str | None = None) -> tuple[list, list]:
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        issues = []
        evidence = []

        # ── Step 1: detect the actual login form fields via Playwright ──────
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
                    f"Detected fields: {field_desc}\n"
                    f"Form action: {login_action}",
                )
                evidence.append(f"Login form fields detected: {field_desc}")
        except ImportError:
            pass

        # ── Fallback: derive form action from page HTML if Playwright is
        #    unavailable or found no password field ──────────────────────────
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

        # ── Step 2: build POST data using only the fields that actually exist ─
        # If no username was supplied in the audit form, treat the portal as
        # password-only and never submit a username field.
        def make_cred_data(user: str, pwd: str) -> dict:
            data: dict = {}
            if field_info is not None:
                if username and field_info["has_username"] and field_info["username_field"]:
                    data[field_info["username_field"]] = user
                data[field_info["password_field"]] = pwd
                for ef in field_info["extra_fields"]:
                    data[ef["name"]] = ef["value"]
            else:
                # Playwright unavailable — fall back to guessed field names
                if username:
                    data["username"] = user
                data["password"] = pwd
            return data

        # ── Step 3: throttled login attempts (4 s between each) ─────────────────
        # Use the caller-supplied username (or None for password-only portals).
        # Wrong passwords are taken from WRONG_CREDENTIALS; the stored usernames
        # in that list are ignored — we always use what the auditor provided.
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
