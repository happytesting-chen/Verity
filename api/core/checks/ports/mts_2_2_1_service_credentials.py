"""
MTS 2.2.1 (Service Credentials) — Default / Known Credentials on Non-Web Services

Test ID: 2.2.1 (service credential subset)
MTS Reference: CLS SP-151-5 §2.2.1
Description:
    Test Telnet, FTP, and SSH services for acceptance of default or well-known
    credentials. This check is only invoked when Telnet, FTP, or SSH services
    are discovered on the device (i.e. it is a conditional sub-check of 2.2.1).
    Web credential testing is handled separately by the portal checks.

Dependencies:
    mts_2_2_2_known_exploits.KnownExploitsChecker.run_2_2_2 — the ``fingerprints``
    dict returned by that check is passed in here to avoid re-probing the device
    for brand/model identification. When fingerprints are not supplied, a fallback
    nmap-only fingerprint is used instead.
"""

import socket
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end
from .exploit_tester import ExploitTester

logger = logging.getLogger(__name__)

# Used when no Routersploit creds module matches the device fingerprint.
_FALLBACK_SERVICE_CREDS: list[tuple[str, str]] = [
    ("admin",        "admin"),
    ("admin",        ""),
    ("admin",        "1234"),
    ("admin",        "12345"),
    ("admin",        "password"),
    ("root",         ""),
    ("root",         "root"),
    ("user",         "user"),
    ("guest",        "guest"),
    ("guest",        ""),
    ("admin",        "admin123"),
    ("telecomadmin", "admintelecom"),  # Huawei
    ("ubnt",         "ubnt"),          # Ubiquiti
    ("support",      ""),              # Zyxel
    ("mikrotik",     ""),              # MikroTik
]


class ServiceCredentialsChecker:
    """
    MTS 2.2.1 (service credential subset) — Default credential testing on
    Telnet, FTP, and SSH services discovered during port scanning.
    """

    def __init__(self):
        self._exploit_tester = ExploitTester()

    def run_2_2_1(self, scan_data: dict, fingerprints: dict | None = None) -> dict:
        """
        Test non-web services for default credentials.

        Args:
            scan_data:    Standard nmap scan result dict.
            fingerprints: Optional dict keyed by IP of pre-computed device
                          fingerprints from run_2_2_2. When supplied the
                          active-probe fingerprinting step is skipped, saving
                          several network round-trips per host.
        """
        results = []
        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            banners = {p["port"]: self._full_banner(p) for p in host.get("ports", [])}

            if fingerprints and ip in fingerprints:
                fp = fingerprints[ip]
            else:
                fp = self._exploit_tester.fingerprint_from_nmap(host)
            rs_creds = self._exploit_tester.get_device_credentials(fp)
            creds = rs_creds if rs_creds else _FALLBACK_SERVICE_CREDS

            results.append(self._check_default_creds(ip, ports, banners, fp, creds))

        return self._aggregate(results)

    def _check_default_creds(
        self,
        ip: str,
        ports: list,
        banners: dict,
        fp: dict,
        creds: list[tuple[str, str]],
    ) -> dict:
        step_begin()
        issues = []
        evidence = []

        cred_source = (
            f"RS creds module ({len(creds)} pairs)"
            if self._exploit_tester.get_device_credentials(fp)
            else f"fallback list ({len(creds)} pairs)"
        )
        step(
            f"Credential source — {ip}",
            f"device_type={fp.get('device_type')!r}  "
            f"brand={fp.get('brand')!r}  "
            f"source={cred_source}",
        )

        # Telnet
        for tport in [p for p in ports if p in (23, 2323)]:
            banner = banners.get(tport, "")
            if not any(kw in banner.lower() for kw in ("login:", "password:", "user:")):
                evidence.append(
                    f"Telnet port {tport}: no login prompt in banner — skipping"
                )
                continue
            for username, password in creds:
                result = self._try_telnet_cred(ip, tport, username, password)
                if result == "success":
                    issues.append(
                        f"Default credential accepted on Telnet port {tport}: "
                        f"{username}:{password or '(blank)'}"
                    )
                    step(
                        f"Telnet login {ip}:{tport} [{username}:{password or '(blank)'}]",
                        "Login accepted — shell or prompt received",
                        "FAIL — default credential accepted",
                    )
                    break
                elif result == "prompt":
                    step(
                        f"Telnet login {ip}:{tport} [{username}:{password or '(blank)'}]",
                        "Login rejected",
                    )
            else:
                if not issues:
                    step(
                        f"Telnet credential sweep — {ip}:{tport}",
                        f"Tested {len(creds)} credential pairs",
                        "PASS — no defaults accepted",
                    )
                    evidence.append(
                        f"Telnet port {tport}: {len(creds)} credentials tested, none accepted ✓"
                    )

        # FTP
        if 21 in ports:
            for username, password in creds:
                if self._try_ftp_cred(ip, 21, username, password):
                    issues.append(
                        f"Default credential accepted on FTP port 21: "
                        f"{username}:{password or '(blank)'}"
                    )
                    step(
                        f"FTP login {ip}:21 [{username}:{password or '(blank)'}]",
                        "230 — login accepted",
                        "FAIL — default credential accepted",
                    )
                    break
            else:
                if not issues:
                    step(
                        f"FTP credential sweep — {ip}:21",
                        f"Tested {len(creds)} credential pairs",
                        "PASS — no defaults accepted",
                    )
                    evidence.append(
                        f"FTP port 21: {len(creds)} credentials tested, none accepted ✓"
                    )

        # SSH
        if 22 in ports:
            banner = banners.get(22, "")
            evidence.append(
                f"SSH port 22 open — banner: {banner[:80] or '(no banner)'}"
            )
            ssh_confirmed = self._try_ssh_creds(ip, creds)
            if ssh_confirmed:
                u, p = ssh_confirmed
                issues.append(
                    f"Default credential accepted on SSH port 22: "
                    f"{u}:{p or '(blank)'}"
                )
                step(
                    f"SSH login {ip}:22 [{u}:{p or '(blank)'}]",
                    "Authentication succeeded",
                    "FAIL — default credential accepted",
                )
            else:
                step(
                    f"SSH credential sweep — {ip}:22",
                    f"Tested {len(creds)} credential pairs (paramiko)",
                    "PASS — no defaults accepted",
                )
                evidence.append(
                    f"SSH port 22: {len(creds)} credentials tested, none accepted ✓"
                )

        service_ports = (
            [p for p in ports if p in (23, 2323)]
            + ([21] if 21 in ports else [])
            + ([22] if 22 in ports else [])
        )
        if not service_ports:
            step(
                f"Service credential check — {ip}",
                "No Telnet/FTP/SSH ports found",
                "MANUAL — no testable non-web service",
            )
            return {
                "test_id": "2.2.1",
                "title": "Default / Known Credentials on Non-Web Services",
                "cls_provision": "N/A",
                "result": "MANUAL",
                "issues": [],
                "evidence": ["No Telnet/FTP/SSH service found — manual testing required"],
                "test_steps": step_end(),
                "remediation": ["Test all management interfaces with known default credentials"],
                "reference": "CCC SP-151-5 §2.2.1",
                "checked_at": datetime.now().isoformat(),
            }

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.2.1",
            "title": "Default / Known Credentials on Non-Web Services",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Change all factory-default credentials before deployment",
                "Enforce unique per-device credentials generated at manufacturing",
                "Force credential change on first boot",
                "Disable Telnet and FTP — use SSH with key-based authentication",
            ],
            "reference": "CCC SP-151-5 §2.2.1",
            "checked_at": datetime.now().isoformat(),
        }

    @staticmethod
    def _aggregate(host_results: list) -> dict:
        priority = {"FAIL": 0, "WARNING": 1, "MANUAL": 2, "PASS": 3}
        worst = min(
            host_results, key=lambda r: priority.get(r["result"], 9), default=None
        )
        if not worst:
            return {
                "test_id": "2.2.1",
                "title": "Default / Known Credentials on Non-Web Services",
                "result": "MANUAL",
                "issues": [],
                "evidence": ["No hosts found"],
                "remediation": [],
                "reference": "CCC SP-151-5 §2.2.1",
                "checked_at": datetime.now().isoformat(),
            }
        worst["issues"] = list({i for r in host_results for i in r["issues"]})
        worst["evidence"] = list({e for r in host_results for e in r["evidence"]})
        return worst

    @staticmethod
    def _full_banner(port_info: dict) -> str:
        return (
            " ".join(
                filter(
                    None,
                    [
                        port_info.get("banner", ""),
                        port_info.get("product", ""),
                        port_info.get("version", ""),
                        port_info.get("extrainfo", ""),
                    ],
                )
            )
            .strip()
            .lower()
        )

    @staticmethod
    def _try_telnet_cred(ip: str, port: int, username: str, password: str) -> str:
        """
        Attempt a Telnet login. Returns:
          "success" — authenticated (shell prompt or welcome message received)
          "prompt"  — login prompt reached but credentials rejected
          "error"   — connection or protocol error
        """
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((ip, port))

            def _read(timeout=3.0) -> str:
                s.settimeout(timeout)
                buf = b""
                try:
                    while True:
                        chunk = s.recv(256)
                        if not chunk:
                            break
                        i = 0
                        while i < len(chunk):
                            if chunk[i] == 0xFF and i + 2 < len(chunk):
                                i += 3
                            else:
                                buf += bytes([chunk[i]])
                                i += 1
                        if any(kw in buf.decode(errors="ignore").lower()
                               for kw in ("login:", "user:", "password:", "$", "#", ">")):
                            break
                except socket.timeout:
                    pass
                return buf.decode(errors="ignore")

            banner = _read()
            bl = banner.lower()

            if any(kw in bl for kw in ("login:", "user:")):
                s.send((username + "\r\n").encode())
                resp = _read()
            elif "password:" in bl:
                resp = banner
            else:
                s.close()
                return "error"

            rl = resp.lower()
            if "password:" in rl:
                s.send((password + "\r\n").encode())
                final = _read(timeout=4.0)
            else:
                final = resp

            s.close()
            fl = final.lower()
            if any(kw in fl for kw in ("incorrect", "failed", "invalid", "denied", "login:")):
                return "prompt"
            if any(kw in fl for kw in ("$", "#", ">", "welcome", "last login")):
                return "success"
            return "prompt"
        except Exception:
            return "error"

    @staticmethod
    def _try_ftp_cred(ip: str, port: int, username: str, password: str) -> bool:
        """Return True if the FTP server accepts username/password."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect((ip, port))
            s.recv(256)
            s.send(f"USER {username}\r\n".encode())
            r1 = s.recv(256).decode(errors="ignore")
            if "331" not in r1 and "230" not in r1:
                s.close()
                return False
            s.send(f"PASS {password}\r\n".encode())
            r2 = s.recv(256).decode(errors="ignore")
            s.close()
            return r2.startswith("230")
        except Exception:
            return False

    @staticmethod
    def _try_ssh_creds(
        ip: str, creds: list[tuple[str, str]]
    ) -> tuple[str, str] | None:
        """
        Try each (username, password) pair via SSH using paramiko.
        Returns the first accepted (username, password) or None.
        Silently skips if paramiko is not installed.
        """
        try:
            import paramiko
        except ImportError:
            return None

        for username, password in creds:
            try:
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(
                    ip,
                    port=22,
                    username=username,
                    password=password,
                    timeout=5,
                    allow_agent=False,
                    look_for_keys=False,
                )
                client.close()
                return (username, password)
            except paramiko.AuthenticationException:
                continue
            except Exception:
                break
        return None
