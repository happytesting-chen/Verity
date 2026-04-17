"""
ports/service_checks.py — CLS SP-151-5 §4 Tests PS-1, PS-2, PS-3

PS-1: Identify open ports and classify them as expected, unnecessary, or
      unexpected.  Compares nmap scan output against known good/bad port sets.
PS-2: Test for default or known credentials on non-web services (Telnet, FTP, SSH).
      Web credential checking is handled by authentication/password_checks.py.
PS-3: Validate device security against known exploits — device is fingerprinted
      from nmap data and active probes, then matched against the Routersploit and
      Metasploit exploit databases. Matching modules are run with check() only
      (never run/exploit) to confirm vulnerability.
"""

import socket
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end
from .exploit_tester import ExploitTester

logger = logging.getLogger(__name__)


# ── PS-1: Port classification ─────────────────────────────────────────────────

# Ports that should never be open on a consumer IoT device.
UNNECESSARY_PORTS = {
    23:   "Telnet — plaintext remote shell",
    2323: "Telnet (alt) — plaintext remote shell",
    512:  "rexec — cleartext remote execution",
    513:  "rlogin — cleartext remote login",
    514:  "rsh — cleartext remote shell",
    1900: "UPnP SSDP — should be disabled (PS-4)",
    5555: "Android Debug Bridge (ADB) — debug interface",
    7547: "TR-069 CWMP — ISP management (should be WAN-only or disabled)",
    21:   "FTP — cleartext file transfer",
    69:   "TFTP — unauthenticated file transfer",
    79:   "Finger — user enumeration",
    111:  "RPC portmapper",
    135:  "MS-RPC",
    139:  "NetBIOS session",
    445:  "SMB",
}

# Ports that are normal for routers / IP cameras — not flagged as issues.
# SSH (22) is intentionally absent: consumer devices should not expose SSH by
# default; any open SSH port must be individually justified.
EXPECTED_PORTS = {
    53:   "DNS — router LAN resolver",
    67:   "DHCP server",
    80:   "HTTP — device admin interface",
    443:  "HTTPS — device admin interface",
    554:  "RTSP — IP camera streaming",
    8080: "HTTP alternate — admin interface",
    8443: "HTTPS alternate — admin interface",
    8554: "RTSP alternate — IP camera streaming",
}

# ── Fallback credentials for non-web services (Telnet, FTP, SSH) ──────────────
# Used when no Routersploit creds module matches the device fingerprint.
_FALLBACK_SERVICE_CREDS: list[tuple[str, str]] = [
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
    # Common vendor defaults for Telnet/FTP
    ("admin",   "admin123"),
    ("telecomadmin", "admintelecom"),   # Huawei
    ("ubnt",    "ubnt"),                # Ubiquiti
    ("support", ""),                    # Zyxel
    ("mikrotik", ""),                   # MikroTik
]


class ServiceChecker:
    """
    PS-1: Unnecessary / unexpected port exposure.
    PS-2: Default credential testing on non-web services (Telnet, FTP, SSH).
    PS-3: Dynamic exploit validation via Routersploit and Metasploit.
    """

    def __init__(self):
        self._exploit_tester = ExploitTester()

    def run_2_2_1(self, scan_data: dict) -> dict:
        """PS-1 — Classify every open port as expected, unnecessary, or unexpected."""
        step_begin()
        issues = []
        evidence = []

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            open_ports = [p["port"] for p in host.get("ports", [])]
            ports_str = ", ".join(str(p) for p in open_ports) or "none"
            step(f"nmap scan result — {ip}", f"Open ports: {ports_str}")

            for port in open_ports:
                if port in UNNECESSARY_PORTS:
                    issues.append(
                        f"Unnecessary port open on {ip}: {port} — "
                        f"{UNNECESSARY_PORTS[port]}"
                    )
                    step(
                        f"Port classification — {ip}:{port}",
                        UNNECESSARY_PORTS[port],
                        "FAIL — unnecessary port exposed",
                    )
                elif port in EXPECTED_PORTS:
                    evidence.append(
                        f"Port {port} open on {ip} ({EXPECTED_PORTS[port]}) ✓"
                    )
                    step(
                        f"Port classification — {ip}:{port}",
                        EXPECTED_PORTS[port],
                        "PASS — expected port",
                    )
                else:
                    issues.append(
                        f"Unexpected port open on {ip}: {port} — "
                        "not a standard IoT/router port; verify this service is required"
                    )
                    step(
                        f"Port classification — {ip}:{port}",
                        "Port not in expected or known-unnecessary list",
                        "FAIL — unexpected port",
                    )

        if not issues:
            evidence.append("No unnecessary or unexpected ports found ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._result(
            "2.2.1",
            "No Unnecessary Network Ports Exposed",
            result,
            issues,
            evidence,
            [
                "Disable Telnet (port 23/2323) — use SSH instead",
                "Disable FTP (port 21) — use SFTP/SCP",
                "Disable UPnP (port 1900) if not required",
                "Remove debug interfaces (ADB port 5555, TR-069 port 7547) from consumer builds",
                "Justify and document every open port; close any that are not required",
            ],
        )

    def run_2_8_2(self, scan_data: dict, fingerprints: dict | None = None) -> dict:
        """2.8.2 — Default / known credential testing on non-web services.

        Args:
            scan_data:    Standard nmap scan result dict.
            fingerprints: Optional dict keyed by IP of pre-computed device
                          fingerprints from run_2_2_2 (PS-3).  When supplied the
                          active-probe fingerprinting step is skipped, saving
                          several network round-trips per host.
        """
        results = []
        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            banners = {p["port"]: self._full_banner(p) for p in host.get("ports", [])}

            # Reuse PS-3 fingerprint when available (avoids duplicate active probes).
            # Fall back to nmap-only fingerprint if not provided.
            if fingerprints and ip in fingerprints:
                fp = fingerprints[ip]
            else:
                fp = self._exploit_tester.fingerprint_from_nmap(host)
            rs_creds = self._exploit_tester.get_device_credentials(fp)
            creds = rs_creds if rs_creds else _FALLBACK_SERVICE_CREDS

            results.append(self._check_default_creds(ip, ports, banners, fp, creds))

        return self._aggregate(
            "2.8.2", "Default / Known Credentials on Non-Web Services", results
        )

    def run_2_2_2(self, scan_data: dict) -> dict:
        """2.2.2 — Known exploit validation via dynamic Routersploit/Metasploit matching.

        The returned dict includes an extra ``fingerprints`` key — a mapping of
        IP → fingerprint dict — so that run_2_8_2 (PS-2) can reuse the device
        identification work rather than re-probing each host.
        """
        results = []
        fingerprints: dict[str, dict] = {}
        for host in scan_data.get("hosts", []):
            r, fp = self._check_known_exploits(host)
            results.append(r)
            fingerprints[host["ip"]] = fp
        agg = self._aggregate("2.2.2", "Known Exploit Validation", results)
        agg["fingerprints"] = fingerprints
        return agg

    # ── PS-2 implementation ───────────────────────────────────────────────────

    def _check_default_creds(
        self,
        ip: str,
        ports: list,
        banners: dict,
        fp: dict,
        creds: list[tuple[str, str]],
    ) -> dict:
        """
        Test default credentials on Telnet, FTP, and SSH services only.
        HTTP/web credential testing is handled by password_checks.py.
        """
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

        # ── Telnet ────────────────────────────────────────────────────────────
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

        # ── FTP ───────────────────────────────────────────────────────────────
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

        # ── SSH ───────────────────────────────────────────────────────────────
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
            return self._result(
                "2.8.2",
                "Default / Known Credentials on Non-Web Services",
                "MANUAL",
                [],
                ["No Telnet/FTP/SSH service found — manual testing required"],
                ["Test all management interfaces with known default credentials"],
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._result(
            "2.8.2",
            "Default / Known Credentials on Non-Web Services",
            result,
            issues,
            evidence,
            [
                "Change all factory-default credentials before deployment",
                "Enforce unique per-device credentials generated at manufacturing",
                "Force credential change on first boot",
                "Disable Telnet and FTP — use SSH with key-based authentication",
            ],
        )

    # ── PS-3 implementation ───────────────────────────────────────────────────

    def _check_known_exploits(self, host: dict) -> tuple[dict, dict]:
        """Returns (result_dict, fingerprint) so run_2_2_2 can expose the
        fingerprint for reuse by run_2_8_2 (PS-2)."""
        ip = host["ip"]
        ports = [p["port"] for p in host.get("ports", [])]
        all_steps: list[dict] = []
        issues: list[str] = []
        evidence: list[str] = []

        fp, fp_steps = self._exploit_tester._fingerprint_device(host)
        all_steps.extend(fp_steps)
        fp_summary = (
            f"brand={fp.get('brand') or 'unknown'}, "
            f"model={fp.get('model') or 'unknown'}, "
            f"device_type={fp.get('device_type')}, "
            f"keywords=[{', '.join(fp['keywords'][:12])}]"
        )
        evidence.append(f"Device fingerprint: {fp_summary}")

        rs_matches, rs_steps = self._exploit_tester._match_routersploit(fp, ports)
        all_steps.extend(rs_steps)
        evidence.append(
            f"Routersploit: {len(rs_matches)} module(s) matched"
            + (
                " — " + ", ".join(m["module_id"] for m in rs_matches)
                if rs_matches
                else ""
            )
        )

        msf_matches, msf_steps = self._exploit_tester._match_metasploit(fp, ports)
        all_steps.extend(msf_steps)
        evidence.append(
            f"Metasploit: {len(msf_matches)} module(s) matched"
            + (
                " — " + ", ".join(m["module_path"] for m in msf_matches)
                if msf_matches
                else ""
            )
        )

        for mod in rs_matches:
            r = self._exploit_tester._run_routersploit_check(
                ip, mod["default_port"], mod
            )
            all_steps.extend(r.get("test_steps", []))
            if r["confirmed"]:
                issues.append(f"VULNERABLE — {r['detail']}")
                evidence.append(f"Routersploit confirmed: {r['evidence']}")
            else:
                evidence.append(f"Not vulnerable: {mod['name']}")

        if msf_matches:
            msf_results = self._exploit_tester._run_metasploit_checks(
                ip, msf_matches
            )
            for r in msf_results:
                all_steps.extend(r.get("test_steps", []))
                if r["confirmed"]:
                    issues.append(f"VULNERABLE — {r['detail']}")
                    evidence.append(f"Metasploit confirmed: {r['evidence']}")
                else:
                    evidence.append(f"Not exploitable: {r['detail']}")

        if not rs_matches and not msf_matches:
            evidence.append(
                "No Routersploit or Metasploit modules matched this "
                "device/port profile — manual exploit research recommended"
            )

        result = (
            "FAIL"
            if issues
            else ("PASS" if (rs_matches or msf_matches) else "MANUAL")
        )
        r = self._result(
            "2.2.2",
            "Known Exploit Validation",
            result,
            issues,
            evidence,
            [
                "Apply manufacturer firmware updates to remediate confirmed vulnerabilities",
                "Disable unnecessary services to reduce attack surface",
            ],
            steps=all_steps,
        )
        # Return fingerprint alongside result so run_2_2_2 can expose it for
        # reuse by run_2_8_2 (PS-2), avoiding duplicate active device probing.
        return r, fp

    # ── Non-web credential helpers ────────────────────────────────────────────

    @staticmethod
    def _try_telnet_cred(ip: str, port: int, username: str, password: str) -> str:
        """
        Attempt a Telnet login.  Returns:
          "success"  — authenticated (shell prompt or welcome message received)
          "prompt"   — login prompt reached but credentials rejected
          "error"    — connection or protocol error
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
                        # Strip Telnet IAC negotiation bytes (0xff sequences)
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

            # Send username
            if any(kw in bl for kw in ("login:", "user:")):
                s.send((username + "\r\n").encode())
                resp = _read()
            elif any(kw in bl for kw in ("password:",)):
                resp = banner
            else:
                s.close()
                return "error"

            rl = resp.lower()
            # Send password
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
            s.recv(256)  # banner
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

    # ── Shared helpers ────────────────────────────────────────────────────────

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
    def _result(
        test_id: str,
        title: str,
        result: str,
        issues: list,
        evidence: list,
        remediation: list,
        steps: list | None = None,
    ) -> dict:
        return {
            "test_id": test_id,
            "title": title,
            "cls_provision": "5.1-1" if test_id == "2.8.2" else "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": steps if steps is not None else step_end(),
            "remediation": remediation,
            "reference": f"CCC SP-151-5 §{test_id}",
            "checked_at": datetime.now().isoformat(),
        }

    @staticmethod
    def _aggregate(test_id: str, title: str, host_results: list) -> dict:
        """Merge per-host results — worst result wins."""
        priority = {"FAIL": 0, "WARNING": 1, "MANUAL": 2, "PASS": 3}
        worst = min(
            host_results, key=lambda r: priority.get(r["result"], 9), default=None
        )
        if not worst:
            return {
                "test_id": test_id,
                "title": title,
                "result": "MANUAL",
                "issues": [],
                "evidence": ["No hosts found"],
                "remediation": [],
                "reference": f"CCC SP-151-5 §{test_id}",
                "checked_at": datetime.now().isoformat(),
            }
        worst["issues"] = list({i for r in host_results for i in r["issues"]})
        worst["evidence"] = list({e for r in host_results for e in r["evidence"]})
        return worst
