"""
MTS 2.5.2 — Encrypted Management Interfaces

Test ID: 2.5.2
MTS Reference: CLS SP-151-5 §2.5.2
Description:
    Verify that all management interfaces use encrypted or authenticated
    protocols. Telnet (port 23/2323), plaintext FTP (port 21), and HTTP
    management interfaces that do not redirect to HTTPS are flagged as
    failures. SSH on port 22 is noted as an acceptable encrypted alternative.
    HTTP management is checked for HTTPS redirection rather than immediately
    flagged as a failure.

Dependencies: None. Consumes nmap scan_data produced by the port scanner stage.
"""

import ssl
import socket
import urllib.request
import urllib.error
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

CLEARTEXT_MGMT = {23, 2323, 21, 512, 513, 514, 80}


class MgmtEncryptionChecker:
    """
    MTS 2.5.2 — Verify management interfaces use encrypted protocols.
    """

    def run_2_5_2(self, scan_data: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]

            for port in ports:
                if port in CLEARTEXT_MGMT:
                    if port in (23, 2323):
                        issues.append(
                            f"Telnet (port {port}) open on {ip} — "
                            "cleartext management protocol violates 2.5.2"
                        )
                    elif port == 21:
                        issues.append(
                            f"FTP (port 21) open on {ip} — "
                            "cleartext file transfer violates 2.5.2; use SFTP"
                        )
                    elif port == 80:
                        redirects = self._check_http_redirect(ip, port)
                        if not redirects:
                            issues.append(
                                f"HTTP management interface on {ip}:80 does not redirect "
                                "to HTTPS — management must use encrypted transport"
                            )
                            step(
                                f"GET http://{ip}:80/",
                                "HTTP 200 (no redirect to HTTPS)",
                                "FAIL — cleartext management",
                            )
                        else:
                            evidence.append(f"HTTP on {ip}:80 redirects to HTTPS ✓")
                            step(
                                f"GET http://{ip}:80/",
                                "HTTP 301/302 → https://... ✓",
                                "PASS",
                            )

            if 22 in ports:
                evidence.append(f"SSH on {ip}:22 — encrypted management available ✓")

        if not issues:
            evidence.append("Management interfaces use encrypted protocols ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.2",
            "title": "Encrypted Management Interfaces",
            "cls_provision": "5.1-3",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Replace Telnet with SSH for remote shell access",
                "Redirect HTTP management to HTTPS; disable HTTP on management ports",
                "Replace FTP with SFTP or SCP",
                "Enforce TLS on all web-based management interfaces",
            ],
            "reference": "CCC SP-151-5 §2.5.2",
            "checked_at": datetime.now().isoformat(),
        }

    def check_2_5_2_auth_channel(self, ip: str, ports: list, banners: dict) -> dict:
        """CLS provision 5.1-3 — per-host auth channel encryption check."""
        step_begin()
        issues = []
        evidence = []

        cleartext_auth = {23: "Telnet", 2323: "Telnet-alt", 21: "FTP", 512: "rexec", 513: "rlogin", 514: "rsh"}
        for port, proto in cleartext_auth.items():
            if port in ports:
                issues.append(
                    f"{proto} (port {port}) on {ip} — authentication channel uses "
                    "cleartext; all auth must be encrypted per CLS 5.1-3"
                )
                step(f"Port {port} open — {ip}", f"{proto} cleartext auth", "FAIL")

        if 22 in ports:
            evidence.append(f"SSH (port 22) on {ip} — encrypted auth channel ✓")
        if any(p in ports for p in (443, 8443)):
            evidence.append(f"HTTPS on {ip} — encrypted web auth channel ✓")

        if not issues and not evidence:
            evidence.append(f"No cleartext auth services on {ip}")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.1-3",
            "title": "Best-Practice Cryptography on Authentication",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Replace Telnet with SSH for remote shell access",
                "Replace FTP with SFTP or FTPS",
                "Enforce HTTPS on all web management interfaces",
            ],
            "reference": "CCC SP-151-4 §5.1-3 | CCC SP-151-5 §2.5.2",
        }

    def check_2_5_2_network(self, ip: str, ports: list, banners: dict) -> dict:
        """CLS provision 5.5-1 — per-host secure communications check."""
        step_begin()
        issues = []
        evidence = []

        cleartext_map = {23: "Telnet", 2323: "Telnet-alt", 21: "FTP", 512: "rexec", 513: "rlogin", 514: "rsh"}
        for port, proto in cleartext_map.items():
            if port in ports:
                issues.append(
                    f"{proto} (port {port}) on {ip} — cleartext protocol violates "
                    "secure communications requirement (CLS 5.5-1)"
                )
                step(f"Port {port} open — {ip}", f"{proto} cleartext", "FAIL")

        if 80 in ports:
            issues.append(
                f"HTTP (port 80) on {ip} — verify HTTPS redirect is enforced; "
                "cleartext web management violates CLS 5.5-1"
            )
            step(f"Port 80 open — {ip}", "HTTP management port", "WARNING")

        for port, proto in {22: "SSH", 443: "HTTPS", 8443: "HTTPS-alt"}.items():
            if port in ports:
                evidence.append(f"{proto} on {ip}:{port} — encrypted communication ✓")

        if not issues and not evidence:
            evidence.append(f"No cleartext services detected on {ip}")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.5-1",
            "title": "Secure Communications (Best-Practice Cryptography)",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable Telnet, FTP, and other cleartext protocols",
                "Enforce HTTPS on all web management interfaces",
                "Use SSH for remote shell access",
            ],
            "reference": "CCC SP-151-4 §5.5-1 | CCC SP-151-5 §2.5.2",
        }

    def _check_http_redirect(self, ip: str, port: int) -> bool:
        """Return True if HTTP on port redirects to HTTPS."""

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None

        opener = urllib.request.build_opener(NoRedirect())
        try:
            opener.open(f"http://{ip}:{port}/", timeout=3)
            step(f"GET http://{ip}:{port}/", "HTTP 200 — no redirect to HTTPS")
            return False
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location", "")
            step(f"GET http://{ip}:{port}/", f"HTTP {e.code} Location: {loc}")
            if e.code in (301, 302, 307, 308):
                return loc.startswith("https://")
        except Exception as exc:
            step(f"GET http://{ip}:{port}/", f"Exception: {exc}")
        return False
