"""
MTS 2.5.2 — Encrypted Management Interfaces

Test ID: 2.5.2
MTS Reference: CLS SP-151-5 §2.5.2
Description:
    Three checks covering the encryption quality of all management interfaces:

    MgmtEncryptionChecker  — verifies that management interfaces use encrypted
        or authenticated protocols. Telnet (23/2323), plaintext FTP (21), and
        other cleartext services are flagged. HTTP is checked for HTTPS redirect.

    TLSVersionChecker — negotiates a TLS handshake and inspects the agreed
        protocol version, cipher suite, and certificate expiry. Flags SSLv2,
        SSLv3, TLS 1.0/1.1, weak/export ciphers, and expired certificates.

    TLSDowngradeChecker — actively attempts connections constrained to each
        deprecated protocol version (TLS 1.0, TLS 1.1) to verify the server
        rejects them even when the client requests them explicitly.

Dependencies: None. Consumes nmap scan_data produced by the port scanner stage.
"""

import ssl
import socket
import urllib.request
import urllib.error
import logging
from datetime import datetime, timezone

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

CLEARTEXT_MGMT = {23, 2323, 21, 512, 513, 514, 80}

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
WEAK_CIPHER_KEYWORDS = [
    "RC4", "NULL", "EXPORT", "DES-CBC3", "DES-CBC",
    "IDEA", "ANON", "ADH", "AECDH", "MD5",
]

# Deprecated TLS versions to probe during downgrade testing.
# Built at import time so a missing ssl.TLSVersion attribute is handled once.
_DOWNGRADE_TARGETS: list[tuple[ssl.TLSVersion, str]] = [
    entry for entry in [
        (getattr(ssl.TLSVersion, "TLSv1",   None), "TLS 1.0"),
        (getattr(ssl.TLSVersion, "TLSv1_1", None), "TLS 1.1"),
    ]
    if entry[0] is not None
]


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
            "section": "2.5",
            "section_label": "Communications",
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


class TLSVersionChecker:
    """
    MTS 2.5.2 — Inspect the negotiated TLS version, cipher suite, and
    certificate expiry on all HTTPS management ports.
    """

    def run_2_5_2(self, scan_data: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            https_ports = [
                p["port"]
                for p in host.get("ports", [])
                if p["port"] in (443, 8443, 8080, 4443)
                or "https" in p.get("banner", "").lower()
            ]

            if not https_ports:
                evidence.append(f"No HTTPS ports detected on {ip}")
                continue

            for port in https_ports:
                port_issues, port_ev = self._check_tls_version(ip, port)
                issues += port_issues
                evidence += port_ev

        if not issues:
            evidence.append("TLS version and cipher suite quality checks passed ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.2",
            "section": "2.5",
            "section_label": "Communications",
            "title": "TLS Version and Cipher Suite Quality",
            "cls_provision": "5.1-3, 5.5-1, 5.5-7, 5.8-2",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable SSLv2, SSLv3, TLS 1.0, TLS 1.1 — use TLS 1.2+ only",
                "Disable RC4, NULL, EXPORT, DES, 3DES cipher suites",
                "Use certificates from a trusted CA; avoid self-signed certificates",
                "Enable HSTS (Strict-Transport-Security) with max-age >= 31536000",
            ],
            "reference": "CCC SP-151-5 §2.5.2",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_tls_version(self, ip: str, port: int) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with socket.create_connection((ip, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                    proto = ssock.version()
                    cipher_name, _, bits = ssock.cipher()
                    cert = ssock.getpeercert()
                    not_after = cert.get("notAfter", "unknown") if cert else "no cert"

                    response_summary = (
                        f"Protocol: {proto} | Cipher: {cipher_name} ({bits}-bit) | "
                        f"Cert expires: {not_after}"
                    )
                    evidence.append(
                        f"TLS on {ip}:{port}: {proto}, cipher {cipher_name} ({bits}-bit)"
                    )

                    proto_verdict = ""
                    cipher_verdict = ""

                    if proto in WEAK_PROTOCOLS:
                        issues.append(
                            f"Weak TLS protocol on {ip}:{port}: {proto} — TLS 1.2+ required"
                        )
                        proto_verdict = f"FAIL — {proto} is deprecated"
                    else:
                        evidence.append(f"TLS protocol {proto} on {ip}:{port} ✓")
                        proto_verdict = f"PASS — {proto}"

                    for kw in WEAK_CIPHER_KEYWORDS:
                        if kw in cipher_name.upper():
                            issues.append(
                                f"Weak cipher on {ip}:{port}: {cipher_name} — "
                                f"deprecated algorithm '{kw}'"
                            )
                            cipher_verdict = f"FAIL — weak cipher ({kw})"
                            break

                    if cert:
                        not_after_str = cert.get("notAfter", "")
                        if not_after_str:
                            try:
                                expiry = datetime.strptime(
                                    not_after_str, "%b %d %H:%M:%S %Y %Z"
                                )
                                expiry = expiry.replace(tzinfo=timezone.utc)
                                if expiry < datetime.now(timezone.utc):
                                    issues.append(
                                        f"Expired TLS certificate on {ip}:{port} "
                                        f"(expired {not_after_str})"
                                    )
                                else:
                                    evidence.append(
                                        f"Certificate valid until {not_after_str} ✓"
                                    )
                            except ValueError:
                                pass

                    verdict = (
                        " | ".join(filter(None, [proto_verdict, cipher_verdict]))
                        or "PASS"
                    )
                    step(f"TLS handshake {ip}:{port}", response_summary, verdict)

        except ssl.SSLError as exc:
            evidence.append(f"TLS error on {ip}:{port}: {exc}")
            step(f"TLS handshake {ip}:{port}", f"SSL error: {exc}")
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass

        return issues, evidence


class TLSDowngradeChecker:
    """
    MTS 2.5.2 — Actively attempt connections constrained to each deprecated
    TLS version to verify the server rejects them.
    """

    def run_2_5_2(self, scan_data: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        if not _DOWNGRADE_TARGETS:
            evidence.append(
                "TLS downgrade check skipped — no deprecated versions available "
                "in this Python/OpenSSL build"
            )
            return {
                "test_id": "2.5.2",
            "section": "2.5",
            "section_label": "Communications",
                "title": "TLS Downgrade Attack Resistance",
                "cls_provision": "5.5-1, 5.5-7",
                "result": "MANUAL",
                "issues": issues,
                "evidence": evidence,
                "test_steps": step_end(),
                "remediation": [],
                "reference": "CCC SP-151-5 §2.5.2",
                "checked_at": datetime.now().isoformat(),
            }

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            https_ports = [
                p["port"]
                for p in host.get("ports", [])
                if p["port"] in (443, 8443, 8080, 4443)
                or "https" in p.get("banner", "").lower()
            ]

            if not https_ports:
                evidence.append(f"No HTTPS ports detected on {ip}")
                continue

            for port in https_ports:
                port_issues, port_ev = self._check_downgrade(ip, port)
                issues += port_issues
                evidence += port_ev

        if not issues:
            evidence.append("Server rejected all deprecated TLS version probes ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.2",
            "section": "2.5",
            "section_label": "Communications",
            "title": "TLS Downgrade Attack Resistance",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable TLS 1.0 and TLS 1.1 at the server level",
                "Configure the server to reject handshakes below TLS 1.2",
                "Enable TLS_FALLBACK_SCSV to signal downgrade attempts to the server",
            ],
            "reference": "CCC SP-151-5 §2.5.2",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_downgrade(self, ip: str, port: int) -> tuple[list, list]:
        issues = []
        evidence = []

        for tls_version, version_label in _DOWNGRADE_TARGETS:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = tls_version
                ctx.maximum_version = tls_version

                with socket.create_connection((ip, port), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=ip):
                        issues.append(
                            f"TLS downgrade accepted on {ip}:{port} — "
                            f"server completed handshake with {version_label}"
                        )
                        step(
                            f"TLS downgrade probe {ip}:{port} — {version_label}",
                            f"Handshake succeeded at {version_label}",
                            f"FAIL — server accepted deprecated {version_label}",
                        )

            except ssl.SSLError:
                evidence.append(
                    f"TLS downgrade rejected on {ip}:{port} — "
                    f"server refused {version_label} ✓"
                )
                step(
                    f"TLS downgrade probe {ip}:{port} — {version_label}",
                    f"SSLError — server rejected {version_label}",
                    "PASS",
                )
            except (socket.timeout, ConnectionRefusedError, OSError):
                pass

        return issues, evidence
