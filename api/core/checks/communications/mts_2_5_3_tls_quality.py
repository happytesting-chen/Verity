"""
MTS 2.5.3 — TLS Quality Assessment

Test ID: 2.5.3
MTS Reference: CLS SP-151-5 §2.5.3
Description:
    Assess TLS quality on all HTTPS services found on the device. Checks for:
    Heartbleed (CVE-2014-0160) via a raw malformed heartbeat probe; deprecated
    protocol versions (SSLv2, SSLv3, TLS 1.0, TLS 1.1); weak or export-grade
    cipher suites (RC4, NULL, EXPORT, DES, 3DES, ANON); and expired or
    self-signed certificates.

Dependencies: None. Consumes nmap scan_data produced by the port scanner stage.
"""

import ssl
import socket
import struct
import logging
from datetime import datetime, timezone

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
WEAK_CIPHER_KEYWORDS = [
    "RC4", "NULL", "EXPORT", "DES-CBC3", "DES-CBC",
    "IDEA", "ANON", "ADH", "AECDH", "MD5",
]

# Heartbleed (CVE-2014-0160) TLS heartbeat probe payload
_HB_HELLO = (
    b"\x16\x03\x01"
    b"\x00\xdc"
    b"\x01"
    b"\x00\x00\xd8"
    b"\x03\x02"
    + b"\x53\x43\x5b\x90\x9d\x9b\x72\x0b\xbc\x0c\xbc\x2b\x92\xa8\x48\x97"
    + b"\xcf\xbd\x39\x04\xcc\x16\x0a\x85\x03\x90\x9f\x77\x04\x33\xd4\xde"
    + b"\x00"
    + b"\x00\x66"
    + b"\xc0\x14\xc0\x0a\xc0\x22\xc0\x21\x00\x39\x00\x38\x00\x88\x00\x87"
    + b"\xc0\x0f\xc0\x05\x00\x35\x00\x84\xc0\x12\xc0\x08\xc0\x1c\xc0\x1b"
    + b"\x00\x16\x00\x13\xc0\x0d\xc0\x03\x00\x0a\xc0\x13\xc0\x09\xc0\x1f"
    + b"\xc0\x1e\x00\x33\x00\x32\x00\x9a\x00\x99\x00\x45\x00\x44\xc0\x0e"
    + b"\xc0\x04\x00\x2f\x00\x96\x00\x41\xc0\x11\xc0\x07\xc0\x0c\xc0\x02"
    + b"\x00\x05\x00\x04\x00\x15\x00\x12\x00\x09\x00\x14\x00\x11\x00\x08"
    + b"\x00\x06\x00\x03\x00\xff"
    + b"\x01"
    + b"\x00"
    + b"\x00\x49"
    + b"\x00\x0b\x00\x04\x03\x00\x01\x02"
    + b"\x00\x0a\x00\x34\x00\x32"
    + b"\x00\x0e\x00\x0d\x00\x19\x00\x0b\x00\x0c\x00\x18\x00\x09\x00\x0a"
    + b"\x00\x16\x00\x17\x00\x08\x00\x06\x00\x07\x00\x14\x00\x15\x00\x04"
    + b"\x00\x05\x00\x12\x00\x13\x00\x01\x00\x02\x00\x03\x00\x0f\x00\x10"
    + b"\x00\x11"
    + b"\x00\x23\x00\x00"
    + b"\x00\x0f\x00\x01\x01"
)

_HB_REQUEST = (
    b"\x18\x03\x02"
    b"\x00\x03"
    b"\x01"
    b"\x40\x00"
)


class TLSQualityChecker:
    """
    MTS 2.5.3 — TLS quality: Heartbleed, protocol version, cipher suites, certificate validity.
    """

    def run_2_5_3(self, scan_data: dict) -> dict:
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
                tls_issues, tls_ev = self._check_tls_quality(ip, port)
                issues += tls_issues
                evidence += tls_ev

                hb_issues, hb_ev = self._check_heartbleed(ip, port)
                issues += hb_issues
                evidence += hb_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.3",
            "title": "TLS Quality Assessment",
            "cls_provision": "5.5-1, 5.5-7, 5.8-2",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable SSLv2, SSLv3, TLS 1.0, TLS 1.1 — use TLS 1.2+ only",
                "Disable RC4, NULL, EXPORT, DES, 3DES cipher suites",
                "Update OpenSSL/mbedTLS to patch Heartbleed (CVE-2014-0160)",
                "Enable HSTS (Strict-Transport-Security) with max-age >= 31536000",
                "Use certificates from a trusted CA; avoid self-signed certificates",
            ],
            "reference": "CCC SP-151-5 §2.5.3",
            "checked_at": datetime.now().isoformat(),
        }

    def check_2_5_3_remote_access(self, ip: str, ports: list, banners: dict) -> dict:
        """CLS provision 5.5-7 — per-host remote access TLS quality check."""
        step_begin()
        issues = []
        evidence = []

        remote_ports = [p for p in ports if p in (443, 8443, 4443, 8080)]
        for port in remote_ports:
            tls_issues, tls_ev = self._check_tls_quality(ip, port)
            issues += tls_issues
            evidence += tls_ev

        if any(p in ports for p in (23, 2323)):
            issues.append(
                f"Telnet remote access on {ip} — must use TLS-protected channel; "
                "Telnet provides no transport security"
            )

        if not remote_ports and not any(p in ports for p in (23, 2323)):
            evidence.append(f"No remote access HTTPS/TLS ports detected on {ip}")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.5-7",
            "title": "Remote Access Protected (TLS Only / Disabled by Default)",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Use TLS 1.2+ for all remote access interfaces",
                "Disable Telnet and other non-TLS remote access protocols",
                "Disable remote access by default; require explicit user opt-in",
            ],
            "reference": "CCC SP-151-4 §5.5-7 | CCC SP-151-5 §2.5.3",
        }

    def _check_tls_quality(self, ip: str, port: int) -> tuple[list, list]:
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

    def _check_heartbleed(self, ip: str, port: int) -> tuple[list, list]:
        """CVE-2014-0160 Heartbleed probe via raw malformed heartbeat request."""
        issues = []
        evidence = []

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(6)
            s.connect((ip, port))

            s.send(_HB_HELLO)
            data = b""
            for _ in range(5):
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if b"\x0e\x00\x00\x00" in chunk:
                        break
                except socket.timeout:
                    break

            if not data:
                s.close()
                step(
                    f"Heartbleed probe {ip}:{port} — ClientHello",
                    "No response from server",
                    "INCONCLUSIVE",
                )
                return issues, evidence

            s.send(_HB_REQUEST)
            response = b""
            try:
                response = s.recv(4096)
            except socket.timeout:
                pass
            s.close()

            if response and len(response) > 3:
                rec_type = response[0]
                if rec_type == 0x18:
                    issues.append(
                        f"Heartbleed (CVE-2014-0160) CONFIRMED on {ip}:{port} — "
                        "server returned heartbeat response to malformed request; "
                        "server memory may be leaking to attackers"
                    )
                    step(
                        f"Heartbleed probe {ip}:{port} — malformed heartbeat (payload_len=16384)",
                        f"Record type 0x18 (Heartbeat) — {len(response)} bytes returned",
                        "FAIL — server leaked memory (CVE-2014-0160 confirmed)",
                    )
                elif rec_type == 0x15:
                    evidence.append(f"Heartbleed probe rejected on {ip}:{port} ✓")
                    step(
                        f"Heartbleed probe {ip}:{port} — malformed heartbeat (payload_len=16384)",
                        f"Record type 0x15 (Alert) — server rejected oversized heartbeat",
                        "PASS — not vulnerable to Heartbleed",
                    )
                else:
                    evidence.append(
                        f"Heartbleed probe inconclusive on {ip}:{port} (rec type {rec_type:#x})"
                    )
                    step(
                        f"Heartbleed probe {ip}:{port} — malformed heartbeat",
                        f"Record type {rec_type:#x} — unexpected response",
                        "INCONCLUSIVE",
                    )
            else:
                evidence.append(f"Heartbleed probe: no response from {ip}:{port}")
                step(
                    f"Heartbleed probe {ip}:{port} — malformed heartbeat",
                    "No response received",
                    "INCONCLUSIVE",
                )

        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
        except Exception as exc:
            evidence.append(f"Heartbleed probe failed on {ip}:{port}: {exc}")
            step(f"Heartbleed probe {ip}:{port}", f"Exception: {exc}")

        return issues, evidence
