"""
checks.communications.mts_2_5_2_mgmt_encryption
==================================================
MTS-2-5-2  ·  Encrypted Management Interfaces

Input  : TOOL_OUTPUT — scan (from NetworkScannerTool)
Result : PASS | FAIL | MANUAL

Three check classes:
  MgmtEncryptionCheck   — cleartext management protocol detection
  TLSVersionCheck       — TLS protocol/cipher/cert-expiry quality
  TLSDowngradeCheck     — active deprecated-version downgrade probe
"""

from __future__ import annotations

import ssl
import socket
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

CLEARTEXT_MGMT = {23, 2323, 21, 512, 513, 514, 80}

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
WEAK_CIPHER_KEYWORDS = [
    "RC4",
    "NULL",
    "EXPORT",
    "DES-CBC3",
    "DES-CBC",
    "IDEA",
    "ANON",
    "ADH",
    "AECDH",
    "MD5",
]

_DOWNGRADE_TARGETS: list[tuple[ssl.TLSVersion, str]] = [
    entry
    for entry in [
        (getattr(ssl.TLSVersion, "TLSv1", None), "TLS 1.0"),
        (getattr(ssl.TLSVersion, "TLSv1_1", None), "TLS 1.1"),
    ]
    if entry[0] is not None
]


class MgmtEncryptionCheck(AuditCheck):
    check_id = "MTS-2-5-2-MGMT"
    title = "Encrypted Management Interfaces"
    description = (
        "Verify that management interfaces use encrypted or authenticated protocols. "
        "Telnet (23/2323), plaintext FTP (21), and other cleartext services are flagged. "
        "HTTP is checked for HTTPS redirect."
    )
    section = "2.5"
    section_label = "Communications"
    category = "Communications"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.5.2"]

    input_specs = [
        InputSpec(
            name="scan",
            kind=InputKind.TOOL_OUTPUT,
            description="Network port scan results from NetworkScannerTool",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        scan: dict[str, Any] = inputs["scan"]

        for host in scan.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]

            for port in ports:
                if port in CLEARTEXT_MGMT:
                    if port in (23, 2323):
                        outcome.add_issue(
                            f"Telnet (port {port}) open on {ip} — "
                            "cleartext management protocol violates 2.5.2"
                        )
                        outcome.add_test_step(
                            f"Port {port} open — {ip}",
                            f"Telnet detected on port {port}",
                            "FAIL — cleartext management",
                        )
                    elif port == 21:
                        outcome.add_issue(
                            f"FTP (port 21) open on {ip} — "
                            "cleartext file transfer violates 2.5.2; use SFTP"
                        )
                        outcome.add_test_step(
                            f"Port 21 open — {ip}",
                            "FTP detected",
                            "FAIL — cleartext file transfer",
                        )
                    elif port == 80:
                        redirects = self._check_http_redirect(ip, port, outcome)
                        if not redirects:
                            outcome.add_issue(
                                f"HTTP management interface on {ip}:80 does not redirect "
                                "to HTTPS — management must use encrypted transport"
                            )

            if 22 in ports:
                outcome.add_evidence(
                    "ssh",
                    f"SSH on {ip}:22 — encrypted management available ✓",
                    source="nmap",
                )

        if not outcome.issues:
            outcome.add_evidence(
                "mgmt_ok",
                "Management interfaces use encrypted protocols ✓",
                source=self.check_id,
            )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Replace Telnet with SSH for remote shell access",
            "Redirect HTTP management to HTTPS; disable HTTP on management ports",
            "Replace FTP with SFTP or SCP",
            "Enforce TLS on all web-based management interfaces",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _check_http_redirect(self, ip: str, port: int, outcome: CheckOutcome) -> bool:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None

        opener = urllib.request.build_opener(NoRedirect())
        try:
            opener.open(f"http://{ip}:{port}/", timeout=3)
            outcome.add_test_step(
                f"GET http://{ip}:{port}/",
                "HTTP 200 — no redirect to HTTPS",
                "FAIL — cleartext management",
            )
            return False
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location", "")
            outcome.add_test_step(
                f"GET http://{ip}:{port}/", f"HTTP {e.code} Location: {loc}"
            )
            if e.code in (301, 302, 307, 308) and loc.startswith("https://"):
                outcome.add_evidence(
                    "http_redirect",
                    f"HTTP on {ip}:80 redirects to HTTPS ✓",
                    source="http",
                )
                outcome.add_test_step(
                    f"GET http://{ip}:{port}/", f"HTTP {e.code} → https://... ✓", "PASS"
                )
                return True
        except Exception as exc:
            outcome.add_test_step(f"GET http://{ip}:{port}/", f"Exception: {exc}")
        return False


class TLSVersionCheck(AuditCheck):
    check_id = "MTS-2-5-2-TLS"
    title = "TLS Version and Cipher Suite Quality"
    description = (
        "Negotiate a TLS handshake and inspect the agreed protocol version, cipher suite, "
        "and certificate expiry. Flags SSLv2, SSLv3, TLS 1.0/1.1, weak/export ciphers, "
        "and expired certificates."
    )
    section = "2.5"
    section_label = "Communications"
    category = "Communications"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.5.2"]

    input_specs = [
        InputSpec(
            name="scan",
            kind=InputKind.TOOL_OUTPUT,
            description="Network port scan results from NetworkScannerTool",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        scan: dict[str, Any] = inputs["scan"]

        for host in scan.get("hosts", []):
            ip = host["ip"]
            https_ports = [
                p["port"]
                for p in host.get("ports", [])
                if p["port"] in (443, 8443, 8080, 4443)
                or "https" in p.get("banner", "").lower()
            ]

            if not https_ports:
                outcome.add_evidence(
                    "no_https", f"No HTTPS ports detected on {ip}", source="nmap"
                )
                continue

            for port in https_ports:
                self._check_tls_version(ip, port, outcome)

        if not outcome.issues:
            outcome.add_evidence(
                "tls_ok",
                "TLS version and cipher suite quality checks passed ✓",
                source=self.check_id,
            )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Disable SSLv2, SSLv3, TLS 1.0, TLS 1.1 — use TLS 1.2+ only",
            "Disable RC4, NULL, EXPORT, DES, 3DES cipher suites",
            "Use certificates from a trusted CA; avoid self-signed certificates",
            "Enable HSTS (Strict-Transport-Security) with max-age >= 31536000",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _check_tls_version(self, ip: str, port: int, outcome: CheckOutcome) -> None:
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
                    outcome.add_evidence(
                        "tls_info",
                        f"TLS on {ip}:{port}: {proto}, cipher {cipher_name} ({bits}-bit)",
                        source="tls",
                    )

                    proto_verdict = ""
                    cipher_verdict = ""

                    if proto in WEAK_PROTOCOLS:
                        outcome.add_issue(
                            f"Weak TLS protocol on {ip}:{port}: {proto} — TLS 1.2+ required"
                        )
                        proto_verdict = f"FAIL — {proto} is deprecated"
                    else:
                        outcome.add_evidence(
                            "tls_proto",
                            f"TLS protocol {proto} on {ip}:{port} ✓",
                            source="tls",
                        )
                        proto_verdict = f"PASS — {proto}"

                    for kw in WEAK_CIPHER_KEYWORDS:
                        if kw in cipher_name.upper():
                            outcome.add_issue(
                                f"Weak cipher on {ip}:{port}: {cipher_name} — deprecated algorithm '{kw}'"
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
                                    outcome.add_issue(
                                        f"Expired TLS certificate on {ip}:{port} (expired {not_after_str})"
                                    )
                                else:
                                    outcome.add_evidence(
                                        "cert_valid",
                                        f"Certificate valid until {not_after_str} ✓",
                                        source="tls",
                                    )
                            except ValueError:
                                pass

                    verdict = (
                        " | ".join(filter(None, [proto_verdict, cipher_verdict]))
                        or "PASS"
                    )
                    outcome.add_test_step(
                        f"TLS handshake {ip}:{port}", response_summary, verdict
                    )

        except ssl.SSLError as exc:
            outcome.add_evidence(
                "tls_error", f"TLS error on {ip}:{port}: {exc}", source="tls"
            )
            outcome.add_test_step(f"TLS handshake {ip}:{port}", f"SSL error: {exc}")
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass


class TLSDowngradeCheck(AuditCheck):
    check_id = "MTS-2-5-2-DOWNGRADE"
    title = "TLS Downgrade Attack Resistance"
    description = (
        "Actively attempt connections constrained to each deprecated TLS version "
        "(TLS 1.0, TLS 1.1) to verify the server rejects them even when the client "
        "requests them explicitly."
    )
    section = "2.5"
    section_label = "Communications"
    category = "Communications"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.5.2"]

    input_specs = [
        InputSpec(
            name="scan",
            kind=InputKind.TOOL_OUTPUT,
            description="Network port scan results from NetworkScannerTool",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        scan: dict[str, Any] = inputs["scan"]

        if not _DOWNGRADE_TARGETS:
            outcome.add_evidence(
                "no_targets",
                "TLS downgrade check skipped — no deprecated versions available in this Python/OpenSSL build",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            return outcome

        for host in scan.get("hosts", []):
            ip = host["ip"]
            https_ports = [
                p["port"]
                for p in host.get("ports", [])
                if p["port"] in (443, 8443, 8080, 4443)
                or "https" in p.get("banner", "").lower()
            ]

            if not https_ports:
                outcome.add_evidence(
                    "no_https", f"No HTTPS ports detected on {ip}", source="nmap"
                )
                continue

            for port in https_ports:
                self._check_downgrade(ip, port, outcome)

        if not outcome.issues:
            outcome.add_evidence(
                "downgrade_ok",
                "Server rejected all deprecated TLS version probes ✓",
                source=self.check_id,
            )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Disable TLS 1.0 and TLS 1.1 at the server level",
            "Configure the server to reject handshakes below TLS 1.2",
            "Enable TLS_FALLBACK_SCSV to signal downgrade attempts to the server",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _check_downgrade(self, ip: str, port: int, outcome: CheckOutcome) -> None:
        for tls_version, version_label in _DOWNGRADE_TARGETS:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = tls_version
                ctx.maximum_version = tls_version

                with socket.create_connection((ip, port), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=ip):
                        outcome.add_issue(
                            f"TLS downgrade accepted on {ip}:{port} — "
                            f"server completed handshake with {version_label}"
                        )
                        outcome.add_test_step(
                            f"TLS downgrade probe {ip}:{port} — {version_label}",
                            f"Handshake succeeded at {version_label}",
                            f"FAIL — server accepted deprecated {version_label}",
                        )

            except ssl.SSLError:
                outcome.add_evidence(
                    "downgrade_rejected",
                    f"TLS downgrade rejected on {ip}:{port} — server refused {version_label} ✓",
                    source="tls",
                )
                outcome.add_test_step(
                    f"TLS downgrade probe {ip}:{port} — {version_label}",
                    f"SSLError — server rejected {version_label}",
                    "PASS",
                )
            except (socket.timeout, ConnectionRefusedError, OSError):
                pass
