"""
checks.firmware_update.mts_2_4_1_channel_security
==================================================
MTS-2-4-1  ·  Secure Firmware Update Channel

Input  : CONTEXT — update_url (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import ssl
import socket
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

WEAK_PROTOCOLS = {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"}
WEAK_CIPHER_KEYWORDS = [
    "RC4",
    "NULL",
    "EXPORT",
    "DES-CBC3",
    "DES-CBC",
    "IDEA",
    "MD5",
    "ANON",
    "ADH",
    "AECDH",
]


class ChannelSecurityCheck(AuditCheck):
    check_id = "MTS-2-4-1"
    title = "Secure Firmware Update Channel"
    description = (
        "Verify that the firmware update channel uses a secure, encrypted transport (HTTPS/TLS). "
        "Checks that the update URL uses HTTPS, TLS 1.2+ is negotiated, cipher suites are strong, "
        "the certificate is not expired, and the server does not serve content over plain HTTP."
    )
    section = "2.4"
    section_label = "Firmware Update"
    category = "FirmwareUpdate"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.4.1"]

    input_specs = [
        InputSpec(
            name="update_url",
            kind=InputKind.CONTEXT,
            description="The URL used for firmware update checks or downloads",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        update_url: str = inputs["update_url"]

        if update_url.startswith("http://"):
            outcome.add_issue(
                f"Firmware update URL uses plain HTTP: {update_url} — "
                "update channel must use HTTPS (TLS) per CLS 2.4.1"
            )
            outcome.add_evidence(
                "url", f"Update URL: {update_url}", source=self.check_id
            )
            outcome.add_test_step(
                f"Protocol check — {update_url}",
                "URL uses http:// (no TLS)",
                "FAIL — plaintext update channel",
            )
            outcome.result = CheckResult.FAIL
            self._add_remediation(outcome)
            return outcome

        outcome.add_evidence(
            "https_ok", f"Update URL uses HTTPS: {update_url} ✓", source=self.check_id
        )

        try:
            parsed = urlparse(update_url)
            host = parsed.hostname
            port = parsed.port or 443
        except Exception as exc:
            outcome.add_evidence(
                "parse_error",
                f"Could not parse update_url: {exc}",
                source=self.check_id,
            )
            outcome.result = CheckResult.PARTIAL
            return outcome

        self._check_tls(host, port, outcome)
        self._check_http_redirect(host, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _check_tls(self, host: str, port: int, outcome: CheckOutcome) -> None:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    proto = ssock.version()
                    cipher_name, proto_ver, bits = ssock.cipher()
                    cert = ssock.getpeercert()

                    outcome.add_evidence(
                        "tls_ok",
                        f"TLS handshake succeeded: {proto}, cipher: {cipher_name} ({bits}-bit)",
                        source="tls",
                    )
                    outcome.add_test_step(
                        f"TLS handshake {host}:{port}",
                        f"Protocol: {proto} | Cipher: {cipher_name} ({bits}-bit)",
                    )

                    if proto in WEAK_PROTOCOLS or (
                        proto_ver and proto_ver in WEAK_PROTOCOLS
                    ):
                        outcome.add_issue(
                            f"Weak TLS protocol negotiated: {proto} — minimum TLS 1.2 required for firmware update channel"
                        )
                    else:
                        outcome.add_evidence(
                            "tls_proto", f"TLS protocol: {proto} ✓", source="tls"
                        )

                    for kw in WEAK_CIPHER_KEYWORDS:
                        if kw in cipher_name.upper():
                            outcome.add_issue(
                                f"Weak cipher suite negotiated: {cipher_name} — contains deprecated algorithm '{kw}'"
                            )
                            break
                    else:
                        outcome.add_evidence(
                            "cipher_ok", f"Cipher suite: {cipher_name} ✓", source="tls"
                        )

                    if cert:
                        not_after = cert.get("notAfter", "")
                        if not_after:
                            try:
                                expiry = datetime.strptime(
                                    not_after, "%b %d %H:%M:%S %Y %Z"
                                )
                                expiry = expiry.replace(tzinfo=timezone.utc)
                                now = datetime.now(timezone.utc)
                                if expiry < now:
                                    outcome.add_issue(
                                        f"TLS certificate EXPIRED on {not_after} — firmware update server certificate must be valid"
                                    )
                                else:
                                    days_left = (expiry - now).days
                                    outcome.add_evidence(
                                        "cert_valid",
                                        f"Certificate valid, expires {not_after} ({days_left} days remaining) ✓",
                                        source="tls",
                                    )
                            except ValueError:
                                outcome.add_evidence(
                                    "cert_expiry",
                                    f"Certificate expiry: {not_after}",
                                    source="tls",
                                )

                        subject = dict(x[0] for x in cert.get("subject", []))
                        cn = subject.get("commonName", "")
                        if cn:
                            outcome.add_evidence(
                                "cert_cn", f"Certificate CN: {cn}", source="tls"
                            )

        except ssl.SSLCertVerificationError as exc:
            outcome.add_issue(
                f"TLS certificate verification failed for {host}:{port} — {exc} — firmware update server must present a valid, trusted certificate"
            )
        except ssl.SSLError as exc:
            outcome.add_issue(f"TLS error connecting to {host}:{port} — {exc}")
        except (socket.timeout, ConnectionRefusedError, OSError) as exc:
            outcome.add_evidence(
                "connect_error",
                f"Could not connect to {host}:{port} — {exc} (host may be unreachable)",
                source="tls",
            )

    def _check_http_redirect(self, host: str, outcome: CheckOutcome) -> None:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        opener = urllib.request.build_opener(NoRedirect())
        try:
            req = urllib.request.Request(
                f"http://{host}/", headers={"User-Agent": "Mozilla/5.0"}
            )
            try:
                opener.open(req, timeout=4)
                outcome.add_test_step(
                    f"GET http://{host}/", "HTTP 200 — no redirect to HTTPS"
                )
                outcome.add_issue(
                    f"Firmware update server {host} serves content over plain HTTP (200) — should redirect HTTP → HTTPS"
                )
            except urllib.error.HTTPError as e:
                loc = e.headers.get("Location", "")
                outcome.add_test_step(
                    f"GET http://{host}/", f"HTTP {e.code} Location: {loc}"
                )
                if e.code in (301, 302, 307, 308):
                    if loc.startswith("https://"):
                        outcome.add_evidence(
                            "http_redirect",
                            f"HTTP → HTTPS redirect in place on {host} ✓",
                            source="http",
                        )
                    else:
                        outcome.add_issue(
                            f"HTTP redirect on {host} does not redirect to HTTPS: Location: {loc}"
                        )
                elif e.code == 403:
                    outcome.add_evidence(
                        "http_403",
                        f"HTTP on {host} returns 403 — not serving plaintext content ✓",
                        source="http",
                    )
                else:
                    outcome.add_evidence(
                        "http_other", f"HTTP on {host} returns {e.code}", source="http"
                    )
        except Exception as exc:
            outcome.add_test_step(f"GET http://{host}/", f"Exception: {exc}")

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Use HTTPS (TLS 1.2+) exclusively for the firmware update channel",
            "Obtain a certificate from a trusted CA (not self-signed) for the update server",
            "Disable HTTP on the update server or enforce HTTP → HTTPS redirect",
            "Configure TLS to disable SSLv3, TLS 1.0, TLS 1.1 and weak ciphers (RC4, DES, NULL)",
            "Pin the update server certificate in the firmware to prevent MitM",
        ]:
            outcome.add_remediation(rem)
