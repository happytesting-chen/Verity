"""
MTS 2.4.1 — Secure Firmware Update Channel

Test ID: 2.4.1
MTS Reference: CLS SP-151-5 §2.4.1
Description:
    Verify that the firmware update channel uses a secure, encrypted transport
    (HTTPS/TLS) and that the update server certificate is valid. Checks that
    the update URL uses HTTPS, that TLS 1.2 or higher is negotiated, that
    cipher suites do not include RC4/NULL/EXPORT/DES/3DES, and that the
    server certificate is not expired. Also verifies the server does not serve
    content over plain HTTP without redirecting to HTTPS.

Dependencies: None. Requires the update_url from the device's update mechanism
    (admin UI, network capture, or firmware/update daemon config).
"""

import ssl
import socket
import logging
import urllib.request
import urllib.error
from datetime import datetime, timezone

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

WEAK_PROTOCOLS = {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"}
WEAK_CIPHER_KEYWORDS = [
    "RC4", "NULL", "EXPORT", "DES-CBC3", "DES-CBC", "IDEA", "MD5", "ANON", "ADH", "AECDH",
]


class ChannelSecurityChecker:
    """
    MTS 2.4.1 — Verify firmware update channel uses secure transport (TLS).
    """

    def run_2_4_1(self, update_url: str | None = None) -> dict:
        """
        Run secure update channel check.

        Args:
            update_url: The URL used for firmware update checks or downloads.
        """
        step_begin()
        if not update_url:
            return self._manual_result(
                "update_url not provided — capture firmware update traffic or "
                "inspect update daemon config to locate the update server URL"
            )

        issues = []
        evidence = []

        if update_url.startswith("http://"):
            issues.append(
                f"Firmware update URL uses plain HTTP: {update_url} — "
                "update channel must use HTTPS (TLS) per CLS 2.4.1"
            )
            step(
                f"Protocol check — {update_url}",
                "URL uses http:// (no TLS)",
                "FAIL — plaintext update channel",
            )
            return {
                "test_id": "2.4.1",
                "section": "2.4",
                "section_label": "Firmware Update",
                "title": "Secure Firmware Update Channel",
                "cls_provision": "5.3-7",
                "result": "FAIL",
                "issues": issues,
                "evidence": [f"Update URL: {update_url}"],
                "test_steps": step_end(),
                "remediation": self._remediation(),
                "reference": "CCC SP-151-5 §2.4.1",
                "checked_at": datetime.now().isoformat(),
            }

        evidence.append(f"Update URL uses HTTPS: {update_url} ✓")

        try:
            from urllib.parse import urlparse
            parsed = urlparse(update_url)
            host = parsed.hostname
            port = parsed.port or 443
        except Exception as exc:
            return self._manual_result(f"Could not parse update_url: {exc}")

        tls_issues, tls_evidence = self._check_tls(host, port, update_url)
        issues += tls_issues
        evidence += tls_evidence

        redir_issues, redir_evidence = self._check_http_redirect(host, port)
        issues += redir_issues
        evidence += redir_evidence

        result = "FAIL" if issues else "PASS"
        return {
            "test_id": "2.4.1",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Secure Firmware Update Channel",
            "cls_provision": "5.3-7",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": self._remediation(),
            "reference": "CCC SP-151-5 §2.4.1",
            "checked_at": datetime.now().isoformat(),
        }

    def check_2_4_1_network(self, ip: str, ports: list, banners: dict) -> dict:
        """CLS provision 5.3-7 — per-host encrypted update channel network check."""
        step_begin()
        issues = []
        evidence = []

        update_keywords = ("update", "firmware", "upgrade", "ota")
        for port, banner in banners.items():
            if any(kw in banner.lower() for kw in update_keywords):
                if port == 80:
                    issues.append(
                        f"HTTP port 80 on {ip} banner suggests update functionality: "
                        f"'{banner[:80]}' — firmware update must use HTTPS"
                    )
                    step(f"Banner {ip}:80", banner[:80], "FAIL — cleartext update indicator")
                else:
                    evidence.append(
                        f"Port {port} on {ip} banner mentions update: '{banner[:80]}'"
                    )

        has_http_only = 80 in ports and not any(p in ports for p in (443, 8443))
        if has_http_only:
            issues.append(
                f"Only HTTP (port 80) available on {ip}, no HTTPS detected — "
                "if firmware updates are served here, the channel is insecure"
            )

        if not issues:
            evidence.append(
                f"No cleartext update channel indicators on {ip} — "
                "full verification requires capturing firmware update traffic"
            )

        result = "FAIL" if issues else "MANUAL"
        return {
            "provision": "5.3-7",
            "title": "Encrypted Firmware Update Channel",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Use HTTPS (TLS 1.2+) for all firmware update channels",
                "Verify update server certificate is from a trusted CA",
                "Capture update traffic with Wireshark to confirm HTTPS is used",
            ],
            "reference": "CCC SP-151-4 §5.3-7 | CCC SP-151-5 §2.4.1",
        }

    def _check_tls(self, host: str, port: int, url: str) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    proto = ssock.version()
                    cipher_name, proto_ver, bits = ssock.cipher()
                    cert = ssock.getpeercert()

                    evidence.append(
                        f"TLS handshake succeeded: {proto}, cipher: {cipher_name} ({bits}-bit)"
                    )
                    step(
                        f"TLS handshake {host}:{port}",
                        f"Protocol: {proto} | Cipher: {cipher_name} ({bits}-bit)",
                    )

                    if proto in WEAK_PROTOCOLS or proto_ver in WEAK_PROTOCOLS:
                        issues.append(
                            f"Weak TLS protocol negotiated: {proto} — "
                            "minimum TLS 1.2 required for firmware update channel"
                        )
                    else:
                        evidence.append(f"TLS protocol: {proto} ✓")

                    for kw in WEAK_CIPHER_KEYWORDS:
                        if kw in cipher_name.upper():
                            issues.append(
                                f"Weak cipher suite negotiated: {cipher_name} — "
                                f"contains deprecated algorithm '{kw}'"
                            )
                            break
                    else:
                        evidence.append(f"Cipher suite: {cipher_name} ✓")

                    if cert:
                        not_after = cert.get("notAfter", "")
                        if not_after:
                            try:
                                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                                expiry = expiry.replace(tzinfo=timezone.utc)
                                now = datetime.now(timezone.utc)
                                if expiry < now:
                                    issues.append(
                                        f"TLS certificate EXPIRED on {not_after} — "
                                        "firmware update server certificate must be valid"
                                    )
                                else:
                                    days_left = (expiry - now).days
                                    evidence.append(
                                        f"Certificate valid, expires {not_after} "
                                        f"({days_left} days remaining) ✓"
                                    )
                            except ValueError:
                                evidence.append(f"Certificate expiry: {not_after}")

                        subject = dict(x[0] for x in cert.get("subject", []))
                        cn = subject.get("commonName", "")
                        if cn:
                            evidence.append(f"Certificate CN: {cn}")

        except ssl.SSLCertVerificationError as exc:
            issues.append(
                f"TLS certificate verification failed for {host}:{port} — {exc} — "
                "firmware update server must present a valid, trusted certificate"
            )
        except ssl.SSLError as exc:
            issues.append(f"TLS error connecting to {host}:{port} — {exc}")
        except (socket.timeout, ConnectionRefusedError, OSError) as exc:
            evidence.append(
                f"Could not connect to {host}:{port} — {exc} (host may be unreachable)"
            )

        return issues, evidence

    def _check_http_redirect(self, host: str, port: int) -> tuple[list, list]:
        issues = []
        evidence = []

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        opener = urllib.request.build_opener(NoRedirect())
        try:
            req = urllib.request.Request(
                f"http://{host}/", headers={"User-Agent": "Mozilla/5.0"}
            )
            try:
                resp = opener.open(req, timeout=4)
                step(f"GET http://{host}/", "HTTP 200 — no redirect to HTTPS")
                issues.append(
                    f"Firmware update server {host} serves content over plain HTTP (200) — "
                    "should redirect HTTP → HTTPS"
                )
            except urllib.error.HTTPError as e:
                loc = e.headers.get("Location", "")
                step(f"GET http://{host}/", f"HTTP {e.code} Location: {loc}")
                if e.code in (301, 302, 307, 308):
                    if loc.startswith("https://"):
                        evidence.append(f"HTTP → HTTPS redirect in place on {host} ✓")
                    else:
                        issues.append(
                            f"HTTP redirect on {host} does not redirect to HTTPS: Location: {loc}"
                        )
                elif e.code == 403:
                    evidence.append(f"HTTP on {host} returns 403 — not serving plaintext content ✓")
                else:
                    evidence.append(f"HTTP on {host} returns {e.code}")
        except Exception as exc:
            step(f"GET http://{host}/", f"Exception: {exc}")

        return issues, evidence

    @staticmethod
    def _remediation() -> list[str]:
        return [
            "Use HTTPS (TLS 1.2+) exclusively for the firmware update channel",
            "Obtain a certificate from a trusted CA (not self-signed) for the update server",
            "Disable HTTP on the update server or enforce HTTP → HTTPS redirect",
            "Configure TLS to disable SSLv3, TLS 1.0, TLS 1.1 and weak ciphers (RC4, DES, NULL)",
            "Pin the update server certificate in the firmware to prevent MitM",
        ]

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.4.1",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Secure Firmware Update Channel",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "remediation": [
                "Capture firmware update traffic with Wireshark or mitmproxy",
                "Inspect update daemon binary / config for update server URL",
                "Check vendor admin UI for firmware update URL",
            ],
            "reference": "CCC SP-151-5 §2.4.1",
            "checked_at": datetime.now().isoformat(),
        }
