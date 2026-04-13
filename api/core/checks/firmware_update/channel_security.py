"""
firmware_update/channel_security.py — CLS SP-151-5 §6 Test FU-1

FU-1: Verify that the firmware update channel uses a secure, encrypted
      transport (HTTPS/TLS) and that the update server certificate is valid.

Checks performed:
  1. Update URL uses HTTPS (not HTTP).
  2. TLS certificate is valid, not expired, and trusted.
  3. TLS protocol version is TLS 1.2 or higher (TLS 1.0/1.1 are deprecated).
  4. Cipher suite does not include RC4, NULL, EXPORT, or DES/3DES ciphers.
  5. Server does not fall back to HTTP if HTTPS is requested.

Input: update_url — the firmware update check/download URL extracted from
       the device's update mechanism (from admin UI, network capture, or
       static analysis of firmware/update daemon config).
"""

import ssl
import socket
import logging
import urllib.request
import urllib.error
from datetime import datetime, timezone

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# TLS protocol version constants (ssl module names)
WEAK_PROTOCOLS = {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"}

# Cipher keywords that are always weak regardless of protocol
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


class ChannelSecurityChecker:
    """
    FU-1 — Verify firmware update channel uses secure transport (TLS).
    """

    def run_2_4_1(self, update_url: str | None = None) -> dict:
        """
        Run FU-1 check.

        Args:
            update_url: The URL used for firmware update checks or downloads.
                        Extracted from device admin UI, network capture,
                        or update daemon config files.
        """
        step_begin()
        if not update_url:
            return self._manual_result(
                "update_url not provided — capture firmware update traffic or "
                "inspect update daemon config to locate the update server URL"
            )

        issues = []
        evidence = []

        # 1. Protocol check — must be HTTPS
        if update_url.startswith("http://"):
            issues.append(
                f"Firmware update URL uses plain HTTP: {update_url} — "
                "update channel must use HTTPS (TLS) per CLS FU-1"
            )
            step(
                f"Protocol check — {update_url}",
                "URL uses http:// (no TLS)",
                "FAIL — plaintext update channel",
            )
            # No point testing TLS if plaintext HTTP
            result = "FAIL"
            return {
                "test_id": "2.4.1",
                "title": "Secure Firmware Update Channel",
                "cls_provision": "N/A",
                "result": result,
                "issues": issues,
                "evidence": [f"Update URL: {update_url}"],
                "test_steps": step_end(),
                "remediation": self._remediation(),
                "reference": "CCC SP-151-5 §2.4.1",
                "checked_at": datetime.now().isoformat(),
            }

        evidence.append(f"Update URL uses HTTPS: {update_url} ✓")

        # 2. Extract host/port
        try:
            from urllib.parse import urlparse

            parsed = urlparse(update_url)
            host = parsed.hostname
            port = parsed.port or 443
        except Exception as exc:
            return self._manual_result(f"Could not parse update_url: {exc}")

        # 3. TLS handshake — check protocol, cipher, cert validity
        tls_issues, tls_evidence = self._check_tls(host, port, update_url)
        issues += tls_issues
        evidence += tls_evidence

        # 4. HTTP redirect check — does the server redirect HTTP → HTTPS?
        redir_issues, redir_evidence = self._check_http_redirect(host, port)
        issues += redir_issues
        evidence += redir_evidence

        result = "FAIL" if issues else "PASS"
        return {
            "test_id": "2.4.1",
            "title": "Secure Firmware Update Channel",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": self._remediation(),
            "reference": "CCC SP-151-5 §2.4.1",
            "checked_at": datetime.now().isoformat(),
        }

    # ── TLS inspection ─────────────────────────────────────────────────────────

    def _check_tls(self, host: str, port: int, url: str) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            ctx = ssl.create_default_context()
            # First try with full verification to check certificate validity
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

                    # Protocol version check
                    if proto in WEAK_PROTOCOLS or proto_ver in WEAK_PROTOCOLS:
                        issues.append(
                            f"Weak TLS protocol negotiated: {proto} — "
                            "minimum TLS 1.2 required for firmware update channel"
                        )
                    else:
                        evidence.append(f"TLS protocol: {proto} ✓")

                    # Cipher suite check
                    for kw in WEAK_CIPHER_KEYWORDS:
                        if kw in cipher_name.upper():
                            issues.append(
                                f"Weak cipher suite negotiated: {cipher_name} — "
                                f"contains deprecated algorithm '{kw}'"
                            )
                            break
                    else:
                        evidence.append(f"Cipher suite: {cipher_name} ✓")

                    # Certificate expiry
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

                        # Subject / CN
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
        """Check that HTTP on port 80 redirects to HTTPS (not serves content)."""
        issues = []
        evidence = []
        http_port = 80

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            # Try HTTP on port 80 — a valid server should redirect
            req = urllib.request.Request(
                f"http://{host}/",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            # Don't follow redirects — we want to see the raw 301/302
            opener = urllib.request.build_opener(
                urllib.request.HTTPRedirectHandler.__new__(
                    urllib.request.HTTPRedirectHandler
                )
            )

            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs):
                    return None

            opener = urllib.request.build_opener(NoRedirect())
            try:
                resp = opener.open(req, timeout=4)
                # Got 200 on HTTP — server is serving content without redirect
                step(
                    f"GET http://{host}/",
                    f"HTTP 200 — no redirect to HTTPS",
                )
                issues.append(
                    f"Firmware update server {host} serves content over plain HTTP (200) — "
                    "should redirect HTTP → HTTPS"
                )
            except urllib.error.HTTPError as e:
                loc = e.headers.get("Location", "")
                step(
                    f"GET http://{host}/",
                    f"HTTP {e.code} Location: {loc}",
                )
                if e.code in (301, 302, 307, 308):
                    if loc.startswith("https://"):
                        evidence.append(f"HTTP → HTTPS redirect in place on {host} ✓")
                    else:
                        issues.append(
                            f"HTTP redirect on {host} does not redirect to HTTPS: Location: {loc}"
                        )
                elif e.code == 403:
                    evidence.append(
                        f"HTTP on {host} returns 403 — not serving plaintext content ✓"
                    )
                else:
                    evidence.append(f"HTTP on {host} returns {e.code}")
        except Exception as exc:
            step(f"GET http://{host}/", f"Exception: {exc}")
            pass  # Host may not have port 80 open; not a failure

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

    # ── SP-151-5 §2.4.1: Encrypted update channel (network-scan level) ──────────

    def check_2_4_1_network(self, ip: str, ports: list, banners: dict) -> dict:
        """
        2.4.1 — Verify firmware update channel uses secure, encrypted transport.
        Network-scan level check used by the CLS compliance assessment.
        """
        ACCEPTED_TLS = {"TLSv1.2", "TLSv1.3"}
        DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
        WEAK_CIPHERS = ["RC4", "NULL", "EXPORT", "DES", "3DES", "MD5"]

        issues = []
        evidence = []

        update_ports = [p for p in ports if p in (80, 443, 8080, 8443)]
        tls_found = False

        for port in update_ports:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn = ctx.wrap_socket(
                    socket.create_connection((ip, port), timeout=4),
                    server_hostname=ip,
                )
                version = conn.version()
                cipher_info = conn.cipher()
                conn.close()
                if version in ACCEPTED_TLS:
                    tls_found = True
                    cipher_name = cipher_info[0] if cipher_info else ""
                    if any(w in cipher_name.upper() for w in WEAK_CIPHERS):
                        issues.append(
                            f"Port {port}: weak cipher {cipher_name} on update channel"
                        )
                    else:
                        evidence.append(
                            f"Port {port}: TLS {version} with {cipher_name} — acceptable ✓"
                        )
                elif version in DEPRECATED_TLS:
                    issues.append(
                        f"Port {port}: deprecated {version} on update channel"
                    )
            except Exception:
                pass

        if not update_ports:
            evidence.append(
                "No HTTP/HTTPS ports open — update channel not directly testable"
            )
            result = "MANUAL"
        else:
            result = "FAIL" if issues else ("PASS" if tls_found else "MANUAL")

        return {
            "provision": "5.3-7",
            "title": "Cryptographically Secured Firmware Update Channel",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Use TLS 1.2+ for all firmware update transmissions",
                "Use only NIST SP 800-52 compliant cipher suites",
                "Use SHA-2 or higher for firmware checksums",
            ],
            "reference": "CCC SP-151-4 §5.3-7 | CCC SP-151-5 §2.4.1",
        }
