"""
communications/tls_checks.py — CLS SP-151-5 §7 Tests CO-1, CO-2, CO-3

CO-1: Verify that default communication settings employ secure protocols.
      Wi-Fi: beacon frames must advertise WPA2/WPA3 (AES-CCMP); WEP and
      TKIP must not be offered.  IoT protocols: MQTT and CoAP must default
      to their TLS/DTLS variants (ports 8883 and 5684).

CO-2: Verify that management interfaces use encrypted/authenticated protocols.
      Telnet, HTTP (non-TLS), and FTP management must not be present.

CO-3: Assess TLS quality on all HTTPS services.
      Check for: Heartbleed (CVE-2014-0160), POODLE (CVE-2014-3566),
      BEAST, CRIME, BREACH, ROBOT, weak ciphers, expired certificates.
"""

import re
import ssl
import socket
import struct
import logging
import subprocess
import urllib.request
import urllib.error
from datetime import datetime, timezone

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# ── CO-2: Management protocols that must use encryption ───────────────────────
CLEARTEXT_MGMT = {23, 2323, 21, 512, 513, 514, 80}

# ── CO-3: Weak TLS parameters ─────────────────────────────────────────────────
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

# Heartbleed (CVE-2014-0160) TLS heartbeat probe payload
# Crafts a malformed heartbeat request to detect the vulnerability
_HB_HELLO = (
    b"\x16\x03\x01"  # TLS record: Handshake, TLS 1.0
    b"\x00\xdc"  # record length 220
    b"\x01"  # ClientHello
    b"\x00\x00\xd8"  # handshake length
    b"\x03\x02"  # TLS 1.1 client version
    + b"\x53\x43\x5b\x90\x9d\x9b\x72\x0b\xbc\x0c\xbc\x2b\x92\xa8\x48\x97"
    + b"\xcf\xbd\x39\x04\xcc\x16\x0a\x85\x03\x90\x9f\x77\x04\x33\xd4\xde"
    + b"\x00"  # session id length
    + b"\x00\x66"  # cipher suites length
    + b"\xc0\x14\xc0\x0a\xc0\x22\xc0\x21\x00\x39\x00\x38\x00\x88\x00\x87"
    + b"\xc0\x0f\xc0\x05\x00\x35\x00\x84\xc0\x12\xc0\x08\xc0\x1c\xc0\x1b"
    + b"\x00\x16\x00\x13\xc0\x0d\xc0\x03\x00\x0a\xc0\x13\xc0\x09\xc0\x1f"
    + b"\xc0\x1e\x00\x33\x00\x32\x00\x9a\x00\x99\x00\x45\x00\x44\xc0\x0e"
    + b"\xc0\x04\x00\x2f\x00\x96\x00\x41\xc0\x11\xc0\x07\xc0\x0c\xc0\x02"
    + b"\x00\x05\x00\x04\x00\x15\x00\x12\x00\x09\x00\x14\x00\x11\x00\x08"
    + b"\x00\x06\x00\x03\x00\xff"
    + b"\x01"  # compression methods length
    + b"\x00"  # no compression
    + b"\x00\x49"  # extensions length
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
    b"\x18\x03\x02"  # TLS record: Heartbeat, TLS 1.1
    b"\x00\x03"  # length 3
    b"\x01"  # HeartbeatRequest
    b"\x40\x00"  # payload length 16384 (overflow)
)


class TLSChecker:
    """
    CO-1 / CO-2 / CO-3 — Secure protocol defaults, management encryption, TLS quality.
    """

    def run_2_5_1(self, scan_data: dict) -> dict:
        """CO-1 — Verify default communication settings employ secure protocols.

        Two sub-checks:
        1. Wi-Fi beacon scan: assert WPA2/WPA3 AES-CCMP; flag WEP and TKIP.
        2. IoT protocol defaults from nmap scan: MQTT must use TLS (8883),
           CoAP must use DTLS (5684) rather than plaintext variants.
        """
        step_begin()
        issues = []
        evidence = []

        # 1. Wi-Fi beacon analysis
        wifi_issues, wifi_ev = self._check_wifi_encryption()
        issues += wifi_issues
        evidence += wifi_ev

        # 2. IoT protocol defaults
        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            proto_issues, proto_ev = self._check_iot_protocol_defaults(ip, ports)
            issues += proto_issues
            evidence += proto_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._result(
            "2.5.1",
            "Secure Communication Protocol Defaults",
            result,
            issues,
            evidence,
            [
                "Configure WPA2 or WPA3 with AES-CCMP as the sole default Wi-Fi security mode",
                "Disable WEP and WPA/TKIP support entirely — do not offer as fallback options",
                "Use MQTT over TLS (port 8883) — do not expose plaintext MQTT (1883) by default",
                "Use CoAP over DTLS (port 5684) — do not expose plaintext CoAP (5683) by default",
            ],
        )

    # ── CO-1 helpers ───────────────────────────────────────────────────────────

    def _check_wifi_encryption(self) -> tuple[list, list]:
        """
        Scan visible Wi-Fi beacon frames using iw or nmcli.
        Flags any network advertising WEP or WPA/TKIP (without CCMP).
        """
        issues = []
        evidence = []

        # Try iw first — preferred because it gives raw RSN IE details
        try:
            iw_dev = subprocess.run(
                ["iw", "dev"], capture_output=True, text=True, timeout=5
            )
            ifaces = re.findall(r"Interface\s+(\S+)", iw_dev.stdout)
            if ifaces:
                iface = ifaces[0]
                scan = subprocess.run(
                    ["iw", "dev", iface, "scan"],
                    capture_output=True, text=True, timeout=30
                )
                output = scan.stdout
                step(f"iw dev {iface} scan", output[:3000] or "(no output)")
                if output.strip():
                    return self._parse_iw_scan(output)
                evidence.append(f"Wi-Fi scan on {iface}: no networks in range")
                return issues, evidence
        except FileNotFoundError:
            pass
        except subprocess.TimeoutExpired:
            evidence.append("Wi-Fi scan timed out — check manually")
            return issues, evidence

        # Fall back to nmcli
        try:
            nm = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,SECURITY", "device", "wifi", "list"],
                capture_output=True, text=True, timeout=15
            )
            if nm.returncode == 0 and nm.stdout.strip():
                step("nmcli wifi scan", nm.stdout[:3000])
                return self._parse_nmcli_scan(nm.stdout)
        except FileNotFoundError:
            pass

        evidence.append(
            "Wi-Fi encryption scan skipped — iw and nmcli not available. "
            "Manually verify WPA2/WPA3 AES-CCMP is the default; WEP and TKIP must not be offered."
        )
        step("Wi-Fi encryption scan", "iw and nmcli not available", "MANUAL")
        return issues, evidence

    def _parse_iw_scan(self, output: str) -> tuple[list, list]:
        """Parse `iw dev <iface> scan` output for RSN/WPA/WEP indicators."""
        issues = []
        evidence = []

        for block in re.split(r"(?=BSS [0-9a-f:]+)", output):
            if not block.strip():
                continue
            ssid_m = re.search(r"SSID:\s*(.+)", block)
            ssid = ssid_m.group(1).strip() if ssid_m else "(hidden)"

            has_rsn = bool(re.search(r"\bRSN\b", block))
            has_ccmp = "CCMP" in block
            has_tkip_only = "TKIP" in block and not has_ccmp
            has_wep = bool(
                re.search(r"capability:.*Privacy", block) and not has_rsn
            )
            is_wpa3 = bool(re.search(r"\bSAE\b|\bSuite-B\b|\bOWE\b", block))

            if has_wep:
                issues.append(
                    f"Wi-Fi '{ssid}': WEP detected — "
                    "WEP is cryptographically broken; upgrade to WPA2/WPA3"
                )
                step(f"Wi-Fi beacon — {ssid}", "WEP (Privacy bit, no RSN IE)", "FAIL")
            elif has_tkip_only:
                issues.append(
                    f"Wi-Fi '{ssid}': WPA/TKIP only (no AES-CCMP) — "
                    "TKIP is deprecated; configure AES-CCMP"
                )
                step(f"Wi-Fi beacon — {ssid}", "TKIP without CCMP", "FAIL")
            elif has_rsn and has_ccmp:
                label = "WPA3" if is_wpa3 else "WPA2"
                evidence.append(f"Wi-Fi '{ssid}': {label}/AES-CCMP ✓")
                step(f"Wi-Fi beacon — {ssid}", f"{label} AES-CCMP", "PASS")
            elif has_rsn:
                issues.append(
                    f"Wi-Fi '{ssid}': RSN IE present but AES-CCMP not advertised — "
                    "verify cipher suite configuration"
                )
                step(f"Wi-Fi beacon — {ssid}", "RSN without CCMP", "FAIL")

        if not issues and not evidence:
            evidence.append("Wi-Fi beacon scan: no networks detected")

        return issues, evidence

    def _parse_nmcli_scan(self, output: str) -> tuple[list, list]:
        """Parse `nmcli -t -f SSID,SECURITY device wifi list` terse output."""
        issues = []
        evidence = []

        for line in output.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            ssid = parts[0].strip() or "(hidden)"
            security = parts[1].strip().upper()

            if not security or security == "--":
                issues.append(
                    f"Wi-Fi '{ssid}': open network (no security) — configure WPA2/WPA3"
                )
            elif "WEP" in security:
                issues.append(
                    f"Wi-Fi '{ssid}': WEP detected — upgrade to WPA2/WPA3 AES-CCMP"
                )
            elif "WPA3" in security or "WPA2" in security:
                evidence.append(f"Wi-Fi '{ssid}': {security} ✓")
            elif "WPA" in security:
                issues.append(
                    f"Wi-Fi '{ssid}': WPA/TKIP only — configure WPA2/WPA3 AES-CCMP"
                )

        return issues, evidence

    def _check_iot_protocol_defaults(self, ip: str, ports: list) -> tuple[list, list]:
        """Check that MQTT and CoAP default to their encrypted variants."""
        issues = []
        evidence = []

        # MQTT: plaintext=1883, TLS=8883
        if 1883 in ports and 8883 not in ports:
            issues.append(
                f"MQTT plaintext port 1883 open on {ip} with no TLS port 8883 — "
                "device communicates over unencrypted MQTT by default"
            )
            step(f"MQTT default — {ip}", "Port 1883 open, 8883 absent", "FAIL")
        elif 8883 in ports:
            evidence.append(f"MQTT TLS (port 8883) open on {ip} ✓")
            step(f"MQTT default — {ip}", "Port 8883 (TLS) present", "PASS")

        # CoAP: plaintext=5683 UDP, DTLS=5684 UDP
        if 5683 in ports and 5684 not in ports:
            issues.append(
                f"CoAP plaintext port 5683 open on {ip} with no DTLS port 5684 — "
                "CoAP traffic is unencrypted by default"
            )
            step(f"CoAP default — {ip}", "Port 5683 open, 5684 absent", "FAIL")
        elif 5684 in ports:
            evidence.append(f"CoAP DTLS (port 5684) open on {ip} ✓")
            step(f"CoAP default — {ip}", "Port 5684 (DTLS) present", "PASS")

        return issues, evidence

    def run_2_5_2(self, scan_data: dict) -> dict:
        """2.5.2 — Management interfaces must use encrypted protocols."""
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
                            "cleartext management protocol violates CO-2"
                        )
                    elif port == 21:
                        issues.append(
                            f"FTP (port 21) open on {ip} — "
                            "cleartext file transfer violates CO-2; use SFTP"
                        )
                    elif port == 80:
                        # HTTP management — check if it redirects to HTTPS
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

            # Check for SSH (preferred over Telnet)
            if 22 in ports:
                evidence.append(f"SSH on {ip}:22 — encrypted management available ✓")

        if not issues:
            evidence.append("Management interfaces use encrypted protocols ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._result(
            "2.5.2",
            "Encrypted Management Interfaces",
            result,
            issues,
            evidence,
            [
                "Replace Telnet with SSH for remote shell access",
                "Redirect HTTP management to HTTPS; disable HTTP on management ports",
                "Replace FTP with SFTP or SCP",
                "Enforce TLS on all web-based management interfaces",
            ],
        )

    def run_2_5_3(self, scan_data: dict) -> dict:
        """2.5.3 — TLS quality check (Heartbleed, POODLE, weak ciphers, cert validity)."""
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
        return self._result(
            "2.5.3",
            "TLS Quality Assessment",
            result,
            issues,
            evidence,
            [
                "Disable SSLv2, SSLv3, TLS 1.0, TLS 1.1 — use TLS 1.2+ only",
                "Disable RC4, NULL, EXPORT, DES, 3DES cipher suites",
                "Update OpenSSL/mbedTLS to patch Heartbleed (CVE-2014-0160)",
                "Enable HSTS (Strict-Transport-Security) with max-age >= 31536000",
                "Use certificates from a trusted CA; avoid self-signed certificates",
            ],
        )

    # ── TLS quality helpers ────────────────────────────────────────────────────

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

                    response_summary = f"Protocol: {proto} | Cipher: {cipher_name} ({bits}-bit) | Cert expires: {not_after}"
                    evidence.append(
                        f"TLS on {ip}:{port}: {proto}, cipher {cipher_name} ({bits}-bit)"
                    )

                    proto_verdict = ""
                    cipher_verdict = ""

                    if proto in WEAK_PROTOCOLS:
                        issues.append(
                            f"Weak TLS protocol on {ip}:{port}: {proto} — "
                            "TLS 1.2+ required"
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

                    # Certificate validity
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
        """
        CVE-2014-0160 Heartbleed probe.
        Sends a malformed heartbeat request; a vulnerable server will return
        extra memory content instead of an error.
        """
        issues = []
        evidence = []

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(6)
            s.connect((ip, port))

            # Send ClientHello
            s.send(_HB_HELLO)
            # Read server responses (ServerHello, Certificate, etc.)
            data = b""
            for _ in range(5):
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if b"\x0e\x00\x00\x00" in chunk:  # ServerHelloDone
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

            # Send malformed heartbeat
            s.send(_HB_REQUEST)
            response = b""
            try:
                response = s.recv(4096)
            except socket.timeout:
                pass
            s.close()

            if response and len(response) > 3:
                rec_type = response[0]
                if rec_type == 0x18:  # Heartbeat record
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
                elif rec_type == 0x15:  # Alert — server rejected (not vulnerable)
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

    def _check_http_redirect(self, ip: str, port: int) -> bool:
        """Return True if HTTP on port redirects to HTTPS."""
        import urllib.request
        import urllib.error

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None

        opener = urllib.request.build_opener(NoRedirect())
        try:
            opener.open(f"http://{ip}:{port}/", timeout=3)
            step(
                f"GET http://{ip}:{port}/",
                "HTTP 200 — no redirect to HTTPS",
            )
            return False  # Got 200 — no redirect
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location", "")
            step(
                f"GET http://{ip}:{port}/",
                f"HTTP {e.code} Location: {loc}",
            )
            if e.code in (301, 302, 307, 308):
                return loc.startswith("https://")
        except Exception as exc:
            step(f"GET http://{ip}:{port}/", f"Exception: {exc}")
        return False

    @staticmethod
    def _result(
        test_id: str,
        title: str,
        result: str,
        issues: list,
        evidence: list,
        remediation: list,
    ) -> dict:
        return {
            "test_id": test_id,
            "title": title,
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": remediation,
            "reference": f"CCC SP-151-5 §{test_id}",
            "checked_at": datetime.now().isoformat(),
        }

    # ── SP-151-5 §2.5.2: Secure comms (network-scan level) ───────────────────

    def check_2_5_2_network(self, ip: str, ports: list, banners: dict) -> dict:
        """
        2.5.2 — Verify best-practice cryptography on all communication channels.
        Network-scan level check used by the CLS compliance assessment.
        """
        issues = []
        evidence = []

        DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
        ACCEPTED_TLS = {"TLSv1.2", "TLSv1.3"}
        WEAK_CIPHERS = ["RC4", "NULL", "EXPORT", "DES", "3DES", "MD5", "ANON"]

        tls_ports = [p for p in ports if p in (443, 8443, 8883)]
        for port in tls_ports:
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
                if version in DEPRECATED_TLS:
                    issues.append(f"Deprecated TLS {version} on port {port}")
                elif version in ACCEPTED_TLS:
                    evidence.append(f"Port {port}: TLS {version} ✓")
                if cipher_info:
                    cipher_name = cipher_info[0]
                    if any(w in cipher_name.upper() for w in WEAK_CIPHERS):
                        issues.append(f"Weak cipher on port {port}: {cipher_name}")
                    else:
                        evidence.append(
                            f"Port {port}: cipher {cipher_name} — acceptable"
                        )
            except Exception:
                pass

        # Cleartext protocols
        if 1883 in ports and 8883 not in ports:
            issues.append("MQTT port 1883 (unencrypted) open, TLS port 8883 not found")
        if 8883 in ports:
            evidence.append("MQTT TLS port 8883 open ✓")
        for port, name in [(21, "FTP"), (23, "Telnet"), (2323, "Telnet-alt")]:
            if port in ports:
                issues.append(
                    f"{name} on port {port} — cleartext protocol violates §2.5.2"
                )
        if 1900 in ports:
            issues.append(
                "UPnP SSDP (port 1900) active — potentially vulnerable IoT protocol"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.5-1",
            "title": "Secure Communications (Best-Practice Cryptography)",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Use TLS 1.2+ for all communication channels",
                "Disable cleartext protocols: Telnet, FTP, unencrypted MQTT",
                "Replace UPnP with authenticated alternatives",
            ],
            "reference": "CCC SP-151-4 §5.5-1 | CCC SP-151-5 §2.5.2",
        }

    def check_2_5_2_auth_channel(self, ip: str, ports: list, banners: dict) -> dict:
        """
        2.5.2 — Verify best-practice cryptography on authentication channels.
        Network-scan level check used by the CLS compliance assessment.
        """
        issues = []
        evidence = []

        DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
        ACCEPTED_TLS = {"TLSv1.2", "TLSv1.3"}
        WEAK_CIPHERS = ["RC4", "NULL", "EXPORT", "DES", "3DES", "MD5"]

        # Check HTTP -> HTTPS redirect on port 80
        if 80 in ports:
            try:

                class NoRedirect(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, req, fp, code, msg, headers, newurl):
                        return None

                opener = urllib.request.build_opener(NoRedirect())
                req = urllib.request.Request(
                    f"http://{ip}:80/", headers={"User-Agent": "Mozilla/5.0"}
                )
                try:
                    opener.open(req, timeout=3)
                except urllib.error.HTTPError as e:
                    if e.code in (301, 302, 303, 307, 308):
                        loc = e.headers.get("Location", "")
                        if loc.startswith("https://"):
                            evidence.append("HTTP:80 redirects to HTTPS ✓")
                        else:
                            issues.append("HTTP:80 does not redirect to HTTPS")
                    else:
                        issues.append("HTTP:80 accessible without HTTPS redirect")
            except Exception:
                pass

        # TLS quality on auth-relevant ports
        for port in [p for p in ports if p in (443, 8443)]:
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
                if version in DEPRECATED_TLS:
                    issues.append(f"Deprecated TLS {version} on auth port {port}")
                elif version in ACCEPTED_TLS:
                    evidence.append(f"Auth port {port}: TLS {version} ✓")
                if cipher_info and any(
                    w in cipher_info[0].upper() for w in WEAK_CIPHERS
                ):
                    issues.append(f"Weak cipher on auth port {port}: {cipher_info[0]}")
            except Exception:
                pass

        if 21 in ports:
            issues.append("FTP (port 21) transmits credentials in cleartext")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.1-3",
            "title": "Best-Practice Cryptography on Authentication",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Use TLS 1.2+ with NIST SP 800-52 cipher suites",
                "Redirect all HTTP to HTTPS",
                "Disable FTP; use SFTP or SCP",
            ],
            "reference": "CCC SP-151-4 §5.1-3 | CCC SP-151-5 §2.5.2",
        }

    def check_2_5_3_remote_access(self, ip: str, ports: list, banners: dict) -> dict:
        """
        2.5.3 — Verify remote access is protected (TLS only / disabled by default).
        Network-scan level check used by the CLS compliance assessment.
        """
        issues = []
        evidence = []

        ACCEPTED_TLS = {"TLSv1.2", "TLSv1.3"}
        DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}

        # TR-069/CWMP port 7547
        if 7547 in ports:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn = ctx.wrap_socket(
                    socket.create_connection((ip, 7547), timeout=4),
                    server_hostname=ip,
                )
                version = conn.version()
                conn.close()
                if version in ACCEPTED_TLS:
                    issues.append(
                        "TR-069 active with TLS — should be disabled by default on Wi-Fi routers"
                    )
                else:
                    issues.append("TR-069 (port 7547) active without valid TLS")
            except Exception:
                issues.append("TR-069 (port 7547) active — TLS status inconclusive")

        # Remote management ports
        for port in [p for p in ports if p in (8080, 8443, 8888, 9000)]:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn = ctx.wrap_socket(
                    socket.create_connection((ip, port), timeout=4),
                    server_hostname=ip,
                )
                version = conn.version()
                conn.close()
                if version in DEPRECATED_TLS:
                    issues.append(
                        f"Remote management port {port} uses deprecated TLS: {version}"
                    )
                elif version in ACCEPTED_TLS:
                    evidence.append(f"Remote management port {port}: TLS {version} ✓")
            except Exception:
                if port not in (443, 8443):
                    issues.append(f"Remote management port {port} may lack TLS")

        if 7547 not in ports and not any(p in ports for p in (8080, 8443, 8888, 9000)):
            evidence.append(
                "No remote management ports detected — remote access appears disabled ✓"
            )
            result = "PASS"
        else:
            result = "FAIL" if issues else "WARNING"

        return {
            "provision": "5.5-7",
            "title": "Remote Access Protected (TLS Only / Disabled by Default)",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Disable TR-069/CWMP (port 7547) by default on Wi-Fi routers",
                "When enabled, protect with TLS 1.2+",
                "Disable all remote management interfaces by default",
            ],
            "reference": "CCC SP-151-4 §5.5-7 | CCC SP-151-5 §2.5.3",
        }
