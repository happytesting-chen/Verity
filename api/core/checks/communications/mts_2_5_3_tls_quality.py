"""
MTS 2.5.3 — TLS Vulnerability Assessment

Test ID: 2.5.3
MTS Reference: CLS SP-151-5 §2.5.3
Description:
    Probe for known TLS implementation vulnerabilities on all HTTPS services
    found on the device. Currently checks:
      HeartbleedChecker — CVE-2014-0160 raw malformed heartbeat probe.
      POODLEChecker     — CVE-2014-3566 raw SSLv3 ClientHello probe.

    TLS version and cipher suite quality checks are performed by mts_2_5_2.

Dependencies: None. Consumes nmap scan_data produced by the port scanner stage.
"""

import socket
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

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

# POODLE (CVE-2014-3566) — minimal SSLv3 ClientHello advertising CBC cipher suites.
# Record layer: content_type=0x16 (handshake), version=SSLv3 (0x03,0x00).
# Handshake body: 51 bytes (0x33); record body: 55 bytes (0x37).
_SSLv3_CLIENT_HELLO = bytes([
    # TLS record header
    0x16,              # content_type: handshake
    0x03, 0x00,        # version: SSLv3
    0x00, 0x37,        # body length: 55
    # Handshake header
    0x01,              # msg_type: ClientHello
    0x00, 0x00, 0x33,  # body length: 51
    # client_version: SSLv3
    0x03, 0x00,
    # random (32 bytes)
    0x53, 0x43, 0x5b, 0x90,
    0x9d, 0x9b, 0x72, 0x0b, 0xbc, 0x0c, 0xbc, 0x2b,
    0x92, 0xa8, 0x48, 0x97, 0xcf, 0xbd, 0x39, 0x04,
    0xcc, 0x16, 0x0a, 0x85, 0x03, 0x90, 0x9f, 0x77,
    0x04, 0x33, 0xd4, 0xde,
    # session_id_length: 0
    0x00,
    # cipher_suites_length: 12 (6 suites)
    0x00, 0x0c,
    0x00, 0x0a,  # TLS_RSA_WITH_3DES_EDE_CBC_SHA
    0x00, 0x35,  # TLS_RSA_WITH_AES_256_CBC_SHA
    0x00, 0x2f,  # TLS_RSA_WITH_AES_128_CBC_SHA
    0x00, 0x09,  # TLS_RSA_WITH_DES_CBC_SHA
    0x00, 0x05,  # TLS_RSA_WITH_RC4_128_SHA
    0x00, 0x04,  # TLS_RSA_WITH_RC4_128_MD5
    # compression_methods_length: 1
    0x01,
    # null compression
    0x00,
])

_TLS_VERSIONS = {
    (0x03, 0x01): "TLS 1.0",
    (0x03, 0x02): "TLS 1.1",
    (0x03, 0x03): "TLS 1.2",
    (0x03, 0x04): "TLS 1.3",
}


class HeartbleedChecker:
    """
    MTS 2.5.3 — Heartbleed (CVE-2014-0160) probe via raw malformed heartbeat request.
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
                hb_issues, hb_ev = self._check_heartbleed(ip, port)
                issues += hb_issues
                evidence += hb_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.3",
            "section": "2.5",
            "section_label": "Communications",
            "title": "Heartbleed Vulnerability Assessment",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Update OpenSSL/mbedTLS to patch Heartbleed (CVE-2014-0160)",
            ],
            "reference": "CCC SP-151-5 §2.5.3",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_heartbleed(self, ip: str, port: int) -> tuple[list, list]:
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


class POODLEChecker:
    """
    MTS 2.5.3 — POODLE (CVE-2014-3566) probe via raw SSLv3 ClientHello.

    A server is vulnerable if it completes a ServerHello at SSLv3 (record version
    0x03,0x00), enabling the CBC padding-oracle downgrade attack.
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
                p_issues, p_ev = self._check_poodle(ip, port)
                issues += p_issues
                evidence += p_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.3",
            "section": "2.5",
            "section_label": "Communications",
            "title": "POODLE Vulnerability Assessment",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable SSLv3 to mitigate POODLE (CVE-2014-3566)",
                "Enable TLS_FALLBACK_SCSV (RFC 7507) to prevent protocol downgrade",
            ],
            "reference": "CCC SP-151-5 §2.5.3",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_poodle(self, ip: str, port: int) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(6)
            s.connect((ip, port))
            s.send(_SSLv3_CLIENT_HELLO)

            data = b""
            for _ in range(3):
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if len(data) >= 3:
                        break
                except socket.timeout:
                    break
            s.close()

            if not data:
                step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    "No response from server",
                    "INCONCLUSIVE",
                )
                return issues, evidence

            rec_type = data[0]
            rec_version = (data[1], data[2]) if len(data) >= 3 else (0, 0)

            if rec_type == 0x16 and rec_version == (0x03, 0x00):
                issues.append(
                    f"POODLE (CVE-2014-3566) CONFIRMED on {ip}:{port} — "
                    "server accepted SSLv3 handshake; CBC padding oracle attack possible"
                )
                step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    "Record type 0x16 (Handshake) at SSLv3 — server sent ServerHello",
                    "FAIL — SSLv3 accepted (CVE-2014-3566 confirmed)",
                )
            elif rec_type == 0x16:
                ver_label = _TLS_VERSIONS.get(rec_version, f"{rec_version[0]:#x},{rec_version[1]:#x}")
                evidence.append(
                    f"POODLE probe on {ip}:{port} — server responded at {ver_label}, SSLv3 not accepted ✓"
                )
                step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    f"Record type 0x16 at {ver_label} — server upgraded, SSLv3 rejected",
                    "PASS — not vulnerable to POODLE",
                )
            elif rec_type == 0x15:
                evidence.append(f"POODLE probe rejected on {ip}:{port} ✓")
                step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    "Record type 0x15 (Alert) — server rejected SSLv3",
                    "PASS — not vulnerable to POODLE",
                )
            else:
                evidence.append(
                    f"POODLE probe inconclusive on {ip}:{port} (rec type {rec_type:#x})"
                )
                step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    f"Record type {rec_type:#x} — unexpected response",
                    "INCONCLUSIVE",
                )

        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
        except Exception as exc:
            evidence.append(f"POODLE probe failed on {ip}:{port}: {exc}")
            step(f"POODLE probe {ip}:{port}", f"Exception: {exc}")

        return issues, evidence
