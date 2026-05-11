"""
checks.communications.mts_2_5_3_tls_quality
==================================================
MTS-2-5-3  ·  TLS Vulnerability Assessment

Input  : TOOL_OUTPUT — scan (from NetworkScannerTool)
Result : PASS | FAIL | MANUAL

Two check classes:
  HeartbleedCheck  — CVE-2014-0160 raw malformed heartbeat probe
  POODLECheck      — CVE-2014-3566 raw SSLv3 ClientHello probe
"""

from __future__ import annotations

import socket
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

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

_HB_REQUEST = b"\x18\x03\x02" b"\x00\x03" b"\x01" b"\x40\x00"

_SSLv3_CLIENT_HELLO = bytes(
    [
        0x16,
        0x03,
        0x00,
        0x00,
        0x37,
        0x01,
        0x00,
        0x00,
        0x33,
        0x03,
        0x00,
        0x53,
        0x43,
        0x5B,
        0x90,
        0x9D,
        0x9B,
        0x72,
        0x0B,
        0xBC,
        0x0C,
        0xBC,
        0x2B,
        0x92,
        0xA8,
        0x48,
        0x97,
        0xCF,
        0xBD,
        0x39,
        0x04,
        0xCC,
        0x16,
        0x0A,
        0x85,
        0x03,
        0x90,
        0x9F,
        0x77,
        0x04,
        0x33,
        0xD4,
        0xDE,
        0x00,
        0x00,
        0x0C,
        0x00,
        0x0A,
        0x00,
        0x35,
        0x00,
        0x2F,
        0x00,
        0x09,
        0x00,
        0x05,
        0x00,
        0x04,
        0x01,
        0x00,
    ]
)

_TLS_VERSIONS = {
    (0x03, 0x01): "TLS 1.0",
    (0x03, 0x02): "TLS 1.1",
    (0x03, 0x03): "TLS 1.2",
    (0x03, 0x04): "TLS 1.3",
}


class HeartbleedCheck(AuditCheck):
    check_id = "MTS-2-5-3-HB"
    title = "Heartbleed Vulnerability Assessment (CVE-2014-0160)"
    description = (
        "Probe for Heartbleed (CVE-2014-0160) via raw malformed TLS heartbeat request. "
        "A server returning a heartbeat response (record type 0x18) to an oversized "
        "request is vulnerable and may leak server memory to attackers."
    )
    section = "2.5"
    section_label = "Communications"
    category = "Communications"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.5.3"]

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
                self._check_heartbleed(ip, port, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        outcome.add_remediation(
            "Update OpenSSL/mbedTLS to patch Heartbleed (CVE-2014-0160)"
        )
        return outcome

    def _check_heartbleed(self, ip: str, port: int, outcome: CheckOutcome) -> None:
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
                outcome.add_test_step(
                    f"Heartbleed probe {ip}:{port} — ClientHello",
                    "No response from server",
                    "INCONCLUSIVE",
                )
                return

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
                    outcome.add_issue(
                        f"Heartbleed (CVE-2014-0160) CONFIRMED on {ip}:{port} — "
                        "server returned heartbeat response to malformed request; "
                        "server memory may be leaking to attackers"
                    )
                    outcome.add_test_step(
                        f"Heartbleed probe {ip}:{port} — malformed heartbeat (payload_len=16384)",
                        f"Record type 0x18 (Heartbeat) — {len(response)} bytes returned",
                        "FAIL — server leaked memory (CVE-2014-0160 confirmed)",
                    )
                elif rec_type == 0x15:
                    outcome.add_evidence(
                        "heartbleed_ok",
                        f"Heartbleed probe rejected on {ip}:{port} ✓",
                        source="tcp",
                    )
                    outcome.add_test_step(
                        f"Heartbleed probe {ip}:{port} — malformed heartbeat (payload_len=16384)",
                        f"Record type 0x15 (Alert) — server rejected oversized heartbeat",
                        "PASS — not vulnerable to Heartbleed",
                    )
                else:
                    outcome.add_evidence(
                        "heartbleed_inconclusive",
                        f"Heartbleed probe inconclusive on {ip}:{port} (rec type {rec_type:#x})",
                        source="tcp",
                    )
                    outcome.add_test_step(
                        f"Heartbleed probe {ip}:{port} — malformed heartbeat",
                        f"Record type {rec_type:#x} — unexpected response",
                        "INCONCLUSIVE",
                    )
            else:
                outcome.add_evidence(
                    "heartbleed_no_resp",
                    f"Heartbleed probe: no response from {ip}:{port}",
                    source="tcp",
                )
                outcome.add_test_step(
                    f"Heartbleed probe {ip}:{port} — malformed heartbeat",
                    "No response received",
                    "INCONCLUSIVE",
                )

        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
        except Exception as exc:
            outcome.add_evidence(
                "heartbleed_error",
                f"Heartbleed probe failed on {ip}:{port}: {exc}",
                source="tcp",
            )
            outcome.add_test_step(f"Heartbleed probe {ip}:{port}", f"Exception: {exc}")


class POODLECheck(AuditCheck):
    check_id = "MTS-2-5-3-POODLE"
    title = "POODLE Vulnerability Assessment (CVE-2014-3566)"
    description = (
        "Probe for POODLE (CVE-2014-3566) via raw SSLv3 ClientHello. "
        "A server is vulnerable if it completes a ServerHello at SSLv3 (record version "
        "0x03,0x00), enabling the CBC padding-oracle downgrade attack."
    )
    section = "2.5"
    section_label = "Communications"
    category = "Communications"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.5.3"]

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
                self._check_poodle(ip, port, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Disable SSLv3 to mitigate POODLE (CVE-2014-3566)",
            "Enable TLS_FALLBACK_SCSV (RFC 7507) to prevent protocol downgrade",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _check_poodle(self, ip: str, port: int, outcome: CheckOutcome) -> None:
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
                outcome.add_test_step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    "No response from server",
                    "INCONCLUSIVE",
                )
                return

            rec_type = data[0]
            rec_version = (data[1], data[2]) if len(data) >= 3 else (0, 0)

            if rec_type == 0x16 and rec_version == (0x03, 0x00):
                outcome.add_issue(
                    f"POODLE (CVE-2014-3566) CONFIRMED on {ip}:{port} — "
                    "server accepted SSLv3 handshake; CBC padding oracle attack possible"
                )
                outcome.add_test_step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    "Record type 0x16 (Handshake) at SSLv3 — server sent ServerHello",
                    "FAIL — SSLv3 accepted (CVE-2014-3566 confirmed)",
                )
            elif rec_type == 0x16:
                ver_label = _TLS_VERSIONS.get(
                    rec_version, f"{rec_version[0]:#x},{rec_version[1]:#x}"
                )
                outcome.add_evidence(
                    "poodle_ok",
                    f"POODLE probe on {ip}:{port} — server responded at {ver_label}, SSLv3 not accepted ✓",
                    source="tcp",
                )
                outcome.add_test_step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    f"Record type 0x16 at {ver_label} — server upgraded, SSLv3 rejected",
                    "PASS — not vulnerable to POODLE",
                )
            elif rec_type == 0x15:
                outcome.add_evidence(
                    "poodle_ok", f"POODLE probe rejected on {ip}:{port} ✓", source="tcp"
                )
                outcome.add_test_step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    "Record type 0x15 (Alert) — server rejected SSLv3",
                    "PASS — not vulnerable to POODLE",
                )
            else:
                outcome.add_evidence(
                    "poodle_inconclusive",
                    f"POODLE probe inconclusive on {ip}:{port} (rec type {rec_type:#x})",
                    source="tcp",
                )
                outcome.add_test_step(
                    f"POODLE probe {ip}:{port} — SSLv3 ClientHello",
                    f"Record type {rec_type:#x} — unexpected response",
                    "INCONCLUSIVE",
                )

        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
        except Exception as exc:
            outcome.add_evidence(
                "poodle_error",
                f"POODLE probe failed on {ip}:{port}: {exc}",
                source="tcp",
            )
            outcome.add_test_step(f"POODLE probe {ip}:{port}", f"Exception: {exc}")
