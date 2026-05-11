"""
checks.communications.mts_2_5_4_telemetry
==================================================
MTS-2-5-4  ·  Telemetry Exfiltration & Data Encryption in Transit

Input  : CONTEXT — traffic_log (optional), pcap_path (optional),
                   external_connections (optional)
Result : PASS | FAIL | MANUAL

Two check classes:
  TelemetryCheck      — detect unexpected/undisclosed telemetry exfiltration
  DataEncryptionCheck — verify sensitive data in external connections is encrypted
"""

from __future__ import annotations

import re
import ipaddress
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

TELEMETRY_DOMAIN_KEYWORDS = [
    "telemetry",
    "analytics",
    "metrics",
    "stats",
    "tracking",
    "beacon",
    "ping",
    "report",
    "collect",
    "diagnos",
    "crashlog",
    "crashreport",
    "feedback",
    "usage",
]

KNOWN_TELEMETRY_HOSTS = {
    "telemetry.microsoft.com",
    "settings-win.data.microsoft.com",
    "device-metrics-us.amazon.com",
    "api.segment.io",
    "in.appcenter.ms",
    "api.mixpanel.com",
    "api.amplitude.com",
    "logs.bugsnag.com",
    "o.clarity.ms",
    "stats.g.doubleclick.net",
    "www.google-analytics.com",
    "firebase.google.com",
}

SENSITIVE_PAYLOAD_PATTERNS = [
    (re.compile(r"\b[A-Z0-9]{15}\b"), "IMEI (15-digit)"),
    (re.compile(r"([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}"), "MAC address"),
    (re.compile(r'"serial":\s*"[^"]{4,}"', re.IGNORECASE), "Serial number"),
    (re.compile(r'"email":\s*"[^@"]+@[^"]+\.[^"]+"', re.IGNORECASE), "Email address"),
    (
        re.compile(r'"location":|"lat(?:itude)?"|"lon(?:gitude)?"', re.IGNORECASE),
        "GPS location",
    ),
    (re.compile(r'"ssid":\s*"[^"]+"', re.IGNORECASE), "Wi-Fi SSID"),
    (re.compile(r'"password":\s*"[^"]+"', re.IGNORECASE), "Password in payload"),
    (re.compile(r'"token":\s*"[^"]+"', re.IGNORECASE), "Auth token in payload"),
]


def _proto_is_http(payload: str) -> bool:
    if not payload:
        return False
    first_line = payload.split("\n")[0].upper()
    return any(
        first_line.startswith(m)
        for m in ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "HTTP/")
    )


def _is_external(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        return not any(addr in net for net in PRIVATE_RANGES)
    except ValueError:
        return False


class TelemetryCheck(AuditCheck):
    check_id = "MTS-2-5-4"
    title = "Telemetry Exfiltration Detection"
    description = (
        "Verify that the device does not exfiltrate sensitive or undisclosed telemetry "
        "data without user consent. Analyses captured network traffic (PCAP or connection log) "
        "to detect connections to known telemetry/analytics domains and unexpected outbound connections."
    )
    section = "2.5"
    section_label = "Communications"
    category = "Communications"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.5.4"]

    input_specs = [
        InputSpec(
            name="traffic_log",
            kind=InputKind.CONTEXT,
            description="List of connection records with keys: proto, src_ip, src_port, dst_ip, dst_port, hostname (opt), payload (opt), encrypted (opt)",
            required=False,
        ),
        InputSpec(
            name="pcap_path",
            kind=InputKind.FILE_UPLOAD,
            description="Path to PCAP/PCAPNG file for deep packet inspection",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        traffic_log = inputs.get("traffic_log")
        pcap_path = inputs.get("pcap_path")

        if not traffic_log and not pcap_path:
            outcome.add_evidence(
                "no_data",
                "No traffic data provided. Provide traffic_log or pcap_path.",
                source=self.check_id,
            )
            outcome.add_test_step(
                "Telemetry check", "No traffic data available", "MANUAL"
            )
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Capture traffic with: tcpdump -i <iface> -w capture.pcap",
                "Or use mitmproxy to intercept and log HTTP/HTTPS connections",
                "Provide pcap_path pointing to the capture file",
                "Alternatively provide traffic_log from netstat/ss output",
            ]:
                outcome.add_remediation(rem)
            return outcome

        connections = list(traffic_log or [])

        if pcap_path:
            pcap_conns = self._parse_pcap(pcap_path, outcome)
            connections += pcap_conns

        self._check_telemetry(connections, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Disable or opt-in telemetry collection; document all external endpoints",
            "Provide a privacy policy documenting what data is transmitted and why",
            "Allow users to opt out of telemetry from the admin interface",
            "Only transmit data necessary for device operation",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _check_telemetry(self, connections: list[dict], outcome: CheckOutcome) -> None:
        external = [c for c in connections if _is_external(c.get("dst_ip", ""))]

        if not external:
            outcome.add_evidence(
                "no_external",
                "No external connections observed ✓",
                source=self.check_id,
            )
            return

        outcome.add_evidence(
            "external_count",
            f"External connections observed: {len(external)}",
            source=self.check_id,
        )

        for conn in external:
            dst = conn.get("dst_ip", "")
            hostname = conn.get("hostname", "")
            port = conn.get("dst_port", 0)
            proto = conn.get("proto", "tcp").lower()
            label = hostname or dst

            for tld in KNOWN_TELEMETRY_HOSTS:
                if tld in hostname.lower():
                    outcome.add_issue(
                        f"Connection to known telemetry host: {label}:{port} — "
                        "verify this is disclosed and consented to"
                    )
                    outcome.add_test_step(
                        f"Telemetry finding — {label}:{port}", tld, "FAIL"
                    )
                    break
            else:
                for kw in TELEMETRY_DOMAIN_KEYWORDS:
                    if kw in hostname.lower():
                        outcome.add_issue(
                            f"Connection to potential telemetry host: {label}:{port} "
                            f"(keyword: '{kw}') — review necessity and disclosure"
                        )
                        outcome.add_test_step(
                            f"Telemetry keyword match — {label}:{port}", kw, "FAIL"
                        )
                        break
                else:
                    outcome.add_evidence(
                        "external_conn",
                        f"External connection to {label}:{port}/{proto}",
                        source=self.check_id,
                    )

    def _parse_pcap(self, pcap_path: str, outcome: CheckOutcome) -> list[dict]:
        connections: list[dict] = []

        try:
            import dpkt
        except ImportError:
            outcome.add_evidence(
                "dpkt_missing",
                "dpkt library not installed — PCAP analysis unavailable. Install with: pip install dpkt",
                source=self.check_id,
            )
            return connections

        try:
            with open(pcap_path, "rb") as fh:
                try:
                    cap = dpkt.pcap.Reader(fh)
                except Exception:
                    fh.seek(0)
                    cap = dpkt.pcapng.Reader(fh)

                pkt_count = 0
                for ts, raw in cap:
                    pkt_count += 1
                    try:
                        eth = dpkt.ethernet.Ethernet(raw)
                        if not isinstance(eth.data, dpkt.ip.IP):
                            continue
                        ip = eth.data
                        src = str(ipaddress.ip_address(ip.src))
                        dst = str(ipaddress.ip_address(ip.dst))

                        if isinstance(ip.data, dpkt.tcp.TCP):
                            tcp = ip.data
                            payload = (
                                tcp.data.decode(errors="ignore") if tcp.data else ""
                            )
                            encrypted = tcp.dport in (443, 8443, 4443, 853)
                            connections.append(
                                {
                                    "proto": "tcp",
                                    "src_ip": src,
                                    "src_port": tcp.sport,
                                    "dst_ip": dst,
                                    "dst_port": tcp.dport,
                                    "payload": payload[:512],
                                    "encrypted": encrypted,
                                }
                            )
                        elif isinstance(ip.data, dpkt.udp.UDP):
                            udp = ip.data
                            connections.append(
                                {
                                    "proto": "udp",
                                    "src_ip": src,
                                    "src_port": udp.sport,
                                    "dst_ip": dst,
                                    "dst_port": udp.dport,
                                    "payload": (
                                        udp.data.decode(errors="ignore")[:256]
                                        if udp.data
                                        else ""
                                    ),
                                    "encrypted": udp.dport in (443, 853),
                                }
                            )
                    except Exception:
                        continue

            outcome.add_evidence(
                "pcap_parsed",
                f"PCAP parsed: {pcap_path} — {pkt_count} packets, {len(connections)} IP connections extracted",
                source="dpkt",
            )
            outcome.add_test_step(
                f"Parse PCAP: {pcap_path}",
                f"{pkt_count} packets, {len(connections)} connections",
            )
        except Exception as exc:
            outcome.add_evidence(
                "pcap_error", f"Failed to parse PCAP {pcap_path}: {exc}", source="dpkt"
            )

        return connections


class DataEncryptionCheck(AuditCheck):
    check_id = "MTS-2-5-4-ENC"
    title = "Personal Data Encrypted in Transit"
    description = (
        "Check that sensitive personal data transmitted externally is encrypted. "
        "Inspects connection payloads for IMEI, MAC, serial, email, GPS, SSID, "
        "password, and auth token patterns. Only meaningful when external connections are observed."
    )
    section = "2.5"
    section_label = "Communications"
    category = "Communications"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.5.4"]

    input_specs = [
        InputSpec(
            name="external_connections",
            kind=InputKind.CONTEXT,
            description="Pre-filtered list of external connection dicts from TelemetryCheck (MTS-2-5-4)",
            required=False,
        ),
        InputSpec(
            name="traffic_log",
            kind=InputKind.CONTEXT,
            description="Full connection log (filtered internally if external_connections not provided)",
            required=False,
        ),
        InputSpec(
            name="pcap_path",
            kind=InputKind.FILE_UPLOAD,
            description="Path to PCAP file (parsed internally if external_connections not provided)",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        external_connections = inputs.get("external_connections")
        traffic_log = inputs.get("traffic_log")
        pcap_path = inputs.get("pcap_path")

        if external_connections is not None:
            connections = external_connections
        elif traffic_log or pcap_path:
            connections = self._collect_external(traffic_log, pcap_path, outcome)
        else:
            outcome.add_evidence(
                "no_data",
                "No external connections provided — run TelemetryCheck first, or provide traffic_log / pcap_path.",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            return outcome

        if not connections:
            outcome.add_evidence(
                "no_external",
                "No external connections to inspect ✓",
                source=self.check_id,
            )
            outcome.result = CheckResult.PASS
            return outcome

        self._check_data_encryption(connections, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Encrypt all external connections using TLS 1.2+",
            "Do not transmit IMEI, MAC, serial, GPS, or credentials in cleartext",
            "Use HTTPS (not HTTP) for all cloud/backend API calls",
            "Minimise personal data transmitted — only send what is strictly necessary",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _check_data_encryption(
        self, connections: list[dict], outcome: CheckOutcome
    ) -> None:
        for conn in connections:
            dst = conn.get("hostname") or conn.get("dst_ip", "")
            port = conn.get("dst_port", 0)
            encrypted = conn.get("encrypted", None)
            payload = conn.get("payload", "")

            if port == 80 and _proto_is_http(payload):
                outcome.add_issue(
                    f"Cleartext HTTP to external host {dst}:{port} — external communications must use TLS"
                )
                outcome.add_test_step(
                    f"Cleartext HTTP — {dst}:{port}",
                    payload[:200],
                    "FAIL — unencrypted external HTTP",
                )

            if encrypted is False:
                outcome.add_issue(
                    f"Unencrypted connection to external host {dst}:{port} — all external communications must use TLS"
                )
            elif encrypted:
                outcome.add_evidence(
                    "encrypted_conn",
                    f"Encrypted connection to {dst}:{port} ✓",
                    source="traffic",
                )

            if payload:
                for pattern, label in SENSITIVE_PAYLOAD_PATTERNS:
                    if pattern.search(payload):
                        enc_label = "encrypted" if encrypted else "CLEARTEXT"
                        severity = "WARNING" if encrypted else "CRITICAL"
                        outcome.add_issue(
                            f"[{severity}] {label} found in {enc_label} payload to "
                            f"{dst}:{port} — review data minimisation compliance"
                        )
                        outcome.add_test_step(
                            f"Sensitive data in payload — {dst}:{port}",
                            f"{label} detected in {'encrypted' if encrypted else 'cleartext'} traffic",
                            f"{'WARNING' if encrypted else 'FAIL'}",
                        )

        if not outcome.issues:
            outcome.add_evidence(
                "no_sensitive_cleartext",
                "No sensitive data detected in cleartext external payloads ✓",
                source=self.check_id,
            )

    def _collect_external(
        self,
        traffic_log: list[dict] | None,
        pcap_path: str | None,
        outcome: CheckOutcome,
    ) -> list[dict]:
        # Reuse TelemetryCheck's PCAP parser
        tc = TelemetryCheck.__new__(TelemetryCheck)
        connections: list[dict] = list(traffic_log or [])
        if pcap_path:
            pcap_conns = tc._parse_pcap(pcap_path, outcome)
            connections += pcap_conns
        return [c for c in connections if _is_external(c.get("dst_ip", ""))]
