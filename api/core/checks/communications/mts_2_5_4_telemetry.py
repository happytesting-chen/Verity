"""
MTS 2.5.4 — Telemetry Exfiltration Detection / Personal Data Encrypted in Transit

Test ID: 2.5.4
MTS Reference: CLS SP-151-5 §2.5.4
Description:
    Verify that the device does not exfiltrate sensitive or undisclosed
    telemetry data without user consent, and that all external communications
    are necessary and documented. Analyses captured network traffic (PCAP or
    connection log) to detect connections to known telemetry/analytics domains
    and unexpected outbound connections.

    When external connections are found, DataEncryptionChecker additionally
    verifies that personal and sensitive data transmitted externally is
    encrypted (CO-5 is only applicable when external connections are observed).

Dependencies: None. Consumes PCAP or connection log from the caller.
"""

import re
import ipaddress
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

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
    "telemetry", "analytics", "metrics", "stats", "tracking", "beacon",
    "ping", "report", "collect", "diagnos", "crashlog", "crashreport",
    "feedback", "usage",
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
    (re.compile(r"\b[A-Z0-9]{15}\b"),                                        "IMEI (15-digit)"),
    (re.compile(r"([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}"),                 "MAC address"),
    (re.compile(r'"serial":\s*"[^"]{4,}"',          re.IGNORECASE),          "Serial number"),
    (re.compile(r'"email":\s*"[^@"]+@[^"]+\.[^"]+"', re.IGNORECASE),        "Email address"),
    (re.compile(r'"location":|"lat(?:itude)?"|"lon(?:gitude)?"', re.IGNORECASE), "GPS location"),
    (re.compile(r'"ssid":\s*"[^"]+"',               re.IGNORECASE),          "Wi-Fi SSID"),
    (re.compile(r'"password":\s*"[^"]+"',            re.IGNORECASE),          "Password in payload"),
    (re.compile(r'"token":\s*"[^"]+"',               re.IGNORECASE),          "Auth token in payload"),
]


def proto_is_http(payload: str) -> bool:
    """Heuristic: does the payload look like plaintext HTTP?"""
    if not payload:
        return False
    first_line = payload.split("\n")[0].upper()
    return any(
        first_line.startswith(m)
        for m in ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "HTTP/")
    )


class TelemetryChecker:
    """
    MTS 2.5.4 — Detect unexpected or undisclosed telemetry exfiltration.
    """

    def run_2_5_4(
        self,
        traffic_log: list[dict] | None = None,
        pcap_path: str | None = None,
    ) -> dict:
        """
        Run telemetry exfiltration checks.

        Args:
            traffic_log: List of connection records with keys:
                         {proto, src_ip, src_port, dst_ip, dst_port,
                          hostname (opt), payload (opt), encrypted (opt)}
            pcap_path: Path to PCAP/PCAPNG file for deep packet inspection.

        Returns a result dict extended with ``external_connections`` — a list
        of connection records for external hosts, for use by DataEncryptionChecker.
        """
        step_begin()
        if not traffic_log and not pcap_path:
            return self._manual_result()

        connections = list(traffic_log or [])

        if pcap_path:
            pcap_conns, pcap_evidence = self._parse_pcap(pcap_path)
            connections += pcap_conns
        else:
            pcap_evidence = []

        issues, evidence = self._check_telemetry(connections)
        all_evidence = pcap_evidence + evidence

        for issue in issues:
            step("Telemetry finding", issue, "FAIL")

        external = [c for c in connections if self._is_external(c.get("dst_ip", ""))]

        result = "FAIL" if issues else ("PASS" if all_evidence else "MANUAL")
        return {
            "test_id": "2.5.4",
            "title": "Telemetry Exfiltration Detection",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": all_evidence,
            "test_steps": step_end(),
            "connections_analysed": len(connections),
            "external_connections": external,
            "remediation": [
                "Disable or opt-in telemetry collection; document all external endpoints",
                "Provide a privacy policy documenting what data is transmitted and why",
                "Allow users to opt out of telemetry from the admin interface",
                "Only transmit data necessary for device operation",
            ],
            "reference": "CCC SP-151-5 §2.5.4",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_telemetry(self, connections: list[dict]) -> tuple[list, list]:
        issues = []
        evidence = []
        external = [c for c in connections if self._is_external(c.get("dst_ip", ""))]

        if not external:
            evidence.append("No external connections observed ✓")
            return issues, evidence

        evidence.append(f"External connections observed: {len(external)}")

        for conn in external:
            dst = conn.get("dst_ip", "")
            hostname = conn.get("hostname", "")
            port = conn.get("dst_port", 0)
            proto = conn.get("proto", "tcp").lower()
            label = hostname or dst

            for tld in KNOWN_TELEMETRY_HOSTS:
                if tld in hostname.lower():
                    issues.append(
                        f"Connection to known telemetry host: {label}:{port} — "
                        "verify this is disclosed and consented to"
                    )
                    break
            else:
                for kw in TELEMETRY_DOMAIN_KEYWORDS:
                    if kw in hostname.lower():
                        issues.append(
                            f"Connection to potential telemetry host: {label}:{port} "
                            f"(keyword: '{kw}') — review necessity and disclosure"
                        )
                        break
                else:
                    evidence.append(f"External connection to {label}:{port}/{proto}")

        return issues, evidence

    def _parse_pcap(self, pcap_path: str) -> tuple[list[dict], list]:
        evidence = []
        connections = []

        try:
            import dpkt
        except ImportError:
            evidence.append(
                "dpkt library not installed — PCAP analysis unavailable. "
                "Install with: pip install dpkt"
            )
            return connections, evidence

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
                            payload = tcp.data.decode(errors="ignore") if tcp.data else ""
                            encrypted = tcp.dport in (443, 8443, 4443, 853)
                            connections.append({
                                "proto": "tcp",
                                "src_ip": src, "src_port": tcp.sport,
                                "dst_ip": dst, "dst_port": tcp.dport,
                                "payload": payload[:512],
                                "encrypted": encrypted,
                            })
                        elif isinstance(ip.data, dpkt.udp.UDP):
                            udp = ip.data
                            connections.append({
                                "proto": "udp",
                                "src_ip": src, "src_port": udp.sport,
                                "dst_ip": dst, "dst_port": udp.dport,
                                "payload": udp.data.decode(errors="ignore")[:256] if udp.data else "",
                                "encrypted": udp.dport in (443, 853),
                            })
                    except Exception:
                        continue

            evidence.append(
                f"PCAP parsed: {pcap_path} — {pkt_count} packets, "
                f"{len(connections)} IP connections extracted"
            )
        except Exception as exc:
            evidence.append(f"Failed to parse PCAP {pcap_path}: {exc}")

        return connections, evidence

    @staticmethod
    def _is_external(ip_str: str) -> bool:
        if not ip_str:
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
            return not any(addr in net for net in PRIVATE_RANGES)
        except ValueError:
            return False

    @staticmethod
    def _manual_result() -> dict:
        return {
            "test_id": "2.5.4",
            "title": "Telemetry Exfiltration Detection",
            "cls_provision": "6.5",
            "result": "MANUAL",
            "issues": [],
            "evidence": ["No traffic data provided. Provide traffic_log or pcap_path."],
            "test_steps": step_end(),
            "connections_analysed": 0,
            "external_connections": [],
            "remediation": [
                "Capture traffic with: tcpdump -i <iface> -w capture.pcap",
                "Or use mitmproxy to intercept and log HTTP/HTTPS connections",
                "Provide pcap_path pointing to the capture file",
                "Alternatively provide traffic_log from netstat/ss output",
            ],
            "reference": "CCC SP-151-5 §2.5.4",
            "checked_at": datetime.now().isoformat(),
        }


class DataEncryptionChecker:
    """
    MTS 2.5.4 (data encryption subset) — Check that external communications
    carrying personal data are encrypted. Only meaningful when telemetry
    or outbound connections have been observed.
    """

    def run_2_5_4(
        self,
        external_connections: list[dict] | None = None,
        traffic_log: list[dict] | None = None,
        pcap_path: str | None = None,
    ) -> dict:
        """
        Check that sensitive personal data transmitted externally is encrypted.

        Args:
            external_connections: Pre-filtered list of external connection
                dicts from TelemetryChecker.run_2_5_4. When provided,
                traffic_log and pcap_path are ignored.
            traffic_log: Fallback — full connection log (filtered internally).
            pcap_path:   Fallback — path to PCAP file (parsed internally).
        """
        step_begin()

        if external_connections is not None:
            connections = external_connections
        elif traffic_log or pcap_path:
            connections = self._collect_external(traffic_log, pcap_path)
        else:
            return {
                "test_id": "2.5.4",
                "title": "Personal Data Encrypted in Transit",
                "cls_provision": "N/A",
                "result": "MANUAL",
                "issues": [],
                "evidence": [
                    "No external connections provided — run TelemetryChecker first, "
                    "or provide traffic_log / pcap_path."
                ],
                "test_steps": step_end(),
                "remediation": [],
                "reference": "CCC SP-151-5 §2.5.4",
                "checked_at": datetime.now().isoformat(),
            }

        if not connections:
            return {
                "test_id": "2.5.4",
                "title": "Personal Data Encrypted in Transit",
                "cls_provision": "N/A",
                "result": "PASS",
                "issues": [],
                "evidence": ["No external connections to inspect ✓"],
                "test_steps": step_end(),
                "remediation": [],
                "reference": "CCC SP-151-5 §2.5.4",
                "checked_at": datetime.now().isoformat(),
            }

        issues, evidence = self._check_data_encryption(connections)

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.4",
            "title": "Personal Data Encrypted in Transit",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Encrypt all external connections using TLS 1.2+",
                "Do not transmit IMEI, MAC, serial, GPS, or credentials in cleartext",
                "Use HTTPS (not HTTP) for all cloud/backend API calls",
                "Minimise personal data transmitted — only send what is strictly necessary",
            ],
            "reference": "CCC SP-151-5 §2.5.4",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_data_encryption(self, connections: list[dict]) -> tuple[list, list]:
        issues = []
        evidence = []

        for conn in connections:
            dst = conn.get("hostname") or conn.get("dst_ip", "")
            port = conn.get("dst_port", 0)
            encrypted = conn.get("encrypted", None)
            payload = conn.get("payload", "")

            if port == 80 and proto_is_http(payload):
                issues.append(
                    f"Cleartext HTTP to external host {dst}:{port} — "
                    "external communications must use TLS"
                )
                step(
                    f"Cleartext HTTP — {dst}:{port}",
                    payload[:200],
                    "FAIL — unencrypted external HTTP",
                )

            if encrypted is False:
                issues.append(
                    f"Unencrypted connection to external host {dst}:{port} — "
                    "all external communications must use TLS"
                )
            elif encrypted:
                evidence.append(f"Encrypted connection to {dst}:{port} ✓")

            if payload:
                for pattern, label in SENSITIVE_PAYLOAD_PATTERNS:
                    if pattern.search(payload):
                        enc_label = "encrypted" if encrypted else "CLEARTEXT"
                        severity = "WARNING" if encrypted else "CRITICAL"
                        issues.append(
                            f"[{severity}] {label} found in {enc_label} payload to "
                            f"{dst}:{port} — review data minimisation compliance"
                        )
                        step(
                            f"Sensitive data in payload — {dst}:{port}",
                            f"{label} detected in {'encrypted' if encrypted else 'cleartext'} traffic",
                            f"{'WARNING' if encrypted else 'FAIL'}",
                        )

        if not issues:
            evidence.append(
                "No sensitive data detected in cleartext external payloads ✓"
            )

        return issues, evidence

    def _collect_external(
        self,
        traffic_log: list[dict] | None,
        pcap_path: str | None,
    ) -> list[dict]:
        tc = TelemetryChecker()
        connections: list[dict] = list(traffic_log or [])
        if pcap_path:
            pcap_conns, _ = tc._parse_pcap(pcap_path)
            connections += pcap_conns
        return [c for c in connections if tc._is_external(c.get("dst_ip", ""))]
