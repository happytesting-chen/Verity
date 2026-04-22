"""
MTS 2.5.4 — Telemetry Exfiltration Detection

Test ID: 2.5.4
MTS Reference: CLS SP-151-5 §2.5.4
Description:
    Verify that the device does not exfiltrate sensitive or undisclosed
    telemetry data without user consent, and that all external communications
    are necessary and documented. Analyses captured network traffic (PCAP or
    connection log) to detect connections to known telemetry/analytics domains
    and unexpected outbound connections.

    When telemetry is found, the result includes an ``external_connections``
    list that mts_2_5_4_data_encryption.DataEncryptionChecker.run_2_5_4 uses
    to check whether those connections are encrypted (CO-5 is only applicable
    when telemetry is actually being sent out).

Dependencies:
    Produces ``external_connections`` output consumed by
    mts_2_5_4_data_encryption.DataEncryptionChecker.run_2_5_4.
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
        of connection records for external hosts, for use by the data encryption
        checker (mts_2_5_4_data_encryption).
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
            "cls_provision": "N/A",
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


def proto_is_http(payload: str) -> bool:
    """Heuristic: does the payload look like plaintext HTTP?"""
    if not payload:
        return False
    first_line = payload.split("\n")[0].upper()
    return any(
        first_line.startswith(m)
        for m in ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "HTTP/")
    )
