"""
MTS 2.5.4 (Data Encryption) — Personal Data Encrypted in Transit

Test ID: 2.5.4 (data encryption subset)
MTS Reference: CLS SP-151-5 §2.5.4
Description:
    Verify that personal and sensitive data transmitted externally is encrypted.
    This check is only invoked when external telemetry or outbound connections
    have been detected by mts_2_5_4_telemetry.TelemetryChecker.run_2_5_4
    (i.e. it is dependent on the telemetry detection result). Inspects the
    external connections for cleartext HTTP transfers and sensitive data
    patterns (IMEI, MAC address, serial number, email, GPS location, SSID,
    passwords, auth tokens) in payload content.

Dependencies:
    mts_2_5_4_telemetry.TelemetryChecker.run_2_5_4 — the
    ``external_connections`` list from that result is passed in here.
    This checker should only be called when external_connections is non-empty.
"""

import re
import ipaddress
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end
from .mts_2_5_4_telemetry import proto_is_http, PRIVATE_RANGES

logger = logging.getLogger(__name__)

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
        from .mts_2_5_4_telemetry import TelemetryChecker

        tc = TelemetryChecker()
        connections: list[dict] = list(traffic_log or [])
        if pcap_path:
            pcap_conns, _ = tc._parse_pcap(pcap_path)
            connections += pcap_conns
        return [c for c in connections if tc._is_external(c.get("dst_ip", ""))]
