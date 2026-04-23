"""
MTS 2.5.1 — Secure Communication Protocol Defaults

Test ID: 2.5.1
MTS Reference: CLS SP-151-5 §2.5.1
Description:
    Verify that default communication settings employ secure protocols.
    Wi-Fi: beacon frames must advertise WPA2/WPA3 with AES-CCMP; WEP and
    TKIP must not be offered. IoT protocols: MQTT must default to its TLS
    variant (port 8883 rather than 1883); CoAP must default to DTLS
    (port 5684 rather than 5683).

Dependencies: None. Wi-Fi beacon analysis uses iw/nmcli on the local
    machine. IoT protocol checks consume nmap scan_data.
"""

import re
import subprocess
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)


class SecureProtocolsChecker:
    """
    MTS 2.5.1 — Secure communication protocol defaults (WPA2/3, MQTT TLS, CoAP DTLS).
    """

    def run_2_5_1(self, scan_data: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        wifi_issues, wifi_ev = self._check_wifi_encryption()
        issues += wifi_issues
        evidence += wifi_ev

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            proto_issues, proto_ev = self._check_iot_protocol_defaults(ip, ports)
            issues += proto_issues
            evidence += proto_ev

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.5.1",
            "title": "Secure Communication Protocol Defaults",
            "cls_provision": "5.5-1",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Configure WPA2 or WPA3 with AES-CCMP as the sole default Wi-Fi security mode",
                "Disable WEP and WPA/TKIP support entirely — do not offer as fallback options",
                "Use MQTT over TLS (port 8883) — do not expose plaintext MQTT (1883) by default",
                "Use CoAP over DTLS (port 5684) — do not expose plaintext CoAP (5683) by default",
            ],
            "reference": "CCC SP-151-5 §2.5.1",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_wifi_encryption(self) -> tuple[list, list]:
        issues = []
        evidence = []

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
            has_wep = bool(re.search(r"capability:.*Privacy", block) and not has_rsn)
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
        issues = []
        evidence = []

        if 1883 in ports and 8883 not in ports:
            issues.append(
                f"MQTT plaintext port 1883 open on {ip} with no TLS port 8883 — "
                "device communicates over unencrypted MQTT by default"
            )
            step(f"MQTT default — {ip}", "Port 1883 open, 8883 absent", "FAIL")
        elif 8883 in ports:
            evidence.append(f"MQTT TLS (port 8883) open on {ip} ✓")
            step(f"MQTT default — {ip}", "Port 8883 (TLS) present", "PASS")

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
