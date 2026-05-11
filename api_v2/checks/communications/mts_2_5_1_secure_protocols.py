"""
checks.communications.mts_2_5_1_secure_protocols
==================================================
MTS-2-5-1  ·  Secure Communication Protocol Defaults

Input  : TOOL_OUTPUT — scan (from NetworkScannerTool)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import re
import subprocess
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec


class SecureProtocolsCheck(AuditCheck):
    check_id = "MTS-2-5-1"
    title = "Secure Communication Protocol Defaults"
    description = (
        "Verify that default communication settings employ secure protocols. "
        "Wi-Fi: beacon frames must advertise WPA2/WPA3 with AES-CCMP; WEP and TKIP "
        "must not be offered. IoT protocols: MQTT must default to TLS (port 8883); "
        "CoAP must default to DTLS (port 5684)."
    )
    section = "2.5"
    section_label = "Communications"
    category = "Communications"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.5.1"]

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

        self._check_wifi_encryption(outcome)

        for host in scan.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            self._check_iot_protocol_defaults(ip, ports, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Configure WPA2 or WPA3 with AES-CCMP as the sole default Wi-Fi security mode",
            "Disable WEP and WPA/TKIP support entirely — do not offer as fallback options",
            "Use MQTT over TLS (port 8883) — do not expose plaintext MQTT (1883) by default",
            "Use CoAP over DTLS (port 5684) — do not expose plaintext CoAP (5683) by default",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _check_wifi_encryption(self, outcome: CheckOutcome) -> None:
        try:
            iw_dev = subprocess.run(
                ["iw", "dev"], capture_output=True, text=True, timeout=5
            )
            ifaces = re.findall(r"Interface\s+(\S+)", iw_dev.stdout)
            if ifaces:
                iface = ifaces[0]
                scan = subprocess.run(
                    ["iw", "dev", iface, "scan"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                output = scan.stdout
                outcome.add_test_step(
                    f"iw dev {iface} scan", output[:3000] or "(no output)"
                )
                if output.strip():
                    self._parse_iw_scan(output, outcome)
                    return
                outcome.add_evidence(
                    "wifi", f"Wi-Fi scan on {iface}: no networks in range", source="iw"
                )
                return
        except FileNotFoundError:
            pass
        except subprocess.TimeoutExpired:
            outcome.add_evidence(
                "wifi_timeout", "Wi-Fi scan timed out — check manually", source="iw"
            )
            return

        try:
            nm = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,SECURITY", "device", "wifi", "list"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if nm.returncode == 0 and nm.stdout.strip():
                outcome.add_test_step("nmcli wifi scan", nm.stdout[:3000])
                self._parse_nmcli_scan(nm.stdout, outcome)
                return
        except FileNotFoundError:
            pass

        outcome.add_evidence(
            "wifi_manual",
            "Wi-Fi encryption scan skipped — iw and nmcli not available. "
            "Manually verify WPA2/WPA3 AES-CCMP is the default; WEP and TKIP must not be offered.",
            source=self.check_id,
        )
        outcome.add_test_step(
            "Wi-Fi encryption scan", "iw and nmcli not available", "MANUAL"
        )

    def _parse_iw_scan(self, output: str, outcome: CheckOutcome) -> None:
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
                outcome.add_issue(
                    f"Wi-Fi '{ssid}': WEP detected — WEP is cryptographically broken; upgrade to WPA2/WPA3"
                )
                outcome.add_test_step(
                    f"Wi-Fi beacon — {ssid}", "WEP (Privacy bit, no RSN IE)", "FAIL"
                )
            elif has_tkip_only:
                outcome.add_issue(
                    f"Wi-Fi '{ssid}': WPA/TKIP only (no AES-CCMP) — TKIP is deprecated; configure AES-CCMP"
                )
                outcome.add_test_step(
                    f"Wi-Fi beacon — {ssid}", "TKIP without CCMP", "FAIL"
                )
            elif has_rsn and has_ccmp:
                label = "WPA3" if is_wpa3 else "WPA2"
                outcome.add_evidence(
                    "wifi_ok", f"Wi-Fi '{ssid}': {label}/AES-CCMP ✓", source="iw"
                )
                outcome.add_test_step(
                    f"Wi-Fi beacon — {ssid}", f"{label} AES-CCMP", "PASS"
                )
            elif has_rsn:
                outcome.add_issue(
                    f"Wi-Fi '{ssid}': RSN IE present but AES-CCMP not advertised — verify cipher suite configuration"
                )
                outcome.add_test_step(
                    f"Wi-Fi beacon — {ssid}", "RSN without CCMP", "FAIL"
                )

        if not outcome.issues and not outcome.evidence:
            outcome.add_evidence(
                "wifi_empty", "Wi-Fi beacon scan: no networks detected", source="iw"
            )

    def _parse_nmcli_scan(self, output: str, outcome: CheckOutcome) -> None:
        for line in output.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            ssid = parts[0].strip() or "(hidden)"
            security = parts[1].strip().upper()

            if not security or security == "--":
                outcome.add_issue(
                    f"Wi-Fi '{ssid}': open network (no security) — configure WPA2/WPA3"
                )
            elif "WEP" in security:
                outcome.add_issue(
                    f"Wi-Fi '{ssid}': WEP detected — upgrade to WPA2/WPA3 AES-CCMP"
                )
            elif "WPA3" in security or "WPA2" in security:
                outcome.add_evidence(
                    "wifi_ok", f"Wi-Fi '{ssid}': {security} ✓", source="nmcli"
                )
            elif "WPA" in security:
                outcome.add_issue(
                    f"Wi-Fi '{ssid}': WPA/TKIP only — configure WPA2/WPA3 AES-CCMP"
                )

    def _check_iot_protocol_defaults(
        self, ip: str, ports: list, outcome: CheckOutcome
    ) -> None:
        if 1883 in ports and 8883 not in ports:
            outcome.add_issue(
                f"MQTT plaintext port 1883 open on {ip} with no TLS port 8883 — "
                "device communicates over unencrypted MQTT by default"
            )
            outcome.add_test_step(
                f"MQTT default — {ip}", "Port 1883 open, 8883 absent", "FAIL"
            )
        elif 8883 in ports:
            outcome.add_evidence(
                "mqtt_tls", f"MQTT TLS (port 8883) open on {ip} ✓", source="nmap"
            )
            outcome.add_test_step(
                f"MQTT default — {ip}", "Port 8883 (TLS) present", "PASS"
            )

        if 5683 in ports and 5684 not in ports:
            outcome.add_issue(
                f"CoAP plaintext port 5683 open on {ip} with no DTLS port 5684 — "
                "CoAP traffic is unencrypted by default"
            )
            outcome.add_test_step(
                f"CoAP default — {ip}", "Port 5683 open, 5684 absent", "FAIL"
            )
        elif 5684 in ports:
            outcome.add_evidence(
                "coap_dtls", f"CoAP DTLS (port 5684) open on {ip} ✓", source="nmap"
            )
            outcome.add_test_step(
                f"CoAP default — {ip}", "Port 5684 (DTLS) present", "PASS"
            )
