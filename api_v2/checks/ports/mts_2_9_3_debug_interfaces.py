"""
checks.ports.mts_2_9_3_debug_interfaces
==================================================
MTS-2-9-3  ·  Debug Interfaces Disabled

Input  : TOOL_OUTPUT — scan (from NetworkScannerTool)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import socket
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

DEBUG_PORTS = {
    5555: "ADB (Android Debug Bridge)",
    4444: "ADB alternate",
    22222: "SSH debug alternate",
    4321: "RealPort / debug",
    10000: "Webmin / debug interface",
    8888: "HTTP debug / Jupyter",
    31337: "Back Orifice / backdoor",
}


class DebugInterfacesCheck(AuditCheck):
    check_id = "MTS-2-9-3"
    title = "Debug Interfaces Disabled"
    description = (
        "Verify that debug and diagnostic network interfaces are disabled. "
        "Checks for ADB (Android Debug Bridge) on TCP/5555 and other ports "
        "commonly associated with debug or backdoor access. Physical interfaces "
        "(JTAG, UART) are flagged as requiring manual inspection."
    )
    section = "2.9"
    section_label = "Other Attacks (Physical / Hardware)"
    category = "Ports"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.9.3"]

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
            ports = [p["port"] for p in host.get("ports", [])]

            for port, name in DEBUG_PORTS.items():
                if port in ports:
                    outcome.add_issue(
                        f"Potential debug interface on port {port}: {name} on {ip}"
                    )
                    outcome.add_test_step(
                        f"Port {port} open — {ip}",
                        f"Debug port associated with: {name}",
                        "FAIL — debug interface detected",
                    )

            if 5555 in ports:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(3)
                    s.connect((ip, 5555))
                    outcome.add_test_step(f"TCP connect {ip}:5555", "connected")
                    banner = s.recv(512).decode(errors="ignore").strip()
                    s.close()
                    outcome.add_test_step(
                        f"Banner grab {ip}:5555",
                        banner[:500] or "(no banner)",
                    )
                    if banner:
                        outcome.add_issue(
                            f"ADB debug interface confirmed on port 5555 at {ip}: {banner[:60]}"
                        )
                except Exception as exc:
                    outcome.add_test_step(f"TCP connect {ip}:5555", f"Exception: {exc}")

            if not any(p in ports for p in DEBUG_PORTS):
                outcome.add_evidence(
                    "no_debug_ports",
                    f"No known debug interface ports detected on {ip} ✓",
                    source="nmap",
                )

        outcome.add_evidence(
            "physical_interfaces",
            "JTAG/UART physical debug interfaces: manual inspection required — "
            "verify hardware debug headers are removed or disabled in production units",
            source=self.check_id,
        )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PARTIAL
        else:
            outcome.result = CheckResult.PARTIAL

        for rem in [
            "Disable ADB over network (port 5555) in production firmware",
            "Remove all backdoor/debug accounts from production builds",
            "Verify UART is inaccessible or removed on physical interface",
            "Ensure JTAG headers are not populated on production PCBs",
        ]:
            outcome.add_remediation(rem)

        return outcome
