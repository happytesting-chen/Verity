"""
MTS 2.9.3 — Debug Interfaces Disabled

Test ID: 2.9.3
MTS Reference: CLS SP-151-5 §2.9.3
Description:
    Verify that debug and diagnostic network interfaces are disabled on the
    device. Checks for ADB (Android Debug Bridge) on TCP/5555, and other
    ports commonly associated with debug or backdoor access. Physical
    interfaces (JTAG, UART) are flagged as MANUAL since they require
    physical access to the device.

Dependencies: None. Consumes nmap scan_data produced by the port scanner stage.
"""

import socket
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

DEBUG_PORTS = {
    5555:  "ADB (Android Debug Bridge)",
    4444:  "ADB alternate",
    22222: "SSH debug alternate",
    4321:  "RealPort / debug",
    10000: "Webmin / debug interface",
    8888:  "HTTP debug / Jupyter",
    31337: "Back Orifice / backdoor",
}


class DebugInterfacesChecker:
    """
    MTS 2.9.3 — Check that debug network interfaces (ADB, backdoor ports)
    are disabled. JTAG/UART physical interfaces are flagged as MANUAL.
    """

    def run_2_9_3(self, scan_data: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]

            hi, he = self._check_debug_ports(ip, ports)
            issues += hi
            evidence += he

        evidence.append(
            "JTAG/UART physical debug interfaces: manual inspection required — "
            "verify hardware debug headers are removed or disabled in production units"
        )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.9.3",
            "section": "2.9",
            "section_label": "Other Attacks (Physical / Hardware)",
            "title": "Debug Interfaces Disabled",
            "cls_provision": "5.6-4",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable ADB over network (port 5555) in production firmware",
                "Remove all backdoor/debug accounts from production builds",
                "Verify UART is inaccessible or removed on physical interface",
                "Ensure JTAG headers are not populated on production PCBs",
            ],
            "reference": "CCC SP-151-5 §2.9.3",
            "checked_at": datetime.now().isoformat(),
        }

    def _check_debug_ports(self, ip: str, ports: list) -> tuple[list, list]:
        issues = []
        evidence = []

        for port, name in DEBUG_PORTS.items():
            if port in ports:
                issues.append(f"Potential debug interface on port {port}: {name}")
                evidence.append(f"Port {port} open — associated with: {name}")

        if 5555 in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect((ip, 5555))
                step(f"TCP connect {ip}:5555", "connected")
                banner = s.recv(512).decode(errors="ignore").strip()
                s.close()
                step(f"Banner grab {ip}:5555", banner[:500] or "(no banner)")
                issues.append(
                    f"ADB debug interface confirmed on port 5555: {banner[:60]}"
                )
            except Exception as exc:
                step(f"TCP connect {ip}:5555", f"Exception: {exc}")

        if not any(p in ports for p in DEBUG_PORTS):
            evidence.append("No known debug interface ports detected ✓")

        return issues, evidence
