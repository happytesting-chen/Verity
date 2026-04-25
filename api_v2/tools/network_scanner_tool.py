"""
tools.network_scanner_tool
=============================================================
TOOL-NET-001  ·  Network port and service scanner.

Feeds      : network checks via output key ``scan``
Prerequisites:
  - nmap_installed : nmap binary must be present on PATH
  - target_present : context must supply a non-empty ``target`` value
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from typing import Any, Generator

import nmap

from core.base import AuditTool
from core.models import PrerequisiteSpec

# ── Scanning arguments ────────────────────────────────────────────────────────
_TCP_SCAN_ARGS = "-sV -O -sT --script=banner --min-rate 300 -p-"

_UDP_PORTS = ",".join(
    map(
        str,
        [
            53,  # DNS
            67,  # DHCP server
            68,  # DHCP client
            69,  # TFTP
            123,  # NTP
            137,  # NetBIOS name service
            138,  # NetBIOS datagram
            161,  # SNMP
            162,  # SNMP trap
            500,  # IKE (VPN)
            514,  # Syslog
            1900,  # UPnP / SSDP
            4500,  # IKE NAT traversal
            5351,  # NAT-PMP
            5353,  # mDNS
            5683,  # CoAP (IoT)
        ],
    )
)
_UDP_SCAN_ARGS = f"-sU -sV --script=banner --min-rate 300 -p {_UDP_PORTS}"


class NetworkScannerTool(AuditTool):
    """
    Runs a two-phase nmap scan (TCP full-port + targeted UDP) against a
    single target and normalises the results into a unified host map.

    Context keys consumed
    ---------------------
    target : str
        IP address, hostname, or CIDR range to scan.

    Output keys produced
    --------------------
    scan : dict
        Keys: target (str), hosts (list[dict]), command (str), raw_output (str).
        Each host dict contains: ip, hostname, state, mac, vendor, os, ports.
        Each port dict contains: port, proto, state, service, version, product,
        extrainfo, banner.
    """

    tool_id = "TOOL-NETWORK-SCANNER"
    title = "Network port and service scanner"
    description = (
        "Performs a two-phase nmap scan — TCP across all 65535 ports with service "
        "and OS detection, followed by UDP on a curated set of IoT/router-relevant "
        "ports. Results are merged into a single normalised scan dict."
    )
    category = "Network"
    output_keys = ["scan"]

    # depends_on_tool_ids: list[str] = []

    prerequisite_specs = [
        PrerequisiteSpec(
            name="nmap_installed",
            description="nmap binary must be present on PATH.",
            required=True,
        ),
        PrerequisiteSpec(
            name="target_present",
            description="context['target'] must be a non-empty string.",
            required=True,
        ),
    ]

    # ---- Prerequisite checks -----------------------------------------------

    def prerequisite_checks(
        self, context: dict[str, Any]
    ) -> Generator[tuple[PrerequisiteSpec, bool, str], None, None]:

        # 1. nmap binary
        if shutil.which("nmap") is not None:
            yield self.prerequisite_specs[0], True, ""
        else:
            yield self.prerequisite_specs[0], False, "nmap not found on PATH"

        # 2. Target
        target = context.get("target", "")
        if target:
            yield self.prerequisite_specs[1], True, ""
        else:
            yield self.prerequisite_specs[
                1
            ], False, "'target' key missing or empty in context"

    # ---- Execution ---------------------------------------------------------

    def execute(self, context: dict[str, Any]) -> dict[str, Any]:
        target: str = context["target"]

        tcp_nm, tcp_cmd, tcp_raw = self._run_nmap(_TCP_SCAN_ARGS, target)
        udp_nm, udp_cmd, udp_raw = self._run_nmap(_UDP_SCAN_ARGS, target)

        # Build host map from TCP results (primary — carries OS/vendor/hostname)
        host_map: dict[str, dict] = {}
        for host in tcp_nm.all_hosts():
            info = tcp_nm[host]
            host_map[host] = {
                "ip": host,
                "hostname": info.hostname() or "",
                "state": info.state(),
                "mac": info.get("addresses", {}).get("mac", ""),
                "vendor": (
                    list(info.get("vendor", {}).values())[0]
                    if info.get("vendor")
                    else ""
                ),
                "os": self._extract_os(info),
                "ports": self._extract_ports(info),
            }

        # Merge UDP results — add open UDP ports to matching hosts
        for host in udp_nm.all_hosts():
            info = udp_nm[host]
            udp_ports = self._extract_ports(info)
            if host in host_map:
                existing = {(p["port"], p["proto"]) for p in host_map[host]["ports"]}
                for p in udp_ports:
                    if (p["port"], p["proto"]) not in existing:
                        host_map[host]["ports"].append(p)
            else:
                host_map[host] = {
                    "ip": host,
                    "hostname": info.hostname() or "",
                    "state": info.state(),
                    "mac": info.get("addresses", {}).get("mac", ""),
                    "vendor": (
                        list(info.get("vendor", {}).values())[0]
                        if info.get("vendor")
                        else ""
                    ),
                    "os": self._extract_os(info),
                    "ports": udp_ports,
                }

        return {
            "scan": {
                "target": target,
                "hosts": list(host_map.values()),
                "command": f"{tcp_cmd}  &&  {udp_cmd}",
                "raw_output": f"=== TCP scan ===\n{tcp_raw}\n\n=== UDP scan ===\n{udp_raw}",
            }
        }

    # ---- Private helpers ---------------------------------------------------

    def _run_nmap(self, args: str, target: str) -> tuple[nmap.PortScanner, str, str]:
        cmd = ["nmap"] + args.split() + [target]
        cmd_str = " ".join(cmd)

        xml_fd, xml_path = tempfile.mkstemp(suffix=".xml")
        os.close(xml_fd)
        raw_output = ""
        xml_data = ""
        try:
            proc = subprocess.run(
                cmd + ["-oX", xml_path],
                capture_output=True,
                text=True,
            )
            raw_output = proc.stdout or ""
            with open(xml_path) as f:
                xml_data = f.read()
        except Exception as exc:
            pass
        finally:
            try:
                os.unlink(xml_path)
            except OSError:
                pass

        nm = nmap.PortScanner()
        if xml_data.strip():
            nm.analyse_nmap_xml_scan(xml_data)
        return nm, cmd_str, raw_output

    def _extract_ports(self, host_info) -> list[dict]:
        """
        TCP: only state == "open".
        UDP: "open" and "open|filtered" — nmap cannot confirm closed without a
        response, so open|filtered is included with state preserved for callers.
        """
        ports = []
        for proto in host_info.all_protocols():
            for port, pdata in host_info[proto].items():
                state = pdata["state"]
                if state == "open" or (proto == "udp" and state == "open|filtered"):
                    ports.append(
                        {
                            "port": port,
                            "proto": proto,
                            "state": state,
                            "service": pdata.get("name", ""),
                            "version": pdata.get("version", ""),
                            "product": pdata.get("product", ""),
                            "extrainfo": pdata.get("extrainfo", ""),
                            "banner": pdata.get("script", {}).get("banner", ""),
                        }
                    )
        return ports

    def _extract_os(self, host_info) -> dict:
        try:
            osmatch = host_info.get("osmatch", [{}])
            if osmatch:
                first = osmatch[0]
                return {
                    "name": first.get("name", ""),
                    "accuracy": first.get("accuracy", ""),
                }
        except Exception:
            pass
        return {}
