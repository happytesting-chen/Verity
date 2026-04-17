"""
modules/scanner.py
Network scanning using python-nmap (wraps nmap binary).
"""

import os
import subprocess
import tempfile

import nmap
import socket
import logging
from typing import Any

from api.settings import settings

logger = logging.getLogger(__name__)

# ── Scanning arguments ────────────────────────────────────────────────────────
NETWORK_DISCOVERY_ARGS = "-sn"

# TCP: full port range with service/OS detection
TCP_SCAN_ARGS = "-sV -O -sT --script=banner --min-rate 300 -p-"

# UDP: targeted list of IoT/router-relevant ports only
UDP_PORTS = ",".join(map(str, [
    53,    # DNS
    67,    # DHCP server
    68,    # DHCP client
    69,    # TFTP
    123,   # NTP
    137,   # NetBIOS name service
    138,   # NetBIOS datagram
    161,   # SNMP
    162,   # SNMP trap
    500,   # IKE (VPN)
    514,   # Syslog
    1900,  # UPnP / SSDP
    4500,  # IKE NAT traversal
    5351,  # NAT-PMP
    5353,  # mDNS
    5683,  # CoAP (IoT)
]))
UDP_SCAN_ARGS = f"-sU -sV --script=banner --min-rate 300 -p {UDP_PORTS}"


class NetworkScanner:

    def detect_local_subnet(self) -> str:
        """Best-effort local subnet detection."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            parts = ip.rsplit(".", 1)
            return f"{parts[0]}.0/24"
        except Exception:
            return settings.DEFAULT_TEST_SUBNET

    # ── Host discovery ────────────────────────────────────────────────────────
    def discover_hosts(self, subnet: str) -> list[dict]:
        """Ping-sweep a subnet; returns live hosts with basic info."""
        nm = nmap.PortScanner()
        logger.debug("[CMD] nmap %s %s", NETWORK_DISCOVERY_ARGS, subnet)
        nm.scan(hosts=subnet, arguments=NETWORK_DISCOVERY_ARGS)
        hosts = []
        for host in nm.all_hosts():
            info = nm[host]
            hosts.append(
                {
                    "ip": host,
                    "hostname": info.hostname() or "",
                    "state": info.state(),
                    "mac": info.get("addresses", {}).get("mac", ""),
                    "vendor": (
                        list(info.get("vendor", {}).values())[0]
                        if info.get("vendor")
                        else ""
                    ),
                }
            )
        return hosts

    # ── Full port scan ────────────────────────────────────────────────────────
    def scan(self, target: str) -> dict[str, Any]:
        """
        Two-phase scan:
          Phase 1 — TCP SYN/connect across all 65535 ports.
          Phase 2 — UDP on a curated set of IoT/router-relevant ports.
        Results are merged into a single scan_data dict so the rest of the
        pipeline is unaffected.
        """
        tcp_nm, tcp_cmd, tcp_raw = self._run_nmap(TCP_SCAN_ARGS, target)
        udp_nm, udp_cmd, udp_raw = self._run_nmap(UDP_SCAN_ARGS, target)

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
                # Avoid duplicates (port+proto pair)
                existing = {(p["port"], p["proto"]) for p in host_map[host]["ports"]}
                for p in udp_ports:
                    if (p["port"], p["proto"]) not in existing:
                        host_map[host]["ports"].append(p)
            else:
                # Host only appeared in UDP scan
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

        combined_cmd = f"{tcp_cmd}  &&  {udp_cmd}"
        combined_raw = (
            f"=== TCP scan ===\n{tcp_raw}\n\n=== UDP scan ===\n{udp_raw}"
        )

        return {
            "target": target,
            "hosts": list(host_map.values()),
            "command": combined_cmd,
            "raw_output": combined_raw,
        }

    def _run_nmap(
        self, args: str, target: str
    ) -> tuple[nmap.PortScanner, str, str]:
        """Run a single nmap invocation; return (PortScanner, cmd_str, raw_stdout)."""
        cmd = ["nmap"] + args.split() + [target]
        cmd_str = " ".join(cmd)
        logger.debug("[CMD] %s", cmd_str)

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
            logger.warning("nmap subprocess error: %s", exc)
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
        Pull open (and UDP open|filtered) ports from a parsed nmap host entry.

        TCP ports: only state == "open" is included.
        UDP ports: both "open" and "open|filtered" are included — nmap cannot
        confirm a UDP port is closed without a response, so open|filtered means
        the port may well be listening.  The `state` field is preserved so
        downstream checks can treat the two cases differently if needed.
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

    def enumerate_services(self, scan_data: dict) -> dict:
        """Extract and enrich service info from scan results."""
        services = []
        for host in scan_data.get("hosts", []):
            for port_info in host.get("ports", []):
                service_entry = {
                    "ip": host["ip"],
                    "port": port_info["port"],
                    "service": port_info.get("service", ""),
                    "version": port_info.get("version", ""),
                    "product": port_info.get("product", ""),
                    "banner": port_info.get("banner", ""),
                    "risk_flags": self._flag_risky_service(port_info),
                }
                services.append(service_entry)
        return {"services": services, "total": len(services)}

    def _flag_risky_service(self, port_info: dict) -> list[str]:
        flags = []
        port = port_info.get("port", 0)
        svc = port_info.get("service", "").lower()
        if port in (23, 2323) or "telnet" in svc:
            flags.append("CLEARTEXT_PROTOCOL:telnet")
        if port == 21 or "ftp" in svc:
            flags.append("CLEARTEXT_PROTOCOL:ftp")
        if port in (1883,) or "mqtt" in svc:
            flags.append("UNENCRYPTED_IOT:mqtt")
        if port == 7547 or "cwmp" in svc:
            flags.append("ROUTER_MGMT:TR-069")
        if port in (5555,) or "adb" in svc:
            flags.append("ANDROID_DEBUG:adb")
        if port == 1900 or "upnp" in svc:
            flags.append("IOT_DISCOVERY:upnp")
        return flags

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
