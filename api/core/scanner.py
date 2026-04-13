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
HOST_SCANNING_ARGS = "-sV -O -sT --script=banner --min-rate 300 -p-"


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
        cmd = ["nmap"] + HOST_SCANNING_ARGS.split() + [target]
        cmd_str = " ".join(cmd)
        logger.debug("[CMD] %s", cmd_str)

        # Run nmap once: human-readable output to stdout, XML to a temp file.
        # The XML is fed into python-nmap for structured parsing; stdout is kept
        # verbatim so the report can show the exact nmap output.
        xml_fd, xml_path = tempfile.mkstemp(suffix=".xml")
        os.close(xml_fd)
        raw_output = ""
        xml_data = ""
        try:
            proc = subprocess.run(
                cmd + ["-oX", xml_path],
                capture_output=True,
                text=True,
                timeout=600,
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

        hosts = []
        for host in nm.all_hosts():
            info = nm[host]
            open_ports = []
            for proto in info.all_protocols():
                for port, pdata in info[proto].items():
                    if pdata["state"] == "open":
                        open_ports.append(
                            {
                                "port": port,
                                "proto": proto,
                                "service": pdata.get("name", ""),
                                "version": pdata.get("version", ""),
                                "product": pdata.get("product", ""),
                                "extrainfo": pdata.get("extrainfo", ""),
                                "banner": pdata.get("script", {}).get("banner", ""),
                            }
                        )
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
                    "os": self._extract_os(info),
                    "ports": open_ports,
                }
            )
        return {
            "target": target,
            "hosts": hosts,
            "command": cmd_str,
            "raw_output": raw_output,
        }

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
