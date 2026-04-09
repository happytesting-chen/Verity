"""
modules/scanner.py
Network scanning using python-nmap (wraps nmap binary).
Falls back to socket-based scanning when nmap is unavailable.
"""

import socket
import subprocess
import logging
import ipaddress
from typing import Any

logger = logging.getLogger(__name__)

try:
    import nmap

    NMAP_OK = True
except ImportError:
    NMAP_OK = False
    logger.warning("python-nmap not found — using socket fallback")


# ── Common IoT/router ports ───────────────────────────────────────────────────
QUICK_PORTS = "21,22,23,25,53,80,443,8080,8443,8888"
FULL_PORTS = (
    "21,22,23,25,53,80,81,443,445,554,1080,1883,1900,"
    "2323,3000,3306,4443,5000,5555,7547,8080,8081,8443,"
    "8888,9000,9090,9100,37777,49152"
)
COMMON_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    443: "https",
    445: "smb",
    554: "rtsp",
    1883: "mqtt",
    1900: "upnp",
    3306: "mysql",
    5555: "adb",
    7547: "cwmp",
    8080: "http-alt",
    8443: "https-alt",
}


class NetworkScanner:
    # ── Availability checks ───────────────────────────────────────────────────
    def nmap_available(self) -> bool:
        if not NMAP_OK:
            return False
        try:
            subprocess.run(["nmap", "--version"], capture_output=True, timeout=5)
            return True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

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
            return "192.168.1.0/24"

    # ── Host discovery ────────────────────────────────────────────────────────
    def discover_hosts(self, subnet: str) -> list[dict]:
        """Ping-sweep a subnet; returns live hosts with basic info."""
        if self.nmap_available():
            return self._nmap_discover(subnet)
        return self._socket_discover(subnet)

    def _nmap_discover(self, subnet: str) -> list[dict]:
        nm = nmap.PortScanner()
        args = "-sn --min-rate 1000"
        logger.debug("[CMD] nmap %s %s", args, subnet)
        nm.scan(hosts=subnet, arguments=args)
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

    def _socket_discover(self, subnet: str) -> list[dict]:
        """TCP socket fallback — checks port 80 to infer host liveness."""
        logger.debug("[PROBE] Socket discovery on %s (nmap unavailable)", subnet)
        hosts = []
        try:
            network = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            network = ipaddress.ip_network("192.168.1.0/24", strict=False)

        for ip in list(network.hosts())[:254]:
            ip_str = str(ip)
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.3)
                result = s.connect_ex((ip_str, 80))
                s.close()
                if result == 0:
                    try:
                        hostname = socket.gethostbyaddr(ip_str)[0]
                    except Exception:
                        hostname = ""
                    hosts.append(
                        {
                            "ip": ip_str,
                            "hostname": hostname,
                            "state": "up",
                            "mac": "",
                            "vendor": "",
                        }
                    )
            except Exception:
                pass
        return hosts

    # ── Full port scan ────────────────────────────────────────────────────────
    def scan(self, target: str, scan_type: str = "full") -> dict[str, Any]:
        if self.nmap_available():
            return self._nmap_scan(target, scan_type)
        return self._socket_scan(target, scan_type)

    def _nmap_scan(self, target: str, scan_type: str) -> dict:
        nm = nmap.PortScanner()
        ports = FULL_PORTS if scan_type == "full" else QUICK_PORTS
        args = f"-sV -O --script=banner -p {ports} --min-rate 500"
        if scan_type == "aggressive":
            args = f"-A -p {ports} --min-rate 1000"
        logger.debug("[CMD] nmap %s %s", args, target)
        nm.scan(hosts=target, arguments=args)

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
        return {"target": target, "scan_type": scan_type, "hosts": hosts}

    def _socket_scan(self, target: str, scan_type: str) -> dict:
        """Pure-socket fallback scanner."""
        ports_str = FULL_PORTS if scan_type == "full" else QUICK_PORTS
        port_list = [int(p) for p in ports_str.split(",")]
        logger.debug("[PROBE] Socket scan %s → ports %s (nmap unavailable)", target, ports_str)
        open_ports = []
        for port in port_list:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.5)
                if s.connect_ex((target, port)) == 0:
                    banner = self._grab_banner(s, port)
                    open_ports.append(
                        {
                            "port": port,
                            "proto": "tcp",
                            "service": COMMON_SERVICES.get(port, "unknown"),
                            "version": "",
                            "product": "",
                            "extrainfo": "",
                            "banner": banner,
                        }
                    )
                s.close()
            except Exception:
                pass
        try:
            hostname = socket.gethostbyaddr(target)[0]
        except Exception:
            hostname = ""
        return {
            "target": target,
            "scan_type": scan_type,
            "hosts": [
                {
                    "ip": target,
                    "hostname": hostname,
                    "state": "up",
                    "mac": "",
                    "vendor": "",
                    "os": {},
                    "ports": open_ports,
                }
            ],
        }

    def _grab_banner(self, sock: socket.socket, port: int) -> str:
        try:
            if port in (80, 8080, 8081, 8888):
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port == 21:
                pass  # FTP sends banner automatically
            banner = sock.recv(1024).decode(errors="ignore").strip()
            return banner[:512]
        except Exception:
            return ""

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

    @staticmethod
    def _extract_os(host_info) -> dict:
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
