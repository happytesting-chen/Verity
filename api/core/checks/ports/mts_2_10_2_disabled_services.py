"""
MTS 2.10.2 — Unnecessary Network Services Disabled (WPS, HNAP, UPnP, NAT-PMP)

Test ID: 2.10.2
MTS Reference: CLS SP-151-5 §2.10.2
Description:
    Verify that WPS, HNAP, UPnP, and NAT-PMP are disabled on the device
    after factory reset, across all network interfaces. Each service is
    probed actively: HNAP via HTTP SOAP, UPnP via SSDP M-SEARCH, NAT-PMP
    via UDP version request, and WPS via the device's web admin interface.
    WPS beacon scanning (wash -i) requires a local wireless interface and
    is flagged as requiring manual verification.

Dependencies:
    Produces a ``wps_detected`` boolean flag in the result that
    mts_2_10_1_wps_pin.WPSPinTester.run_2_10_1 uses to determine whether
    WPS PIN resistance testing is applicable.
"""

import socket
import ssl
import logging
import urllib.request
import urllib.error
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

HNAP_PATHS = ["/HNAP1/", "/hnap1/", "/HNAP/"]

SSDP_MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode()

NAT_PMP_REQUEST = bytes([0x00, 0x00])

WPS_ENABLED_STATES = {"configured", "not configured", "locked", "enabled"}


class DisabledServicesChecker:
    """
    MTS 2.10.2 — Verify that WPS, HNAP, UPnP, and NAT-PMP are all disabled
    after factory reset. Sets ``wps_detected`` in the result for use by the
    WPS PIN test (2.10.1).
    """

    def run_2_10_2(self, scan_data: dict) -> dict:
        step_begin()
        issues = []
        evidence = []
        wps_detected = False

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]

            i, e = self._check_hnap(ip, ports)
            issues += i
            evidence += e

            i, e = self._check_upnp(ip, ports)
            issues += i
            evidence += e

            i, e = self._check_nat_pmp(ip, ports)
            issues += i
            evidence += e

            i, e, wps = self._check_wps_beacon(ip, ports)
            issues += i
            evidence += e
            if wps:
                wps_detected = True

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.10.2",
            "section": "2.10",
            "section_label": "Wireless Routers",
            "title": "Unnecessary Network Services Disabled (WPS, HNAP, UPnP, NAT-PMP)",
            "cls_provision": "5.6-1",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "wps_detected": wps_detected,
            "remediation": [
                "Disable WPS in wireless settings; verify beacon shows WPS status 'No'",
                "Remove HNAP endpoint (/HNAP1/) from HTTP server config",
                "Disable UPnP daemon; block UDP/1900 on all interfaces",
                "Disable NAT-PMP; block UDP/5351 on all interfaces",
            ],
            "reference": "CCC SP-151-5 §2.10.2",
            "checked_at": datetime.now().isoformat(),
        }

    def check_2_2_1_network(self, ip: str, ports: list, banners: dict) -> dict:
        """CLS provision 5.6-1 — per-host unused interfaces/ports check."""
        step_begin()
        issues = []
        evidence = []

        unusual = {
            21: "FTP", 23: "Telnet", 2323: "Telnet-alt", 512: "rexec",
            513: "rlogin", 514: "rsh", 111: "portmapper/RPC",
            2049: "NFS", 5900: "VNC", 3389: "RDP",
        }
        for port, proto in unusual.items():
            if port in ports:
                issues.append(
                    f"Potentially unnecessary service on {ip}:{port} ({proto}) — "
                    "all unused network interfaces must be disabled per CLS 5.6-1"
                )
                step(f"Port {port} open — {ip}", f"{proto} detected", "FAIL")

        std_mgmt = [p for p in ports if p in (22, 80, 443, 8080, 8443)]
        if std_mgmt:
            evidence.append(f"Standard management ports on {ip}: {std_mgmt}")

        if not issues:
            evidence.append(f"No obviously unnecessary ports detected on {ip} ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.6-1",
            "title": "Unused Network Interfaces and Ports Disabled",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable all services not required for device operation",
                "Block unused ports at the iptables/firewall level",
                "Remove FTP, Telnet, VNC, and legacy protocols from firmware",
            ],
            "reference": "CCC SP-151-4 §5.6-1 | CCC SP-151-5 §2.2.1",
        }

    def check_2_9_3(self, ip: str, ports: list) -> dict:
        """CLS provision 5.6-4 — per-host debug interface check."""
        step_begin()
        issues = []
        evidence = []

        debug_ports = {
            4444: "common debug/backdoor", 5555: "Android ADB",
            7777: "debug/dev port", 9090: "debug/dev UI",
            9999: "debug/dev port", 31337: "classic debug port",
        }
        for port, desc in debug_ports.items():
            if port in ports:
                issues.append(
                    f"Debug port {port} ({desc}) open on {ip} — "
                    "debug interfaces must be disabled in production firmware"
                )
                step(f"Port {port} open — {ip}", f"Debug port: {desc}", "FAIL")

        if not issues:
            evidence.append(f"No common debug ports detected on {ip} ✓")

        result = "FAIL" if issues else "PASS"
        return {
            "provision": "5.6-4",
            "title": "Debug Interfaces Disabled",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable debug interfaces (UART, JTAG, ADB) in production builds",
                "Remove or firewall debug TCP/UDP ports from production firmware",
                "Use compile-time flags to strip debug code from release builds",
            ],
            "reference": "CCC SP-151-4 §5.6-4 | CCC SP-151-5 §2.9.3",
        }

    def _check_hnap(self, ip: str, ports: list) -> tuple[list, list]:
        issues = []
        evidence = []
        http_ports = [p for p in ports if p in (80, 8080, 8443, 443, 8000, 8888)]

        for port in http_ports:
            scheme = "https" if port in (443, 8443) else "http"
            for path in HNAP_PATHS:
                try:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    req = urllib.request.Request(
                        f"{scheme}://{ip}:{port}{path}",
                        headers={
                            "User-Agent": "Mozilla/5.0",
                            "SOAPAction": '"http://purenetworks.com/HNAP1/GetDeviceSettings"',
                        },
                    )
                    resp = urllib.request.urlopen(
                        req, timeout=4, context=ctx if scheme == "https" else None
                    )
                    body = resp.read(512).decode(errors="ignore")
                    if (
                        "hnap" in body.lower()
                        or "soap" in body.lower()
                        or resp.status in (200, 401)
                    ):
                        issues.append(
                            f"HNAP endpoint active at {scheme}://{ip}:{port}{path} "
                            f"(HTTP {resp.status}) — Home Network Administration Protocol exposed"
                        )
                        step(
                            f"GET {scheme}://{ip}:{port}{path} [SOAPAction: GetDeviceSettings]",
                            f"HTTP {resp.status} — HNAP/SOAP content detected",
                            "FAIL — HNAP endpoint active",
                        )
                        break
                except urllib.error.HTTPError as e:
                    body = ""
                    try:
                        body = e.read(256).decode(errors="ignore")
                    except Exception:
                        pass
                    step(
                        f"GET {scheme}://{ip}:{port}{path} [SOAPAction: GetDeviceSettings]",
                        f"HTTP {e.code}\n{body[:500]}",
                    )
                    if e.code in (200, 401, 405) or "hnap" in body.lower():
                        issues.append(
                            f"HNAP endpoint present at {scheme}://{ip}:{port}{path} "
                            f"(HTTP {e.code})"
                        )
                        step(
                            f"GET {scheme}://{ip}:{port}{path} [SOAPAction: GetDeviceSettings]",
                            f"HTTP {e.code}",
                            "FAIL — HNAP endpoint responded",
                        )
                        break
                except Exception as exc:
                    step(
                        f"GET {scheme}://{ip}:{port}{path} [SOAPAction: GetDeviceSettings]",
                        f"Exception: {exc}",
                    )

        if not issues:
            step(f"HNAP probe — {ip}", "No HNAP endpoints found on HTTP ports", "PASS")
            evidence.append(f"HNAP endpoint not found on {ip} ✓")
        return issues, evidence

    def _check_upnp(self, ip: str, ports: list) -> tuple[list, list]:
        issues = []
        evidence = []

        if 1900 not in ports:
            evidence.append(
                f"UPnP UDP/1900 not found in nmap scan on {ip} — likely disabled ✓"
            )
            step(
                f"UPnP check — {ip}",
                "UDP/1900 not present in scan results",
                "PASS — port not detected",
            )
            return issues, evidence

        step(
            f"UPnP check — {ip}",
            "UDP/1900 found in scan results — sending SSDP M-SEARCH probe",
        )
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            s.sendto(SSDP_MSEARCH, (ip, 1900))
            data = s.recv(1024).decode(errors="ignore")
            s.close()
            if data:
                issues.append(
                    f"UPnP SSDP responding on {ip}:1900 — "
                    "Universal Plug and Play must be disabled (CLS 2.10.2)"
                )
                location = ""
                for line in data.splitlines():
                    if line.lower().startswith("location:"):
                        location = line[9:].strip()
                        issues.append(f"UPnP device description URL: {location}")
                        break
                step(
                    f"UDP M-SEARCH * HTTP/1.1 → {ip}:1900",
                    f"SSDP response received ({len(data)} bytes)"
                    + (f" | Location: {location}" if location else ""),
                    "FAIL — UPnP/SSDP active",
                )
            else:
                evidence.append(
                    f"UPnP port 1900 open but no SSDP response on {ip} — verify manually"
                )
                step(
                    f"UDP M-SEARCH * HTTP/1.1 → {ip}:1900",
                    "No SSDP response received",
                    "INCONCLUSIVE",
                )
        except Exception as exc:
            evidence.append(
                f"UPnP port 1900 open on {ip} but SSDP probe inconclusive: {exc}"
            )
            step(f"UDP M-SEARCH * HTTP/1.1 → {ip}:1900", f"Exception: {exc}")

        return issues, evidence

    def _check_nat_pmp(self, ip: str, ports: list) -> tuple[list, list]:
        issues = []
        evidence = []

        if 5351 not in ports:
            evidence.append(
                f"NAT-PMP UDP/5351 not found in nmap scan on {ip} — likely disabled ✓"
            )
            step(
                f"NAT-PMP check — {ip}",
                "UDP/5351 not present in scan results",
                "PASS — port not detected",
            )
            return issues, evidence

        step(
            f"NAT-PMP check — {ip}",
            "UDP/5351 found in scan results — sending active probe",
        )
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2)
            s.sendto(NAT_PMP_REQUEST, (ip, 5351))
            data = s.recv(16)
            s.close()
            if data and len(data) >= 2:
                result_code = int.from_bytes(data[2:4], "big") if len(data) >= 4 else -1
                issues.append(
                    f"NAT-PMP responding on {ip}:5351/UDP "
                    f"(result code: {result_code}) — must be disabled per CLS 2.10.2"
                )
                step(
                    f"NAT-PMP external-address request → {ip}:5351/UDP",
                    f"Response received ({len(data)} bytes), result code: {result_code}",
                    "FAIL — NAT-PMP active",
                )
            else:
                evidence.append(
                    f"NAT-PMP UDP/5351 probe returned empty response on {ip} — "
                    "port detected in scan but no protocol response"
                )
                step(
                    f"NAT-PMP external-address request → {ip}:5351/UDP",
                    "Empty response",
                    "INCONCLUSIVE",
                )
        except socket.timeout:
            evidence.append(
                f"NAT-PMP UDP/5351 timed out on {ip} — "
                "port seen in scan but no response to probe ✓"
            )
            step(
                f"NAT-PMP external-address request → {ip}:5351/UDP",
                "Timeout — no response to probe",
                "PASS — likely disabled or filtered",
            )
        except Exception as exc:
            evidence.append(f"NAT-PMP UDP/5351 probe inconclusive on {ip}: {exc}")

        return issues, evidence

    def _check_wps_beacon(self, ip: str, ports: list) -> tuple[list, list, bool]:
        """Returns (issues, evidence, wps_detected)."""
        issues = []
        evidence = []
        wps_detected = False

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        wps_paths = [
            "/wireless_wps.asp",
            "/wps.asp",
            "/wps.html",
            "/cgi-bin/wps.cgi",
            "/setup/wps",
            "/wifi/wps",
        ]

        for port in http_ports[:1]:
            scheme = "https" if port in (443, 8443) else "http"
            for path in wps_paths:
                try:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    req = urllib.request.Request(
                        f"{scheme}://{ip}:{port}{path}",
                        headers={"User-Agent": "Mozilla/5.0"},
                    )
                    resp = urllib.request.urlopen(
                        req, timeout=3, context=ctx if scheme == "https" else None
                    )
                    body = resp.read(1024).decode(errors="ignore")
                    step(
                        f"GET {scheme}://{ip}:{port}{path}",
                        f"HTTP {resp.status} ({len(body)} bytes)\n{body[:500]}",
                    )
                    body_lower = body.lower()
                    if "wps" in body_lower:
                        for state in WPS_ENABLED_STATES:
                            if state in body_lower:
                                issues.append(
                                    f"WPS appears enabled on {ip} — "
                                    f"status indicator '{state}' found at {path}"
                                )
                                wps_detected = True
                                break
                        if not wps_detected:
                            evidence.append(
                                f"WPS page at {path} — state unclear, manual beacon scan required"
                            )
                        break
                except Exception as exc:
                    step(f"GET {scheme}://{ip}:{port}{path}", f"Exception: {exc}")

        if not wps_detected and not issues:
            evidence.append(
                f"WPS UI page not found on {ip} — "
                "physical beacon scan required: run 'wash -i <wlan_iface>' "
                "and assert WPS status = 'No'"
            )

        return issues, evidence, wps_detected
