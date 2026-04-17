"""
ports/disabled_services.py — CLS SP-151-5 §4 Test PS-4

PS-4: Ensure that WPS, HNAP, UPnP and NAT-PMP are disabled.

Also covers the WPS-specific portion of AU-6 (WPS brute-force
resistance) since detecting WPS is a prerequisite for that test.

Tests run after factory reset per SP-151-5: verify all four services
are absent across all network interfaces.
"""

import socket
import logging
import ssl
import urllib.request
import urllib.error
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# HNAP paths to probe — Home Network Administration Protocol
HNAP_PATHS = ["/HNAP1/", "/hnap1/", "/HNAP/"]

# UPnP SSDP M-SEARCH message
SSDP_MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode()

# NAT-PMP probe: send a NAT-PMP version request (opcode 0x00)
NAT_PMP_REQUEST = bytes([0x00, 0x00])  # version=0, opcode=0 (external address)

# WPS status values that indicate WPS is enabled (per CLS SP-151-5)
WPS_ENABLED_STATES = {"configured", "not configured", "locked", "enabled"}


class DisabledServicesChecker:
    """
    PS-4 — Checks that WPS, HNAP, UPnP, and NAT-PMP are disabled after
    factory reset, across all network interfaces.
    """

    def run_2_2_1(self, scan_data: dict) -> dict:
        """Run all 2.2.1 service-disabled checks (WPS, HNAP, UPnP, NAT-PMP)."""
        step_begin()
        issues = []
        evidence = []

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

            i, e = self._check_wps_beacon(ip, ports)
            issues += i
            evidence += e

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.2.1",
            "title": "WPS, HNAP, UPnP and NAT-PMP Disabled",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable WPS in wireless settings; verify beacon shows WPS status 'No'",
                "Remove HNAP endpoint (/HNAP1/) from HTTP server config",
                "Disable UPnP daemon; block UDP/1900 on all interfaces",
                "Disable NAT-PMP; block UDP/5351 on all interfaces",
                "Disable Remote Administration on TCP/8080 and TCP/443 WAN",
            ],
            "reference": "CCC SP-151-5 §2.2.1",
            "checked_at": datetime.now().isoformat(),
        }

    # ── HNAP check ────────────────────────────────────────────────────────────

    def _check_hnap(self, ip: str, ports: list) -> tuple[list, list]:
        """Check /HNAP1/ path on all HTTP ports. Any 200/401/soap response = present."""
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

    # ── UPnP / SSDP check ────────────────────────────────────────────────────

    def _check_upnp(self, ip: str, ports: list) -> tuple[list, list]:
        """
        Confirm UPnP status using the nmap scan result for UDP/1900.

        If the scan found port 1900 open (or open|filtered), send an active
        SSDP M-SEARCH probe to confirm.  If the scan did not find 1900 at all,
        record it as not detected without probing.
        """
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
        # Port is open/open|filtered — try unicast SSDP to confirm it responds
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            s.sendto(SSDP_MSEARCH, (ip, 1900))
            data = s.recv(1024).decode(errors="ignore")
            s.close()
            if data:
                issues.append(
                    f"UPnP SSDP responding on {ip}:1900 — "
                    "Universal Plug and Play must be disabled (CLS PS-4)"
                )
                location = ""
                # Extract location header if present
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

    # ── NAT-PMP check ─────────────────────────────────────────────────────────

    def _check_nat_pmp(self, ip: str, ports: list) -> tuple[list, list]:
        """
        Confirm NAT-PMP status using the nmap scan result for UDP/5351.

        If the scan found port 5351 open (or open|filtered), send an active
        NAT-PMP external-address probe to confirm.  If the scan did not find
        5351 at all, record it as not detected without probing.
        """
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

        # Port was detected by the scan — send active probe to confirm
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
                    f"(result code: {result_code}) — must be disabled per CLS PS-4"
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

    # ── WPS beacon check ──────────────────────────────────────────────────────

    def _check_wps_beacon(self, ip: str, ports: list) -> tuple[list, list]:
        """
        Check WPS status via HTTP — many routers expose WPS state in their
        admin interface or beacon info endpoint. Physical beacon scanning
        (wash -i <iface>) requires local wireless interface — flagged as MANUAL.

        We check the router's web interface for WPS configuration indicators.
        """
        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        wps_paths = [
            "/wireless_wps.asp",
            "/wps.asp",
            "/wps.html",
            "/cgi-bin/wps.cgi",
            "/setup/wps",
            "/wifi/wps",
        ]

        wps_found_in_ui = False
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
                    body = body.lower()
                    if "wps" in body:
                        # Check for enabled state indicators
                        for state in WPS_ENABLED_STATES:
                            if state in body:
                                issues.append(
                                    f"WPS appears enabled on {ip} — "
                                    f"status indicator '{state}' found at {path}"
                                )
                                wps_found_in_ui = True
                                break
                        if not wps_found_in_ui:
                            evidence.append(
                                f"WPS page at {path} — state unclear, manual beacon scan required"
                            )
                        break
                except Exception as exc:
                    step(
                        f"GET {scheme}://{ip}:{port}{path}",
                        f"Exception: {exc}",
                    )

        if not wps_found_in_ui and not issues:
            evidence.append(
                f"WPS UI page not found on {ip} — "
                "physical beacon scan required: run 'wash -i <wlan_iface>' "
                "and assert WPS status = 'No'"
            )

        return issues, evidence

    # ── SP-151-5 §2.2.1: Unnecessary network interfaces (network-scan level) ──

    def check_2_2_1_network(self, ip: str, ports: list, banners: dict) -> dict:
        """
        2.2.1 — Verify all unused/risky network interfaces are disabled.
        Network-scan level check used by the CLS compliance assessment.
        """
        issues = []
        evidence = []

        RISKY_UNNECESSARY = {
            21: "FTP — typically unnecessary on production devices",
            23: "Telnet — should always be disabled",
            2323: "Telnet alternate — should always be disabled",
            111: "RPC portmapper — unnecessary exposure",
            135: "MS RPC — unnecessary on IoT",
            139: "NetBIOS — unnecessary on IoT",
            445: "SMB — high risk, unnecessary on most IoT",
            512: "rexec — legacy, unnecessary",
            513: "rlogin — legacy, unnecessary",
            514: "rsh — legacy, cleartext",
            5555: "ADB — should be disabled in production",
            6666: "IRC / unofficial — suspicious",
            7547: "TR-069 — should be disabled by default",
        }

        # Ports expected to be open on routers and IP cameras.
        # SSH (22) is intentionally excluded: consumer devices should not
        # expose SSH by default — any open SSH port warrants justification.
        EXPECTED_PORTS = {
            53:   "DNS — router LAN resolver",
            67:   "DHCP server",
            80:   "HTTP — device admin interface",
            443:  "HTTPS — device admin interface (secure)",
            554:  "RTSP — IP camera video streaming",
            8080: "HTTP alternate — admin interface",
            8443: "HTTPS alternate — admin interface (secure)",
            8554: "RTSP alternate — IP camera streaming",
        }

        for port, reason in RISKY_UNNECESSARY.items():
            if port in ports:
                issues.append(f"Port {port} open: {reason}")

        # Flag ports that are neither risky-known nor expected for this device class
        unexpected = [
            p for p in ports
            if p not in RISKY_UNNECESSARY and p not in EXPECTED_PORTS
        ]
        for port in sorted(unexpected):
            issues.append(
                f"Port {port} open — not a standard router/camera port; "
                "verify this service is required"
            )

        evidence.append(f"Total open ports: {len(ports)} — {sorted(ports)}")
        if EXPECTED_PORTS:
            expected_open = sorted(p for p in ports if p in EXPECTED_PORTS)
            if expected_open:
                evidence.append(
                    f"Expected ports open: {expected_open} "
                    f"({', '.join(EXPECTED_PORTS[p].split(' — ')[0] for p in expected_open)})"
                )

        result = "FAIL" if issues else "PASS"
        return {
            "provision": "5.6-1",
            "title": "All Unused Network Interfaces Disabled",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Close all ports not required for device operation",
                "Disable Telnet, FTP, RPC, NetBIOS, SMB on IoT devices",
                "Document justification for every open port",
            ],
            "reference": "CCC SP-151-4 §5.6-1 | CCC SP-151-5 §2.2.1",
        }

    # ── SP-151-5 §2.9.3: Debug interfaces disabled (network-scan level) ────────

    def check_2_9_3(self, ip: str, ports: list) -> dict:
        """
        2.9.3 — Verify JTAG/UART and debug interfaces are disabled.
        Network-scan level check used by the CLS compliance assessment.
        """
        DEBUG_PORTS = {
            5555: "ADB (Android Debug Bridge)",
            4444: "ADB alternate",
            22222: "SSH debug alternate",
            4321: "RealPort / debug",
            10000: "Webmin / debug interface",
            8888: "HTTP debug / Jupyter",
            31337: "Back Orifice / backdoor",
        }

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
            result = "PASS"
        else:
            result = "FAIL"

        return {
            "provision": "5.6-4",
            "title": "Debug Interfaces Disabled in Software",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Disable ADB over network (port 5555) in production firmware",
                "Remove all backdoor/debug accounts from production builds",
                "Verify UART is inaccessible on physical interface",
            ],
            "reference": "CCC SP-151-4 §5.6-4 | CCC SP-151-5 §2.9.3",
        }
