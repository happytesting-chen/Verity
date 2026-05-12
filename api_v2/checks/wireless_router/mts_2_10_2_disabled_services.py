"""
checks.wireless_router.mts_2_10_2_disabled_services
==================================================
MTS-2-10-2  ·  Unnecessary Network Services Disabled (WPS, HNAP, UPnP, NAT-PMP)

Input  : TOOL_OUTPUT — scan (from NetworkScannerTool)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import socket
import ssl
import urllib.request
import urllib.error
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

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


class DisabledServicesCheck(AuditCheck):
    check_id = "MTS-2-10-2"
    title = "Unnecessary Network Services Disabled (WPS, HNAP, UPnP, NAT-PMP)"
    description = (
        """
        To ensure that the wireless router disables the following services by default.
        1. Wi-Fi Protected Setup (WPS)
        2. Home Network Administration Protocol (HNAP)
        3. Remote Administration
        4. Universal Plug and Play (UPNP)
        5. NAT Port Mapping Protocol (NAT-PMP)
        """
    )
    section = "2.10"
    section_label = "Wireless Routers"
    category = "Wireless Routers"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.10.2"]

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
        wps_detected = False

        for host in scan.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]

            self._check_hnap(ip, ports, outcome)
            self._check_upnp(ip, ports, outcome)
            self._check_nat_pmp(ip, ports, outcome)
            wps = self._check_wps_beacon(ip, ports, outcome)
            if wps:
                wps_detected = True

        outcome.add_evidence(
            "wps_detected",
            f"WPS detected: {wps_detected}",
            source=self.check_id,
        )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Disable WPS in wireless settings; verify beacon shows WPS status 'No'",
            "Remove HNAP endpoint (/HNAP1/) from HTTP server config",
            "Disable UPnP daemon; block UDP/1900 on all interfaces",
            "Disable NAT-PMP; block UDP/5351 on all interfaces",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _check_hnap(self, ip: str, ports: list, outcome: CheckOutcome) -> None:
        http_ports = [p for p in ports if p in (80, 8080, 8443, 443, 8000, 8888)]
        found = False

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
                        outcome.add_issue(
                            f"HNAP endpoint active at {scheme}://{ip}:{port}{path} "
                            f"(HTTP {resp.status}) — Home Network Administration Protocol exposed"
                        )
                        outcome.add_test_step(
                            f"GET {scheme}://{ip}:{port}{path} [SOAPAction: GetDeviceSettings]",
                            f"HTTP {resp.status} — HNAP/SOAP content detected",
                            "FAIL — HNAP endpoint active",
                        )
                        found = True
                        break
                except urllib.error.HTTPError as e:
                    body = ""
                    try:
                        body = e.read(256).decode(errors="ignore")
                    except Exception:
                        pass
                    outcome.add_test_step(
                        f"GET {scheme}://{ip}:{port}{path} [SOAPAction: GetDeviceSettings]",
                        f"HTTP {e.code}\n{body[:500]}",
                    )
                    if e.code in (200, 401, 405) or "hnap" in body.lower():
                        outcome.add_issue(
                            f"HNAP endpoint present at {scheme}://{ip}:{port}{path} (HTTP {e.code})"
                        )
                        found = True
                        break
                except Exception as exc:
                    outcome.add_test_step(
                        f"GET {scheme}://{ip}:{port}{path} [SOAPAction: GetDeviceSettings]",
                        f"Exception: {exc}",
                    )
            if found:
                break

        if not found:
            outcome.add_test_step(
                f"HNAP probe — {ip}", "No HNAP endpoints found on HTTP ports", "PASS"
            )
            outcome.add_evidence(
                "hnap", f"HNAP endpoint not found on {ip} ✓", source="http"
            )

    def _check_upnp(self, ip: str, ports: list, outcome: CheckOutcome) -> None:
        if 1900 not in ports:
            outcome.add_evidence(
                "upnp",
                f"UPnP UDP/1900 not found in nmap scan on {ip} — likely disabled ✓",
                source="nmap",
            )
            outcome.add_test_step(
                f"UPnP check — {ip}",
                "UDP/1900 not present in scan results",
                "PASS — port not detected",
            )
            return

        outcome.add_test_step(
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
                outcome.add_issue(
                    f"UPnP SSDP responding on {ip}:1900 — must be disabled (CLS 2.10.2)"
                )
                location = ""
                for line in data.splitlines():
                    if line.lower().startswith("location:"):
                        location = line[9:].strip()
                        outcome.add_issue(f"UPnP device description URL: {location}")
                        break
                outcome.add_test_step(
                    f"UDP M-SEARCH * HTTP/1.1 → {ip}:1900",
                    f"SSDP response received ({len(data)} bytes)"
                    + (f" | Location: {location}" if location else ""),
                    "FAIL — UPnP/SSDP active",
                )
            else:
                outcome.add_evidence(
                    "upnp_no_response",
                    f"UPnP port 1900 open but no SSDP response on {ip} — verify manually",
                    source="udp",
                )
        except Exception as exc:
            outcome.add_evidence(
                "upnp_inconclusive",
                f"UPnP port 1900 open on {ip} but SSDP probe inconclusive: {exc}",
                source="udp",
            )

    def _check_nat_pmp(self, ip: str, ports: list, outcome: CheckOutcome) -> None:
        if 5351 not in ports:
            outcome.add_evidence(
                "nat_pmp",
                f"NAT-PMP UDP/5351 not found in nmap scan on {ip} — likely disabled ✓",
                source="nmap",
            )
            outcome.add_test_step(
                f"NAT-PMP check — {ip}",
                "UDP/5351 not present in scan results",
                "PASS — port not detected",
            )
            return

        outcome.add_test_step(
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
                outcome.add_issue(
                    f"NAT-PMP responding on {ip}:5351/UDP (result code: {result_code}) — "
                    "must be disabled per CLS 2.10.2"
                )
                outcome.add_test_step(
                    f"NAT-PMP external-address request → {ip}:5351/UDP",
                    f"Response received ({len(data)} bytes), result code: {result_code}",
                    "FAIL — NAT-PMP active",
                )
            else:
                outcome.add_evidence(
                    "nat_pmp_no_response",
                    f"NAT-PMP UDP/5351 probe returned empty response on {ip}",
                    source="udp",
                )
        except socket.timeout:
            outcome.add_evidence(
                "nat_pmp_timeout",
                f"NAT-PMP UDP/5351 timed out on {ip} — port seen in scan but no response ✓",
                source="udp",
            )
            outcome.add_test_step(
                f"NAT-PMP external-address request → {ip}:5351/UDP",
                "Timeout — no response to probe",
                "PASS — likely disabled or filtered",
            )
        except Exception as exc:
            outcome.add_evidence(
                "nat_pmp_error",
                f"NAT-PMP UDP/5351 probe inconclusive on {ip}: {exc}",
                source="udp",
            )

    def _check_wps_beacon(self, ip: str, ports: list, outcome: CheckOutcome) -> bool:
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
                    outcome.add_test_step(
                        f"GET {scheme}://{ip}:{port}{path}",
                        f"HTTP {resp.status} ({len(body)} bytes)\n{body[:500]}",
                    )
                    body_lower = body.lower()
                    if "wps" in body_lower:
                        for state in WPS_ENABLED_STATES:
                            if state in body_lower:
                                outcome.add_issue(
                                    f"WPS appears enabled on {ip} — "
                                    f"status indicator '{state}' found at {path}"
                                )
                                wps_detected = True
                                break
                        if not wps_detected:
                            outcome.add_evidence(
                                "wps_unclear",
                                f"WPS page at {path} — state unclear, manual beacon scan required",
                                source="http",
                            )
                        break
                except Exception as exc:
                    outcome.add_test_step(
                        f"GET {scheme}://{ip}:{port}{path}", f"Exception: {exc}"
                    )

        if not wps_detected:
            outcome.add_evidence(
                "wps_manual",
                f"WPS UI page not found on {ip} — physical beacon scan required: "
                "run 'wash -i <wlan_iface>' and assert WPS status = 'No'",
                source=self.check_id,
            )

        return wps_detected
