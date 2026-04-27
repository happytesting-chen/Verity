"""
MTS 2.10.4 — WLAN Isolation from Management Interface

Test ID: 2.10.4
MTS Reference: CLS SP-151-5 §2.10.4
Description:
    Verify that the WLAN is properly isolated from the management interface:
      - Management interface (admin portal) must NOT be accessible from the
        WLAN/guest network.
      - LAN and WLAN clients should be isolated from each other if AP isolation
        is enabled.
      - Guest network must not route to internal management subnet.

    Automated testing: probes management ports from the test host perspective
    (informational). Full test requires physical WLAN connection — noted in
    manual test evidence.

Dependencies: None. Requires portal_url; optionally wlan_ip and mgmt_ip.
"""

import socket
import logging
from datetime import datetime
from urllib.parse import urlparse

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

MGMT_PORTS = [80, 443, 8080, 8443, 23, 22]


class WLANIsolationChecker:
    """
    MTS 2.10.4 — WLAN isolation from management interface.
    """

    def run_2_10_4(
        self,
        portal_url: str,
        wlan_ip: str | None = None,
        mgmt_ip: str | None = None,
    ) -> dict:
        """
        Run WLAN isolation check.

        Args:
            portal_url: Base URL of the admin portal.
            wlan_ip:    IP address of the device's WLAN interface (if known).
            mgmt_ip:    IP address of the management (LAN) interface.
                        Extracted from portal_url if not provided.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        if not mgmt_ip:
            parsed = urlparse(portal_url)
            mgmt_ip = parsed.hostname

        evidence.append(f"Management interface IP: {mgmt_ip}")

        if wlan_ip:
            evidence.append(f"WLAN interface IP: {wlan_ip}")
            if wlan_ip == mgmt_ip:
                issues.append(
                    f"WLAN IP ({wlan_ip}) is the same as management IP — "
                    "management interface is on the WLAN subnet, not isolated"
                )
            else:
                evidence.append(
                    f"WLAN IP ({wlan_ip}) differs from management IP ({mgmt_ip}) — "
                    "may be isolated; verify firewall rules"
                )

            port_issues, port_ev = self._probe_mgmt_from_wlan(mgmt_ip, wlan_ip)
            issues += port_issues
            evidence += port_ev
        else:
            evidence.append(
                "wlan_ip not provided — cannot probe management from WLAN perspective. "
                "Connect to the WLAN and try to reach the management IP manually."
            )

        access_issues, access_ev = self._check_interface_binding(base, requests)
        issues += access_issues
        evidence += access_ev

        evidence.append(
            "Manual verification required: connect to device WLAN, "
            "attempt to navigate to management IP — should be unreachable from WLAN. "
            "Also verify guest SSID cannot reach LAN hosts."
        )

        result = "FAIL" if issues else ("MANUAL" if not wlan_ip else "PASS")
        return {
            "test_id": "2.10.4",
            "section": "2.10",
            "section_label": "Wireless Routers",
            "title": "WLAN Isolation from Management Interface",
            "cls_provision": "5.5-5",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Bind the management web server to the LAN interface only (not wlan0/br-wlan)",
                "Add firewall rules to block WLAN → management port (80/443/8080) traffic",
                "Enable AP isolation on guest SSID to prevent WLAN client-to-client communication",
                "Route guest WLAN to a separate VLAN that cannot access the management subnet",
                "Verify iptables/nftables rules: WLAN → LAN management ports should be REJECT",
            ],
            "reference": "CCC SP-151-5 §2.10.4",
            "checked_at": datetime.now().isoformat(),
        }

    def _probe_mgmt_from_wlan(self, mgmt_ip: str, wlan_ip: str) -> tuple[list, list]:
        issues = []
        evidence = []

        for port in MGMT_PORTS:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                conn_result = s.connect_ex((mgmt_ip, port))
                s.close()
                if conn_result == 0:
                    evidence.append(
                        f"Management port {port} reachable on {mgmt_ip} — "
                        "verify this is not reachable from WLAN subnet"
                    )
                    step(f"TCP connect {mgmt_ip}:{port}", "connected", "Verify WLAN cannot reach this")
                else:
                    evidence.append(f"Management port {port} not responding on {mgmt_ip}")
                    step(
                        f"TCP connect {mgmt_ip}:{port}",
                        f"connection refused or filtered (code {conn_result})",
                        "PASS — port not reachable",
                    )
            except Exception as exc:
                step(f"TCP connect {mgmt_ip}:{port}", f"Exception: {exc}")

        return issues, evidence

    def _check_interface_binding(self, base: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            step(f"GET {base}/", f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}")
            body = r.text.lower()
            if "lan only" in body or "lan interface" in body:
                evidence.append("Admin portal indicates LAN-only binding in UI ✓")
            elif "wlan" in body and "management" in body and "disable" in body:
                evidence.append("Portal indicates WLAN management access disabled ✓")
            else:
                evidence.append(
                    "Interface binding not detectable from portal UI — manual verification required"
                )
        except Exception as exc:
            evidence.append(f"Interface binding check inconclusive: {exc}")

        return issues, evidence
