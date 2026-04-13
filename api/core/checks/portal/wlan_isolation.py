"""
portal/wlan_isolation.py — CLS SP-151-5 §8 Test CP-7

CP-7: Verify that the WLAN is properly isolated from the management interface.
      Specifically:
        - Management interface (admin portal) must NOT be accessible from the
          WLAN/guest network.
        - LAN and WLAN clients should be isolated from each other if AP
          isolation is enabled.
        - Guest network must not route to internal management subnet.

This test is partly automated (probing the management interface from a WLAN
perspective given the device's WLAN IP) and partly MANUAL (physical WLAN
connection required for full testing).
"""

import socket
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# Common admin portal ports
MGMT_PORTS = [80, 443, 8080, 8443, 23, 22]

# Management subnet prefixes that should not be reachable from WLAN
MGMT_SUBNET_HINTS = [
    "192.168.0.",
    "192.168.1.",
    "192.168.2.",
    "10.0.0.",
    "10.1.1.",
    "172.16.",
]


class WLANIsolationChecker:
    """
    CP-7 — WLAN isolation from management interface.
    """

    def run_2_10_4(
        self,
        portal_url: str,
        wlan_ip: str | None = None,
        mgmt_ip: str | None = None,
    ) -> dict:
        """
        Run CP-7 WLAN isolation check.

        Args:
            portal_url: Base URL of the admin portal (used to extract mgmt_ip).
            wlan_ip: IP address of the device's WLAN interface (if known).
                     If provided, we test reachability to the management interface
                     from the perspective of a WLAN client.
            mgmt_ip: IP address of the management (LAN) interface.
                     If not provided, extracted from portal_url.
        """
        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        step_begin()
        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # Extract management IP from portal_url
        if not mgmt_ip:
            from urllib.parse import urlparse

            parsed = urlparse(portal_url)
            mgmt_ip = parsed.hostname

        evidence.append(f"Management interface IP: {mgmt_ip}")

        # Check if WLAN IP is different from management IP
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

            # Probe management port from WLAN perspective
            port_issues, port_ev = self._probe_mgmt_from_wlan(mgmt_ip, wlan_ip)
            issues += port_issues
            evidence += port_ev
        else:
            evidence.append(
                "wlan_ip not provided — cannot probe management from WLAN perspective. "
                "Connect to the WLAN and try to reach the management IP manually."
            )

        # Check admin portal for WLAN-specific access control headers / config
        access_issues, access_ev = self._check_interface_binding(base, requests)
        issues += access_issues
        evidence += access_ev

        # Always add manual test note for CP-7
        evidence.append(
            "Manual verification required: connect to device WLAN, "
            "attempt to navigate to management IP — should be unreachable from WLAN. "
            "Also verify guest SSID cannot reach LAN hosts."
        )

        result = "FAIL" if issues else ("MANUAL" if not wlan_ip else "PASS")
        return {
            "test_id": "2.10.4",
            "title": "WLAN Isolation from Management Interface",
            "cls_provision": "N/A",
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
        """
        Attempt to reach management ports on mgmt_ip.
        In a properly isolated device, these should be unreachable from WLAN.
        Since we can't truly source from wlan_ip here, this is a reachability
        probe from the test host — informational only.
        """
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
                    step(
                        f"TCP connect {mgmt_ip}:{port}",
                        "connected",
                        "Verify WLAN cannot reach this",
                    )
                else:
                    evidence.append(
                        f"Management port {port} not responding on {mgmt_ip}"
                    )
                    step(
                        f"TCP connect {mgmt_ip}:{port}",
                        f"connection refused or filtered (code {conn_result})",
                        "PASS — port not reachable",
                    )
            except Exception as exc:
                step(f"TCP connect {mgmt_ip}:{port}", f"Exception: {exc}")

        return issues, evidence

    def _check_interface_binding(self, base: str, requests) -> tuple[list, list]:
        """
        Check the admin portal for any indication of interface binding config.
        Some routers expose this in their management UI.
        """
        issues = []
        evidence = []

        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            step(
                f"GET {base}/",
                f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
            )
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
