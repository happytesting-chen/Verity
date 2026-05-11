"""
checks.portal.mts_2_10_4_wlan_isolation
==================================================
MTS-2-10-4  ·  WLAN Isolation from Management Interface

Input  : CONTEXT — portal_url (required), wlan_ip (optional), mgmt_ip (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import socket
from typing import Any
from urllib.parse import urlparse

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

MGMT_PORTS = [80, 443, 8080, 8443, 23, 22]


class WLANIsolationCheck(AuditCheck):
    check_id = "MTS-2-10-4"
    title = "WLAN Isolation from Management Interface"
    description = (
        "Verify that the WLAN is properly isolated from the management interface. "
        "Management interface (admin portal) must NOT be accessible from the WLAN/guest network. "
        "LAN and WLAN clients should be isolated from each other if AP isolation is enabled. "
        "Automated testing probes management ports from the test host perspective (informational). "
        "Full test requires physical WLAN connection — noted in manual test evidence."
    )
    section = "2.10"
    section_label = "Wireless Routers"
    category = "Portal"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.10.4"]

    input_specs = [
        InputSpec(
            name="portal_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the admin portal",
            required=True,
        ),
        InputSpec(
            name="wlan_ip",
            kind=InputKind.CONTEXT,
            description="IP address of the device's WLAN interface (if known)",
            required=False,
        ),
        InputSpec(
            name="mgmt_ip",
            kind=InputKind.CONTEXT,
            description="IP address of the management (LAN) interface; extracted from portal_url if not provided",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs.get("portal_url", "")
        wlan_ip: str | None = inputs.get("wlan_ip")
        mgmt_ip: str | None = inputs.get("mgmt_ip")

        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning

            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence(
                "no_requests", "requests library not available", source=self.check_id
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        base = portal_url.rstrip("/")

        if not mgmt_ip:
            parsed = urlparse(portal_url)
            mgmt_ip = parsed.hostname

        outcome.add_evidence(
            "mgmt_ip", f"Management interface IP: {mgmt_ip}", source=self.check_id
        )

        if wlan_ip:
            outcome.add_evidence(
                "wlan_ip", f"WLAN interface IP: {wlan_ip}", source=self.check_id
            )
            if wlan_ip == mgmt_ip:
                outcome.add_issue(
                    f"WLAN IP ({wlan_ip}) is the same as management IP — "
                    "management interface is on the WLAN subnet, not isolated"
                )
            else:
                outcome.add_evidence(
                    "ip_diff",
                    f"WLAN IP ({wlan_ip}) differs from management IP ({mgmt_ip}) — "
                    "may be isolated; verify firewall rules",
                    source=self.check_id,
                )
            self._probe_mgmt_from_wlan(mgmt_ip, outcome)
        else:
            outcome.add_evidence(
                "no_wlan_ip",
                "wlan_ip not provided — cannot probe management from WLAN perspective. "
                "Connect to the WLAN and try to reach the management IP manually.",
                source=self.check_id,
            )

        self._check_interface_binding(base, requests, outcome)

        outcome.add_evidence(
            "manual_required",
            "Manual verification required: connect to device WLAN, "
            "attempt to navigate to management IP — should be unreachable from WLAN. "
            "Also verify guest SSID cannot reach LAN hosts.",
            source=self.check_id,
        )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif not wlan_ip:
            outcome.result = CheckResult.MANUAL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _probe_mgmt_from_wlan(self, mgmt_ip: str, outcome: CheckOutcome) -> None:
        for port in MGMT_PORTS:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                conn_result = s.connect_ex((mgmt_ip, port))
                s.close()
                if conn_result == 0:
                    outcome.add_evidence(
                        f"port_open_{port}",
                        f"Management port {port} reachable on {mgmt_ip} — verify this is not reachable from WLAN subnet",
                        source="tcp",
                    )
                    outcome.add_test_step(
                        f"TCP connect {mgmt_ip}:{port}",
                        "connected",
                        "Verify WLAN cannot reach this",
                    )
                else:
                    outcome.add_evidence(
                        f"port_closed_{port}",
                        f"Management port {port} not responding on {mgmt_ip}",
                        source="tcp",
                    )
                    outcome.add_test_step(
                        f"TCP connect {mgmt_ip}:{port}",
                        f"connection refused or filtered (code {conn_result})",
                        "PASS — port not reachable",
                    )
            except Exception as exc:
                outcome.add_test_step(
                    f"TCP connect {mgmt_ip}:{port}", f"Exception: {exc}"
                )

    def _check_interface_binding(
        self, base: str, requests, outcome: CheckOutcome
    ) -> None:
        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            outcome.add_test_step(
                f"GET {base}/",
                f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:300]}",
            )
            body = r.text.lower()
            if "lan only" in body or "lan interface" in body:
                outcome.add_evidence(
                    "binding_ok",
                    "Admin portal indicates LAN-only binding in UI ✓",
                    source="http",
                )
            elif "wlan" in body and "management" in body and "disable" in body:
                outcome.add_evidence(
                    "binding_ok",
                    "Portal indicates WLAN management access disabled ✓",
                    source="http",
                )
            else:
                outcome.add_evidence(
                    "binding_unknown",
                    "Interface binding not detectable from portal UI — manual verification required",
                    source="http",
                )
        except Exception as exc:
            outcome.add_evidence(
                "binding_error",
                f"Interface binding check inconclusive: {exc}",
                source="http",
            )

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Bind the management web server to the LAN interface only (not wlan0/br-wlan)",
            "Add firewall rules to block WLAN → management port (80/443/8080) traffic",
            "Enable AP isolation on guest SSID to prevent WLAN client-to-client communication",
            "Route guest WLAN to a separate VLAN that cannot access the management subnet",
            "Verify iptables/nftables rules: WLAN → LAN management ports should be REJECT",
        ]:
            outcome.add_remediation(rem)
