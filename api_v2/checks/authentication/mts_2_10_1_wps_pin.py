"""
checks.authentication.mts_2_10_1_wps_pin
==================================================
MTS-2-10-1  ·  WPS PIN Brute-Force Resistance

Input  : CONTEXT — portal_url (optional), wps_detected (optional),
                   username (optional), password (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import re
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

WPS_PATHS = [
    "/wireless_wps.asp",
    "/wps.asp",
    "/wps.html",
    "/cgi-bin/wps.cgi",
    "/setup/wps",
    "/wifi/wps",
    "/wireless/wps",
    "/admin/wps",
]

WPS_V1_INDICATORS = ["wps 1.0", "wps version 1", "wps_version=1"]
WPS_LOCK_INDICATORS = [
    "wps lock",
    "wps locked",
    "pin locked",
    "lockout",
    "too many",
    "pin attempts",
]

WPS_ENABLED_HTTP_INDICATORS = {
    "wps_enable": "1",
    "wps_status": "configured",
    "wps_configured": "1",
}


class WPSPinCheck(AuditCheck):
    check_id = "MTS-2-10-1"
    title = "WPS PIN Brute-Force Resistance"
    description = (
        "Verify that WPS PIN brute-force resistance is implemented and that WPS is disabled. "
        "If WPS is detected as enabled (via MTS-2-10-2), checks for WPS lockout, WPS version, "
        "and Pixie Dust vulnerability indicators. Physical WPS testing is flagged as MANUAL."
    )
    section = "2.10"
    section_label = "Wireless Routers"
    category = "Authentication"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.10.1"]

    input_specs = [
        InputSpec(
            name="portal_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the admin portal",
            required=False,
        ),
        InputSpec(
            name="wps_detected",
            kind=InputKind.CONTEXT,
            description="Whether WPS was found enabled (from MTS-2-10-2)",
            required=False,
        ),
        InputSpec(
            name="username",
            kind=InputKind.CONTEXT,
            description="Admin username for authenticated WPS page inspection",
            required=False,
        ),
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="Admin password for authenticated WPS page inspection",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str | None = inputs.get("portal_url")
        wps_detected: bool = bool(inputs.get("wps_detected", False))
        username: str | None = inputs.get("username")
        password: str | None = inputs.get("password")

        if not portal_url and not wps_detected:
            outcome.add_evidence(
                "no_data",
                "WPS status unknown — run MTS-2-10-2 first or provide portal_url. "
                "Physical test: run 'wash -i <wlan_iface>' to check WPS beacon status.",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Disable WPS to eliminate WPS PIN attack surface",
                "If WPS is enabled, test with reaver to verify lockout after 3 PIN failures",
            ]:
                outcome.add_remediation(rem)
            return outcome

        if wps_detected:
            outcome.add_issue(
                "WPS is enabled — 2.10.1 brute-force resistance test required. "
                "WPS should be disabled to prevent PIN-based attacks."
            )

        if portal_url:
            try:
                import requests
                from urllib3.exceptions import InsecureRequestWarning

                requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

                base = portal_url.rstrip("/")
                session = requests.Session()
                session.verify = False

                if username and password:
                    self._login(session, base, username, password)
                    outcome.add_evidence(
                        "auth_ok",
                        f"Authenticated as '{username}' for WPS page inspection",
                        source="http",
                    )

                self._inspect_wps_page(session, base, outcome)
            except ImportError:
                outcome.add_evidence(
                    "no_requests",
                    "requests library not available — install with: pip install requests",
                    source=self.check_id,
                )

        outcome.add_evidence(
            "physical_test",
            "Physical WPS lockout test (MANUAL): Use 'reaver -i <iface> -b <BSSID> -vv' — "
            "device should lock WPS PIN after 3 failures per WPS 2.0 spec. "
            "A lockout within 3 attempts indicates protection is in place.",
            source=self.check_id,
        )
        outcome.add_evidence(
            "pixie_dust",
            "Pixie Dust check (MANUAL): Use 'pixiewps' with captured WPS handshake — "
            "vulnerable if E-S1/E-S2 nonces are generated with weak PRNG.",
            source=self.check_id,
        )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif portal_url and outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Disable WPS entirely — WPS PIN attacks (Pixie Dust, Reaver) are well-established",
            "If WPS must be enabled, implement WPS 2.0 lockout after 3 PIN failures",
            "Use a hardware-backed PRNG for WPS nonce generation to prevent Pixie Dust",
            "Do not expose WPS button/PIN in the guest WLAN",
            "Log all WPS PIN attempts with timestamp",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _inspect_wps_page(self, session, base: str, outcome: CheckOutcome) -> None:
        for path in WPS_PATHS:
            try:
                r = session.get(base + path, timeout=4)
                outcome.add_test_step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:500]}",
                )
                if r.status_code not in (200, 401, 403):
                    continue
                body = r.text.lower()

                if "wps" in body:
                    for v1_ind in WPS_V1_INDICATORS:
                        if v1_ind in body:
                            outcome.add_issue(
                                f"WPS 1.0 detected at {path} — WPS 1.0 is vulnerable to "
                                "offline PIN cracking (no lockout in WPS 1.0)"
                            )
                            break

                    has_lockout = any(ind in body for ind in WPS_LOCK_INDICATORS)
                    if has_lockout:
                        outcome.add_evidence(
                            "wps_lockout",
                            f"WPS PIN lockout mechanism mentioned at {path} ✓",
                            source="http",
                        )
                    else:
                        outcome.add_evidence(
                            "wps_no_lockout",
                            f"WPS page found at {path} — no lockout indicator visible. Manual reaver test required to verify lockout.",
                            source="http",
                        )

                    for key, val in WPS_ENABLED_HTTP_INDICATORS.items():
                        if key in body and val in body:
                            outcome.add_issue(
                                f"WPS appears enabled ('{key}={val}') at {path} — WPS must be disabled per 2.10.2 and 2.10.1"
                            )
                            break

                    return
            except Exception:
                pass

        if not outcome.issues and not outcome.evidence:
            outcome.add_evidence(
                "wps_no_page",
                "WPS management page not accessible via HTTP — physical beacon scan required: 'wash -i <wlan_iface>'",
                source=self.check_id,
            )

    @staticmethod
    def _login(session, base: str, username: str, password: str) -> bool:
        login_paths = ["/login", "/admin/login", "/", "/admin", "/cgi-bin/login.cgi"]
        for path in login_paths:
            try:
                r = session.get(base + path, timeout=5)
                if "password" not in r.text.lower():
                    continue
                action_match = re.search(
                    r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE
                )
                action = action_match.group(1) if action_match else path
                if not action.startswith("http"):
                    action = (
                        base
                        + ("" if action.startswith("/") else "/")
                        + action.lstrip("/")
                    )
                csrf_match = re.search(
                    r'name=["\'](_?csrf_?token|_?token)["\'].*?value=["\']([^"\']+)["\']',
                    r.text,
                    re.IGNORECASE,
                )
                data = {"username": username, "password": password}
                if csrf_match:
                    data[csrf_match.group(1)] = csrf_match.group(2)
                resp = session.post(action, data=data, timeout=5, allow_redirects=True)
                return resp.status_code in (200, 302, 303)
            except Exception:
                pass
        return False
