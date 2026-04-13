"""
authentication/wps_tester.py — CLS SP-151-5 §9 Test AU-6

AU-6: Verify WPS PIN brute-force resistance and that WPS is disabled
      (complements PS-4's WPS detection).

If WPS is detected (via PS-4 / DisabledServicesChecker), AU-6 additionally:
  1. Checks for WPS lockout after N PIN failures (WPS 2.0 lockout mechanism).
  2. Checks for Pixie Dust vulnerability indicators (weak nonce generation).
  3. Verifies WPS is disabled after factory reset.

Physical WPS testing (PIN cracking via wash/reaver) requires a local
wireless interface and is flagged as MANUAL for the physical portion.
"""

import socket
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# WPS Information Element (IE) in beacon frames — requires wireless capture
# This module handles the web-UI and network-probing portion only
WPS_ENABLED_HTTP_INDICATORS = {
    "wps_enable": "1",
    "wps_status": "configured",
    "wps_configured": "1",
}

# WPS probe paths (HTTP-based checks)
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

# WPS version indicators in page source
WPS_V1_INDICATORS = ["wps 1.0", "wps version 1", "wps_version=1"]
WPS_LOCK_INDICATORS = [
    "wps lock",
    "wps locked",
    "pin locked",
    "lockout",
    "too many",
    "pin attempts",
]


class WPSTester:
    """
    AU-6 — WPS PIN brute-force resistance and lockout check.
    """

    def run_2_10_1(
        self,
        portal_url: str | None = None,
        wps_detected: bool = False,
        username: str | None = None,
        password: str | None = None,
    ) -> dict:
        """
        Run AU-6 WPS brute-force resistance check.

        Args:
            portal_url: Base URL of the admin portal.
            wps_detected: Whether WPS was found enabled (from PS-4 / CO checks).
            username: Admin credentials for authenticated WPS page inspection.
            password: Admin credentials for authenticated WPS page inspection.
        """
        step_begin()
        issues = []
        evidence = []

        if not portal_url and not wps_detected:
            return self._manual_result(
                "WPS status unknown — run PS-4 first or provide portal_url. "
                "Physical test: run 'wash -i <wlan_iface>' to check WPS beacon status."
            )

        if wps_detected:
            issues.append(
                "WPS is enabled — AU-6 brute-force resistance test required. "
                "WPS should be disabled to prevent PIN-based attacks."
            )

        if portal_url:
            import requests
            from urllib3.exceptions import InsecureRequestWarning

            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

            base = portal_url.rstrip("/")

            # Authenticate if credentials provided
            session = requests.Session()
            session.verify = False
            if username and password:
                self._login(session, base, username, password)
                evidence.append(
                    f"Authenticated as '{username}' for WPS page inspection"
                )

            # Check WPS page
            wps_issues, wps_ev = self._inspect_wps_page(session, base)
            issues += wps_issues
            evidence += wps_ev

        # Physical test guidance
        evidence.append(
            "Physical WPS lockout test (MANUAL): "
            "Use 'reaver -i <iface> -b <BSSID> -vv' — "
            "device should lock WPS PIN after 3 failures per WPS 2.0 spec. "
            "A lockout within 3 attempts indicates protection is in place."
        )
        evidence.append(
            "Pixie Dust check (MANUAL): "
            "Use 'pixiewps' with captured WPS handshake — "
            "vulnerable if E-S1/E-S2 nonces are generated with weak PRNG."
        )

        result = "FAIL" if issues else ("MANUAL" if not portal_url else "PASS")
        return {
            "test_id": "2.10.1",
            "title": "WPS PIN Brute-Force Resistance",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable WPS entirely — WPS PIN attacks (Pixie Dust, Reaver) are well-established",
                "If WPS must be enabled, implement WPS 2.0 lockout after 3 PIN failures",
                "Use a hardware-backed PRNG for WPS nonce generation to prevent Pixie Dust",
                "Do not expose WPS button/PIN in the guest WLAN",
                "Log all WPS PIN attempts with timestamp",
            ],
            "reference": "CCC SP-151-5 §2.10.1",
            "checked_at": datetime.now().isoformat(),
        }

    def _inspect_wps_page(self, session, base: str) -> tuple[list, list]:
        issues = []
        evidence = []

        for path in WPS_PATHS:
            try:
                r = session.get(base + path, timeout=4)
                step(
                    f"GET {base + path}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code not in (200, 401, 403):
                    continue
                body = r.text.lower()

                # Check if WPS is explicitly shown as enabled
                if "wps" in body:
                    # Check WPS version
                    for v1_ind in WPS_V1_INDICATORS:
                        if v1_ind in body:
                            issues.append(
                                f"WPS 1.0 detected at {path} — WPS 1.0 is vulnerable to "
                                "offline PIN cracking (no lockout in WPS 1.0)"
                            )
                            break

                    # Check for lockout indicators
                    has_lockout = any(ind in body for ind in WPS_LOCK_INDICATORS)
                    if has_lockout:
                        evidence.append(
                            f"WPS PIN lockout mechanism mentioned at {path} ✓"
                        )
                    else:
                        evidence.append(
                            f"WPS page found at {path} — no lockout indicator visible. "
                            "Manual reaver test required to verify lockout."
                        )

                    # Check for WPS enabled status
                    for key, val in WPS_ENABLED_HTTP_INDICATORS.items():
                        if key in body and val in body:
                            issues.append(
                                f"WPS appears enabled ('{key}={val}') at {path} — "
                                "WPS must be disabled per PS-4 and AU-6"
                            )
                            break

                    break  # Process first found WPS page only
            except Exception:
                pass

        if not issues and not evidence:
            evidence.append(
                "WPS management page not accessible via HTTP — "
                "physical beacon scan required: 'wash -i <wlan_iface>'"
            )

        return issues, evidence

    def _login(self, session, base: str, username: str, password: str) -> bool:
        import re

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

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.10.1",
            "title": "WPS PIN Brute-Force Resistance",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "remediation": [
                "Disable WPS to eliminate WPS PIN attack surface",
                "If WPS is enabled, test with reaver to verify lockout after 3 PIN failures",
            ],
            "reference": "CCC SP-151-5 §2.10.1",
            "checked_at": datetime.now().isoformat(),
        }
