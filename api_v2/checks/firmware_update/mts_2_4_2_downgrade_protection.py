"""
checks.firmware_update.mts_2_4_2_downgrade_protection
==================================================
MTS-2-4-2  ·  Downgrade Protection

Input  : CONTEXT — portal_url / firmware_upload_url, username, password
         FILE    — older_firmware
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import io
import re
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

ACCEPTED_INDICATORS = [
    "upgrade",
    "flashing",
    "updating",
    "rebooting",
    "success",
    "uploading",
    "in progress",
    "please wait",
    "complete",
    "applying",
]

REJECTED_INDICATORS = [
    "downgrade",
    "older version",
    "lower version",
    "version check",
    "not allowed",
    "rejected",
    "invalid version",
    "minimum version",
    "cannot install",
    "roll.?back",
    "anti.?rollback",
]


class DowngradeProtectionCheck(AuditCheck):
    check_id = "MTS-2-4-2"
    title = "Downgrade Protection"
    description = (
        "Verify that the device prevents installation of older (rolled-back) firmware versions. "
        "Authenticates to the admin portal and attempts to upload a known-older firmware image — "
        "the device must reject it. PASS = older firmware rejected; FAIL = older firmware accepted."
    )
    section = "2.4"
    section_label = "Firmware Update"
    category = "FirmwareUpdate"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.4.2"]

    input_specs = [
        InputSpec(
            name="firmware_upload_url",
            kind=InputKind.TOOL_OUTPUT,
            description="URL of the firmware upload page, discovered by TOOL-PORTAL-EXPLORER.",
            required=True,
        ),
        InputSpec(
            name="firmware_upload_click_path",
            kind=InputKind.TOOL_OUTPUT,
            description="Click path to reach the firmware upload page, produced by TOOL-PORTAL-EXPLORER.",
            required=True,
        ),
        InputSpec(
            name="username",
            kind=InputKind.CONTEXT,
            description="Admin username for portal authentication",
            required=False,
        ),
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="Admin password for portal authentication",
            required=False,
        ),
        InputSpec(
            name="older_firmware",
            kind=InputKind.FILE_UPLOAD,
            description=(
                "An older firmware binary (lower version than currently installed) to attempt "
                "uploading. The device should reject it if downgrade protection is enforced."
            ),
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        firmware_upload_url: str = inputs["firmware_upload_url"]
        firmware_upload_click_path = inputs.get("firmware_upload_click_path")
        username: str | None = inputs.get("username")
        password: str | None = inputs.get("password")
        older_firmware_path: str | None = inputs.get("older_firmware")

        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning

            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        except ImportError:
            outcome.add_evidence(
                "no_requests",
                "requests library not available — install with: pip install requests",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            return outcome

        upload_url = firmware_upload_url.rstrip("/")
        outcome.add_evidence(
            "endpoint_provided",
            f"Firmware upload endpoint (from portal explorer): {upload_url}",
            source=self.check_id,
        )
        if firmware_upload_click_path:
            outcome.add_evidence(
                "click_path_provided",
                f"Click path to firmware upload page: {len(firmware_upload_click_path)} step(s)",
                source=self.check_id,
            )

        if not username or not password:
            outcome.add_evidence(
                "no_creds",
                "No credentials provided — cannot perform authenticated downgrade upload test. "
                "Provide username and password to test downgrade rejection.",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        if not older_firmware_path:
            outcome.add_evidence(
                "no_firmware",
                "older_firmware file not provided — cannot attempt downgrade upload",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        session = requests.Session()
        session.verify = False

        if not self._login(session, upload_url, username, password):
            outcome.add_evidence(
                "login_failed",
                "Could not authenticate to portal — verify credentials are correct",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        outcome.add_evidence(
            "auth_ok",
            f"Authenticated as '{username}' for downgrade upload test",
            source="http",
        )

        try:
            with open(older_firmware_path, "rb") as fh:
                firmware_bytes = fh.read()
        except Exception as exc:
            outcome.add_evidence(
                "fw_read_error",
                f"Could not read older_firmware file: {exc}",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome

        outcome.add_evidence(
            "fw_loaded",
            f"Loaded older firmware for upload: {older_firmware_path} ({len(firmware_bytes)} bytes)",
            source=self.check_id,
        )

        try:
            r = session.post(
                upload_url,
                files={
                    "firmware": (
                        "firmware.bin",
                        io.BytesIO(firmware_bytes),
                        "application/octet-stream",
                    )
                },
                timeout=30,
                allow_redirects=True,
            )
            body = r.text.lower()
            outcome.add_test_step(
                f"POST {upload_url} [older firmware]",
                f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:500]}",
            )

            rejected = any(re.search(p, body) for p in REJECTED_INDICATORS)
            accepted = any(ind in body for ind in ACCEPTED_INDICATORS)

            if rejected:
                outcome.add_evidence(
                    "downgrade_rejected",
                    f"Device rejected older firmware (HTTP {r.status_code}) — downgrade protection enforced ✓",
                    source="http",
                )
                outcome.add_test_step(
                    f"Downgrade attempt via {upload_url}",
                    f"HTTP {r.status_code} — rejection indicator in response",
                    "PASS — downgrade rejected",
                )
                outcome.result = CheckResult.PASS
            elif accepted:
                outcome.add_issue(
                    f"Device ACCEPTED older firmware (HTTP {r.status_code}) — "
                    "no downgrade protection enforced; device can be rolled back to vulnerable versions"
                )
                outcome.add_test_step(
                    f"Downgrade attempt via {upload_url}",
                    f"HTTP {r.status_code} — acceptance indicator in response",
                    "FAIL — downgrade accepted",
                )
                outcome.result = CheckResult.FAIL
            else:
                outcome.add_evidence(
                    "downgrade_inconclusive",
                    f"Upload returned HTTP {r.status_code} but response does not clearly indicate acceptance or rejection — manual verification required",
                    source="http",
                )
                outcome.add_test_step(
                    f"Downgrade attempt via {upload_url}",
                    f"HTTP {r.status_code} — inconclusive",
                    "MANUAL — verify device state",
                )
                outcome.result = CheckResult.MANUAL

        except Exception as exc:
            outcome.add_evidence(
                "upload_error",
                f"Downgrade upload test inconclusive: {exc}",
                source="http",
            )
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    @staticmethod
    def _login(session, base: str, username: str, password: str) -> bool:
        login_paths = ["/login", "/admin/login", "/cgi-bin/login.cgi", "/", "/admin"]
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
                    action = base + ("" if action.startswith("/") else "/") + action
                csrf_match = re.search(
                    r'name=["\'](_?csrf_?token|_?token)["\'].*?value=["\']([^"\']+)["\']',
                    r.text,
                    re.IGNORECASE,
                )
                data = {"username": username, "password": password}
                if csrf_match:
                    data[csrf_match.group(1)] = csrf_match.group(2)
                resp = session.post(action, data=data, timeout=5, allow_redirects=True)
                if resp.status_code == 200 and "password" not in resp.text.lower():
                    return True
                if resp.status_code in (302, 303):
                    return True
            except Exception:
                pass
        return False

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Implement hardware-backed anti-rollback using OTP fuse counters",
            "Reject firmware whose version number is lower than the currently installed version",
            "Use U-Boot verified boot with a monotonic rollback counter in secure storage",
            "Log and alert on downgrade attempts",
        ]:
            outcome.add_remediation(rem)
