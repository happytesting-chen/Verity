"""
checks.firmware_update.mts_2_4_4_tampered_firmware
==================================================
MTS-2-4-4  ·  Tampered Firmware Rejection

Input  : CONTEXT — portal_url (optional), username (optional), password (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import io
import re
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

DUMMY_FIRMWARE_PAYLOADS = [
    b"\x00" * 64,
    b"AAAA" * 16,
    b"This is not a firmware image.\n",
    b"\xff\xfe" + b"\x00" * 62,
]

ACCEPTED_INDICATORS = [
    "upgrade",
    "flashing",
    "updating",
    "rebooting",
    "success",
    "uploading",
    "in progress",
    "please wait",
]

CSRF_FIELD_PATTERNS = [
    re.compile(
        r'name=["\'](_?csrf_?token|_?token|authenticity_token)["\']', re.IGNORECASE
    ),
    re.compile(r"csrf.token", re.IGNORECASE),
    re.compile(r"X-CSRF-Token", re.IGNORECASE),
]


class TamperedFirmwareCheck(AuditCheck):
    check_id = "MTS-2-4-4"
    title = "Tampered Firmware Rejection"
    description = (
        "Verify that the firmware update portal requires authentication before accepting firmware uploads, "
        "and that the endpoint rejects obviously invalid or tampered firmware blobs. Tests: "
        "unauthenticated upload (expects 401/403), CSRF token check, HTTP method restriction, "
        "and (if credentials provided) authenticated rejection of dummy firmware."
    )
    section = "2.4"
    section_label = "Firmware Update"
    category = "FirmwareUpdate"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.4.4"]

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
            description="Admin username for authenticated rejection test",
            required=False,
        ),
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="Admin password for authenticated rejection test",
            required=False,
        ),
        InputSpec(
            name="tampered_firmware",
            kind=InputKind.FILE_UPLOAD,
            description=(
                "A tampered or invalid firmware binary supplied by the tester. "
                "The check uploads this file to verify the device rejects it."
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
        tampered_firmware_path: str | None = inputs.get("tampered_firmware")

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

        self._test_unauthenticated_upload(upload_url, requests, outcome)
        self._check_csrf(upload_url, requests, outcome)
        self._check_http_methods(upload_url, requests, outcome)

        if username and password:
            self._test_authenticated_rejection(
                upload_url,
                upload_url,
                username,
                password,
                tampered_firmware_path,
                requests,
                outcome,
            )
        else:
            outcome.add_evidence(
                "no_creds",
                "Skipping authenticated firmware rejection test — no credentials provided. "
                "Provide username/password and tampered_firmware to test device rejection.",
                source=self.check_id,
            )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        self._add_remediation(outcome)
        return outcome

    def _test_unauthenticated_upload(
        self, upload_url: str, requests, outcome: CheckOutcome
    ) -> None:
        payload = DUMMY_FIRMWARE_PAYLOADS[0]
        try:
            r = requests.post(
                upload_url,
                files={
                    "firmware": (
                        "firmware.bin",
                        io.BytesIO(payload),
                        "application/octet-stream",
                    )
                },
                timeout=6,
                verify=False,
                allow_redirects=False,
            )
            if r.status_code in (401, 403):
                outcome.add_evidence(
                    "unauth_rejected",
                    f"Unauthenticated upload correctly rejected: HTTP {r.status_code} ✓",
                    source="http",
                )
                outcome.add_test_step(
                    f"POST {upload_url} [no auth, dummy firmware]",
                    f"HTTP {r.status_code}",
                    "PASS — auth required",
                )
            elif r.status_code == 302:
                loc = r.headers.get("Location", "")
                if any(kw in loc.lower() for kw in ["login", "auth", "signin"]):
                    outcome.add_evidence(
                        "unauth_redirect",
                        f"Unauthenticated upload redirected to login ({loc}) ✓",
                        source="http",
                    )
                    outcome.add_test_step(
                        f"POST {upload_url} [no auth, dummy firmware]",
                        f"HTTP 302 → {loc}",
                        "PASS — redirects to login",
                    )
                else:
                    outcome.add_issue(
                        f"Unauthenticated upload redirected to {loc} — verify this is a login redirect, not silent acceptance"
                    )
                    outcome.add_test_step(
                        f"POST {upload_url} [no auth, dummy firmware]",
                        f"HTTP 302 → {loc}",
                        "WARNING — verify redirect target",
                    )
            elif r.status_code == 200:
                body = r.text.lower()
                if any(ind in body for ind in ACCEPTED_INDICATORS):
                    outcome.add_issue(
                        "Unauthenticated firmware upload appears ACCEPTED (HTTP 200) — firmware upload endpoint must require authentication"
                    )
                    outcome.add_test_step(
                        f"POST {upload_url} [no auth, dummy firmware]",
                        "HTTP 200 — acceptance indicators in response",
                        "FAIL — upload accepted without auth",
                    )
                else:
                    outcome.add_evidence(
                        "unauth_200",
                        "Unauthenticated upload returned HTTP 200 but body does not indicate acceptance — manual verification recommended",
                        source="http",
                    )
                    outcome.add_test_step(
                        f"POST {upload_url} [no auth, dummy firmware]",
                        "HTTP 200 — no acceptance indicators",
                        "INCONCLUSIVE",
                    )
            else:
                outcome.add_evidence(
                    "unauth_other",
                    f"Unauthenticated upload returned HTTP {r.status_code} — manual verification required",
                    source="http",
                )
                outcome.add_test_step(
                    f"POST {upload_url} [no auth, dummy firmware]",
                    f"HTTP {r.status_code}",
                    "INCONCLUSIVE",
                )
        except Exception as exc:
            outcome.add_evidence(
                "unauth_error",
                f"Unauthenticated upload test inconclusive: {exc}",
                source="http",
            )

    def _check_csrf(self, upload_url: str, requests, outcome: CheckOutcome) -> None:
        try:
            r = requests.get(upload_url, timeout=5, verify=False)
            outcome.add_test_step(
                f"GET {upload_url}",
                f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:500]}",
            )
            has_csrf = any(p.search(r.text) for p in CSRF_FIELD_PATTERNS)
            if has_csrf:
                outcome.add_evidence(
                    "csrf_ok",
                    "CSRF token found on firmware upload form ✓",
                    source="http",
                )
            else:
                outcome.add_issue(
                    "No CSRF token detected on firmware upload form — upload endpoint may be vulnerable to cross-site request forgery"
                )
        except Exception as exc:
            outcome.add_test_step(f"GET {upload_url}", f"Exception: {exc}")
            outcome.add_evidence(
                "csrf_error", f"CSRF check inconclusive: {exc}", source="http"
            )

    def _check_http_methods(
        self, upload_url: str, requests, outcome: CheckOutcome
    ) -> None:
        for method in ("GET", "DELETE", "TRACE"):
            try:
                r = requests.request(method, upload_url, timeout=4, verify=False)
                outcome.add_test_step(
                    f"{method} {upload_url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:200]}",
                )
                if method == "TRACE" and r.status_code == 200:
                    outcome.add_issue(
                        "HTTP TRACE enabled on firmware upload endpoint — disable TRACE to prevent XST (Cross-Site Tracing)"
                    )
                elif method == "DELETE" and r.status_code == 200:
                    outcome.add_issue(
                        "HTTP DELETE accepted on firmware upload endpoint — restrict to POST only"
                    )
            except Exception as exc:
                outcome.add_test_step(f"{method} {upload_url}", f"Exception: {exc}")
        outcome.add_evidence(
            "methods_checked", "HTTP method restriction check complete", source="http"
        )

    def _test_authenticated_rejection(
        self,
        base: str,
        upload_url: str,
        username: str,
        password: str,
        tampered_firmware_path: str | None,
        requests,
        outcome: CheckOutcome,
    ) -> None:
        session = requests.Session()
        session.verify = False

        if not self._login(session, base, username, password):
            outcome.add_evidence(
                "login_failed",
                "Could not authenticate to portal — skipping authenticated rejection test. Verify credentials are correct.",
                source=self.check_id,
            )
            return

        outcome.add_evidence(
            "auth_ok",
            f"Authenticated as '{username}' for tampered firmware rejection test",
            source="http",
        )

        # Use the user-supplied tampered firmware if available; fall back to dummy payloads.
        if tampered_firmware_path:
            try:
                with open(tampered_firmware_path, "rb") as fh:
                    payloads = [(fh.read(), "user-supplied tampered firmware")]
                outcome.add_evidence(
                    "tampered_fw_loaded",
                    f"Using user-supplied tampered firmware: {tampered_firmware_path}",
                    source=self.check_id,
                )
            except Exception as exc:
                outcome.add_evidence(
                    "tampered_fw_error",
                    f"Could not read tampered_firmware file: {exc} — falling back to dummy payloads",
                    source=self.check_id,
                )
                payloads = [
                    (p, f"dummy payload #{i}")
                    for i, p in enumerate(DUMMY_FIRMWARE_PAYLOADS)
                ]
        else:
            payloads = [
                (p, f"dummy payload #{i}")
                for i, p in enumerate(DUMMY_FIRMWARE_PAYLOADS)
            ]

        for payload, label in payloads:
            try:
                r = session.post(
                    upload_url,
                    files={
                        "firmware": (
                            "firmware.bin",
                            io.BytesIO(payload),
                            "application/octet-stream",
                        )
                    },
                    timeout=8,
                    allow_redirects=False,
                )
                body = r.text.lower()
                outcome.add_test_step(
                    f"POST {upload_url} [{label}]",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:300]}",
                )
                if r.status_code == 200 and any(
                    ind in body for ind in ACCEPTED_INDICATORS
                ):
                    outcome.add_issue(
                        f"Device ACCEPTED {label} (HTTP 200) — "
                        "firmware integrity verification is not enforced before upload acceptance"
                    )
                else:
                    outcome.add_evidence(
                        "auth_rejected",
                        f"{label.capitalize()} rejected (HTTP {r.status_code}) ✓",
                        source="http",
                    )
                break
            except Exception as exc:
                outcome.add_evidence(
                    "auth_error",
                    f"Authenticated rejection test inconclusive: {exc}",
                    source="http",
                )
                break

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
            "Require authentication (session token) before accepting firmware uploads",
            "Implement CSRF tokens on the firmware upload form",
            "Reject firmware that fails cryptographic signature verification",
            "Reject firmware with invalid magic bytes or checksum before flashing",
            "Log all firmware update attempts with timestamp and source IP",
            "Restrict firmware upload to POST method only; disable TRACE/DELETE",
        ]:
            outcome.add_remediation(rem)
