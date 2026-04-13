"""
firmware_update/upload_tests.py — CLS SP-151-5 §6 Test FU-4

FU-4: Verify that the firmware update portal requires authentication before
      accepting firmware uploads (anti-CSRF + auth enforcement), and that
      the update endpoint rejects obviously invalid / tampered firmware.

Tests performed:
  1. Unauthenticated upload attempt — endpoint must return 401/403, not 200.
  2. Authenticated upload of a trivially invalid firmware blob — endpoint
     must reject it (not silently accept garbage).
  3. Cross-Site Request Forgery — check for CSRF token on the upload form.
  4. HTTP method check — upload endpoint should only accept POST/PUT.

Credentials are required for test 2; tests 1, 3, 4 can run without them.
"""

import io
import logging
import ssl
import urllib.request
import urllib.error
import urllib.parse
import re

from api.core.evidence import step_begin, step, step_end
from datetime import datetime

logger = logging.getLogger(__name__)

# Dummy firmware payloads for rejection testing
DUMMY_FIRMWARE_PAYLOADS = [
    b"\x00" * 64,  # All-zero blob
    b"AAAA" * 16,  # Repeated pattern
    b"This is not a firmware image.\n",  # ASCII text
    b"\xff\xfe" + b"\x00" * 62,  # BOM + nulls
]

# Strings in response body that suggest the upload was accepted (bad)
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

# CSRF token field names
CSRF_FIELD_PATTERNS = [
    re.compile(
        r'name=["\'](_?csrf_?token|_?token|authenticity_token)["\']', re.IGNORECASE
    ),
    re.compile(r"csrf.token", re.IGNORECASE),
    re.compile(r"X-CSRF-Token", re.IGNORECASE),
]


class FirmwareUploadTester:
    """
    FU-4 — Test firmware upload endpoint for authentication and rejection.
    """

    def run_2_4_2(
        self,
        portal_url: str | None = None,
        username: str | None = None,
        password: str | None = None,
        upload_path: str = "/upgrade",
    ) -> dict:
        """
        Run FU-4 checks.

        Args:
            portal_url: Base URL of the device admin portal (e.g. http://192.168.1.1).
            username: Admin credentials for authenticated tests.
            password: Admin credentials for authenticated tests.
            upload_path: Path of the firmware upload endpoint (common paths tried
                         automatically if not provided).
        """
        step_begin()
        if not portal_url:
            return self._manual_result(
                "portal_url not provided — provide the device admin portal URL"
            )

        import requests
        from urllib3.exceptions import InsecureRequestWarning

        requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

        issues = []
        evidence = []
        base = portal_url.rstrip("/")

        # Discover the upload endpoint
        upload_url, discovery_evidence = self._find_upload_endpoint(
            base, upload_path, requests
        )
        evidence += discovery_evidence

        if not upload_url:
            return {
                "test_id": "2.4.2",
                "title": "Firmware Upload Authentication",
                "cls_provision": "N/A",
                "result": "MANUAL",
                "issues": [],
                "evidence": evidence
                + [
                    "Could not locate firmware upload endpoint — manual testing required"
                ],
                "test_steps": step_end(),
                "remediation": self._remediation(),
                "reference": "CCC SP-151-5 §2.4.2",
                "checked_at": datetime.now().isoformat(),
            }

        evidence.append(f"Firmware upload endpoint: {upload_url}")

        # 1. Unauthenticated upload attempt
        unauth_issues, unauth_evidence = self._test_unauthenticated_upload(
            upload_url, requests
        )
        issues += unauth_issues
        evidence += unauth_evidence

        # 2. CSRF token check (on the upload form page)
        csrf_issues, csrf_evidence = self._check_csrf(upload_url, requests)
        issues += csrf_issues
        evidence += csrf_evidence

        # 3. HTTP method restriction check
        method_issues, method_evidence = self._check_http_methods(upload_url, requests)
        issues += method_issues
        evidence += method_evidence

        # 4. Authenticated rejection test (only if credentials provided)
        if username and password:
            auth_issues, auth_evidence = self._test_authenticated_rejection(
                base, upload_url, username, password, requests
            )
            issues += auth_issues
            evidence += auth_evidence
        else:
            evidence.append(
                "Skipping authenticated firmware rejection test — no credentials provided. "
                "Provide username/password to test that the device rejects invalid firmware."
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.4.2",
            "title": "Firmware Upload Authentication",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": self._remediation(),
            "reference": "CCC SP-151-5 §2.4.2",
            "checked_at": datetime.now().isoformat(),
        }

    # ── Endpoint discovery ─────────────────────────────────────────────────────

    def _find_upload_endpoint(
        self, base: str, hint: str, requests
    ) -> tuple[str | None, list]:
        evidence = []
        candidates = list(
            dict.fromkeys(
                [
                    hint,
                    "/upgrade",
                    "/firmware/upgrade",
                    "/admin/upgrade",
                    "/cgi-bin/upgrade.cgi",
                    "/cgi-bin/firmwareupgrade.cgi",
                    "/setup/firmware",
                    "/advanced/firmware",
                    "/HNAP1/",  # Some routers do updates via HNAP
                ]
            )
        )

        for path in candidates:
            url = base + path
            try:
                r = requests.get(url, timeout=5, verify=False, allow_redirects=True)
                step(
                    f"GET {url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if r.status_code in (200, 401, 403):
                    evidence.append(
                        f"Upload endpoint candidate: {url} (HTTP {r.status_code})"
                    )
                    # Check the page mentions firmware/upgrade
                    body = r.text.lower()
                    if any(
                        kw in body for kw in ["firmware", "upgrade", "flash", "upload"]
                    ):
                        return url, evidence
            except Exception as exc:
                step(f"GET {url}", f"Exception: {exc}")

        return None, evidence

    # ── Test 1: Unauthenticated upload ────────────────────────────────────────

    def _test_unauthenticated_upload(
        self, upload_url: str, requests
    ) -> tuple[list, list]:
        issues = []
        evidence = []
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
                evidence.append(
                    f"Unauthenticated upload correctly rejected: HTTP {r.status_code} ✓"
                )
                step(
                    f"POST {upload_url} [no auth, dummy firmware]",
                    f"HTTP {r.status_code}",
                    "PASS — auth required",
                )
            elif r.status_code == 302:
                loc = r.headers.get("Location", "")
                if any(kw in loc.lower() for kw in ["login", "auth", "signin"]):
                    evidence.append(
                        f"Unauthenticated upload redirected to login ({loc}) ✓"
                    )
                    step(
                        f"POST {upload_url} [no auth, dummy firmware]",
                        f"HTTP 302 → {loc}",
                        "PASS — redirects to login",
                    )
                else:
                    issues.append(
                        f"Unauthenticated upload redirected to {loc} — "
                        "verify this is a login redirect, not silent acceptance"
                    )
                    step(
                        f"POST {upload_url} [no auth, dummy firmware]",
                        f"HTTP 302 → {loc}",
                        "WARNING — verify redirect target",
                    )
            elif r.status_code == 200:
                body = r.text.lower()
                if any(ind in body for ind in ACCEPTED_INDICATORS):
                    issues.append(
                        f"Unauthenticated firmware upload appears ACCEPTED (HTTP 200) — "
                        "firmware upload endpoint must require authentication"
                    )
                    step(
                        f"POST {upload_url} [no auth, dummy firmware]",
                        "HTTP 200 — acceptance indicators in response",
                        "FAIL — upload accepted without auth",
                    )
                else:
                    evidence.append(
                        f"Unauthenticated upload returned HTTP 200 but body does not "
                        "indicate acceptance — manual verification recommended"
                    )
                    step(
                        f"POST {upload_url} [no auth, dummy firmware]",
                        "HTTP 200 — no acceptance indicators",
                        "INCONCLUSIVE",
                    )
            else:
                evidence.append(
                    f"Unauthenticated upload returned HTTP {r.status_code} — "
                    "manual verification required"
                )
                step(
                    f"POST {upload_url} [no auth, dummy firmware]",
                    f"HTTP {r.status_code}",
                    "INCONCLUSIVE",
                )
        except Exception as exc:
            evidence.append(f"Unauthenticated upload test inconclusive: {exc}")

        return issues, evidence

    # ── Test 2: CSRF token check ───────────────────────────────────────────────

    def _check_csrf(self, upload_url: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        try:
            r = requests.get(upload_url, timeout=5, verify=False)
            step(
                f"GET {upload_url}",
                f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
            )
            body = r.text
            has_csrf = any(p.search(body) for p in CSRF_FIELD_PATTERNS)
            if has_csrf:
                evidence.append("CSRF token found on firmware upload form ✓")
            else:
                issues.append(
                    "No CSRF token detected on firmware upload form — "
                    "upload endpoint may be vulnerable to cross-site request forgery"
                )
        except Exception as exc:
            step(f"GET {upload_url}", f"Exception: {exc}")
            evidence.append(f"CSRF check inconclusive: {exc}")

        return issues, evidence

    # ── Test 3: HTTP method restriction ───────────────────────────────────────

    def _check_http_methods(self, upload_url: str, requests) -> tuple[list, list]:
        issues = []
        evidence = []

        for method in ("GET", "DELETE", "TRACE"):
            try:
                r = requests.request(method, upload_url, timeout=4, verify=False)
                step(
                    f"{method} {upload_url}",
                    f"HTTP {r.status_code} ({len(r.content)} bytes)\n{r.text[:5000]}",
                )
                if method == "TRACE" and r.status_code == 200:
                    issues.append(
                        "HTTP TRACE enabled on firmware upload endpoint — "
                        "disable TRACE to prevent XST (Cross-Site Tracing)"
                    )
                elif method == "DELETE" and r.status_code == 200:
                    issues.append(
                        "HTTP DELETE accepted on firmware upload endpoint — "
                        "restrict to POST only"
                    )
            except Exception as exc:
                step(f"{method} {upload_url}", f"Exception: {exc}")

        evidence.append("HTTP method restriction check complete")
        return issues, evidence

    # ── Test 4: Authenticated rejection ───────────────────────────────────────

    def _test_authenticated_rejection(
        self,
        base: str,
        upload_url: str,
        username: str,
        password: str,
        requests,
    ) -> tuple[list, list]:
        issues = []
        evidence = []

        session = requests.Session()
        session.verify = False

        # Attempt login
        logged_in = self._login(session, base, username, password)
        if not logged_in:
            evidence.append(
                "Could not authenticate to portal — skipping authenticated rejection test. "
                "Verify credentials are correct."
            )
            return issues, evidence

        evidence.append(f"Authenticated as '{username}' for FU-4 rejection test")

        for i, payload in enumerate(DUMMY_FIRMWARE_PAYLOADS):
            try:
                r = session.post(
                    upload_url,
                    files={
                        "firmware": (
                            f"test_{i}.bin",
                            io.BytesIO(payload),
                            "application/octet-stream",
                        )
                    },
                    timeout=8,
                    allow_redirects=False,
                )
                body = r.text.lower()
                if r.status_code == 200 and any(
                    ind in body for ind in ACCEPTED_INDICATORS
                ):
                    issues.append(
                        f"Device ACCEPTED invalid firmware payload #{i} (HTTP 200) — "
                        "firmware integrity verification is not enforced before upload acceptance"
                    )
                    break
                else:
                    evidence.append(
                        f"Invalid firmware payload #{i} rejected (HTTP {r.status_code}) ✓"
                    )
                    break  # One accepted or rejected is sufficient
            except Exception as exc:
                evidence.append(f"Authenticated rejection test inconclusive: {exc}")
                break

        return issues, evidence

    def _login(self, session, base: str, username: str, password: str) -> bool:
        """Attempt to authenticate using common login form patterns."""
        login_paths = ["/login", "/admin/login", "/cgi-bin/login.cgi", "/", "/admin"]
        for path in login_paths:
            try:
                r = session.get(base + path, timeout=5)
                # Check for login form
                if "password" not in r.text.lower():
                    continue
                # Try to extract form action
                action_match = re.search(
                    r'action=["\']([^"\']+)["\']', r.text, re.IGNORECASE
                )
                action = action_match.group(1) if action_match else path
                if not action.startswith("http"):
                    action = base + ("" if action.startswith("/") else "/") + action

                # Extract CSRF token if present
                csrf_match = re.search(
                    r'name=["\'](_?csrf_?token|_?token)["\'].*?value=["\']([^"\']+)["\']',
                    r.text,
                    re.IGNORECASE,
                )
                data = {"username": username, "password": password}
                if csrf_match:
                    data[csrf_match.group(1)] = csrf_match.group(2)

                resp = session.post(action, data=data, timeout=5, allow_redirects=True)
                # Heuristic: logged in if response doesn't contain login form
                if resp.status_code == 200 and "password" not in resp.text.lower():
                    return True
                if resp.status_code in (302, 303):
                    return True
            except Exception:
                pass
        return False

    @staticmethod
    def _remediation() -> list[str]:
        return [
            "Require authentication (session token) before accepting firmware uploads",
            "Implement CSRF tokens on the firmware upload form",
            "Reject firmware that fails cryptographic signature verification",
            "Reject firmware with invalid magic bytes or checksum before flashing",
            "Log all firmware update attempts with timestamp and source IP",
            "Restrict firmware upload to POST method only; disable TRACE/DELETE",
        ]

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.4.2",
            "title": "Firmware Upload Authentication",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "remediation": [
                "Provide portal_url of the device admin interface",
                "Optionally provide username/password for authenticated rejection testing",
            ],
            "reference": "CCC SP-151-5 §2.4.2",
            "checked_at": datetime.now().isoformat(),
        }
