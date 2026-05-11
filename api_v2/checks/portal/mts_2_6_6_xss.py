"""
checks.portal.mts_2_6_6_xss
==================================================
MTS-2-6-6  ·  Cross-Site Scripting (XSS)

Input  : CONTEXT — portal_url (required), username (optional),
                   password (optional), prior_crawl (optional),
                   exploration_report (optional — ExplorationReport dict)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec
from checks.portal._agent_helpers import _resolve_exploration_report, _run_agent_test

CSP_REQUIRED_DIRECTIVES = {"default-src", "script-src"}
CSP_WEAK_PATTERNS = [
    re.compile(r"'unsafe-inline'"),
    re.compile(r"'unsafe-eval'"),
    re.compile(r"\*"),
]

DOM_SINK_PATTERNS = [
    re.compile(r"innerHTML\s*=", re.IGNORECASE),
    re.compile(r"outerHTML\s*=", re.IGNORECASE),
    re.compile(r"document\.write\s*\(", re.IGNORECASE),
    re.compile(r"document\.writeln\s*\(", re.IGNORECASE),
    re.compile(r"eval\s*\(", re.IGNORECASE),
    re.compile(r"setTimeout\s*\(\s*['\"]", re.IGNORECASE),
    re.compile(r"location\.href\s*=\s*(?!['\"]/)", re.IGNORECASE),
]

FALLBACK_STORED_XSS_PATHS = [
    ("/setup", ["device_name", "ssid", "wan_hostname", "hostname"]),
    ("/wireless", ["ssid", "ap_name", "wifi_name"]),
    ("/network", ["hostname", "device_name"]),
    ("/config", ["hostname", "name", "label"]),
    ("/cgi-bin/setup.cgi", ["device_name", "ssid"]),
]


class XSSCheck(AuditCheck):
    check_id = "MTS-2-6-6"
    title = "Cross-Site Scripting (XSS)"
    description = (
        "Test for reflected and stored XSS vulnerabilities in the web management interface. "
        "Checks: (1) security response headers (CSP, X-Frame-Options, X-Content-Type-Options); "
        "(2) DOM sink patterns in JS-rendered page source (innerHTML, eval, etc.); "
        "(3) reflected XSS in GET parameters — Playwright detects triggered alert() dialogs "
        "and unencoded payload reflection; (4) stored XSS in configuration fields via form "
        "submission and subsequent page inspection."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.6.6"]

    input_specs = [
        InputSpec(
            name="portal_url",
            kind=InputKind.CONTEXT,
            description="Base URL of the device admin portal",
            required=True,
        ),
        InputSpec(
            name="exploration_report",
            kind=InputKind.TOOL_OUTPUT,
            description="ExplorationReport from TOOL-PORTAL-EXPLORER; enables agent-based XSS testing.",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs["portal_url"]
        agent_report = _resolve_exploration_report(
            inputs["exploration_report"], portal_url, None, None, outcome
        )
        if agent_report is None:
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome
        try:
            import requests
            from urllib3.exceptions import InsecureRequestWarning

            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
            self._check_security_headers(portal_url.rstrip("/"), requests, outcome)
        except ImportError:
            pass
        return _run_agent_test(
            agent_report, "xss", portal_url, outcome, self._add_remediation
        )

    def _check_security_headers(
        self, base: str, requests, outcome: CheckOutcome
    ) -> None:
        try:
            r = requests.get(base + "/", timeout=5, verify=False)
            headers = {k.lower(): v for k, v in r.headers.items()}
            outcome.add_test_step(
                f"GET {base}/",
                "HTTP {} | Headers: {}".format(
                    r.status_code,
                    ", ".join(
                        f"{k}: {v[:40]}"
                        for k, v in headers.items()
                        if k
                        in (
                            "content-security-policy",
                            "x-frame-options",
                            "x-xss-protection",
                            "x-content-type-options",
                        )
                    )
                    or "(no security headers)",
                ),
            )

            csp = headers.get("content-security-policy", "")
            if not csp:
                outcome.add_issue(
                    "Content-Security-Policy header missing — XSS mitigation depends on CSP"
                )
            else:
                directives = {d.strip().split()[0].lower() for d in csp.split(";")}
                for req in CSP_REQUIRED_DIRECTIVES:
                    if req not in directives:
                        outcome.add_issue(f"CSP missing '{req}' directive: {csp[:100]}")
                weak_found = False
                for weak in CSP_WEAK_PATTERNS:
                    if weak.search(csp):
                        outcome.add_issue(
                            f"Weak CSP directive detected ('{weak.pattern}'): {csp[:100]}"
                        )
                        weak_found = True
                if not weak_found:
                    outcome.add_evidence(
                        "csp_ok", f"CSP header present ✓: {csp[:80]}", source="http"
                    )

            if "x-frame-options" not in headers:
                outcome.add_issue("X-Frame-Options header missing — clickjacking risk")
            else:
                outcome.add_evidence(
                    "xfo_ok",
                    f"X-Frame-Options: {headers['x-frame-options']} ✓",
                    source="http",
                )

            if "x-content-type-options" not in headers:
                outcome.add_issue(
                    "X-Content-Type-Options: nosniff missing — MIME sniffing risk"
                )
            else:
                outcome.add_evidence(
                    "xcto_ok", "X-Content-Type-Options: nosniff ✓", source="http"
                )

        except Exception as exc:
            outcome.add_evidence(
                "header_error",
                f"Security header check inconclusive: {exc}",
                source="http",
            )

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "HTML-encode all user-supplied input before rendering in HTML context",
            "Implement Content-Security-Policy: default-src 'self'; script-src 'self'",
            "Avoid unsafe-inline and unsafe-eval in CSP directives",
            "Use DOM manipulation APIs (textContent) instead of innerHTML",
            "Validate and sanitise all input fields including device name and SSID",
            "Set X-Content-Type-Options: nosniff and X-Frame-Options: DENY",
        ]:
            outcome.add_remediation(rem)
