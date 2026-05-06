"""
checks.portal.mts_2_6_4_command_injection
==================================================
MTS-2-6-4  ·  Command Injection

Input  : CONTEXT — portal_url (required), username (optional),
                   password (optional), prior_crawl (optional),
                   exploration_report (optional — ExplorationReport dict)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec
from checks.portal._agent_helpers import _resolve_exploration_report, _run_agent_test


CMD_PAYLOADS = [
    ("; id", "semicolon id"),
    ("| id", "pipe id"),
    ("|| id", "OR id"),
    ("&& id", "AND id"),
    ("`id`", "backtick id"),
    ("$(id)", "dollar-paren id"),
    ("\nid\n", "newline id"),
    ("; echo verity_test_marker", "echo marker"),
    ("| echo verity_test_marker", "pipe marker"),
    ("; sleep 2", "sleep delay"),
    ("| sleep 2", "pipe sleep"),
    ("&& sleep 2", "AND sleep"),
]

CMD_SUCCESS_INDICATORS = [
    "uid=", "gid=", "root", "www-data", "nobody",
    "verity_test_marker", "/bin/sh", "/bin/bash", "linux",
]

FALLBACK_FORMS = [
    ("/diagnostic.asp", ["target_addr", "ping_addr", "host", "ip"]),
    ("/cgi-bin/diagnostic.cgi", ["target", "host", "addr", "ip"]),
    ("/ping.cgi", ["host", "addr", "target"]),
    ("/tools_ping.asp", ["ping_ip", "host"]),
    ("/cgi-bin/ping.cgi", ["host", "ip", "target"]),
    ("/traceroute.cgi", ["host", "target"]),
    ("/diagnostics", ["host", "target", "address"]),
]


class CommandInjectionCheck(AuditCheck):
    check_id = "MTS-2-6-4"
    title = "Command Injection"
    description = (
        "Test for OS command injection vulnerabilities in the web management interface, "
        "focusing on network diagnostic forms (ping, traceroute, DNS lookup). Uses Playwright "
        "to submit forms through the real browser. Detects command execution via output "
        "indicators (uid=, gid=, root) and the presence of a custom echo marker."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.6.4"]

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
            description="ExplorationReport from TOOL-PORTAL-EXPLORER; enables agent-based command injection testing.",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        portal_url: str = inputs["portal_url"]
        agent_report = _resolve_exploration_report(inputs["exploration_report"], portal_url, None, None, outcome)
        if agent_report is None:
            outcome.result = CheckResult.MANUAL
            self._add_remediation(outcome)
            return outcome
        return _run_agent_test(agent_report, "cmdi", portal_url, outcome, self._add_remediation)

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Sanitise and validate all user input before use in shell commands",
            "Use a whitelist approach for diagnostic tool inputs (IP addresses only)",
            "Run diagnostic tools with the minimum required OS privileges",
            "Avoid passing user input directly to shell — use exec arrays instead of strings",
            "Implement WAF rules to block OS command injection patterns",
        ]:
            outcome.add_remediation(rem)
