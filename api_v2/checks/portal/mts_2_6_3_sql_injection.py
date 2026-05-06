"""
checks.portal.mts_2_6_3_sql_injection
==================================================
MTS-2-6-3  ·  SQL Injection

Input  : CONTEXT — portal_url (required), username (optional),
                   password (optional), prior_crawl (optional),
                   exploration_report (optional — ExplorationReport dict from
                   ExplorationAgent; when present the agent pipeline is used
                   instead of the PortalCrawler fallback)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse, quote

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec
from checks.portal._agent_helpers import _resolve_exploration_report, _run_agent_test


SQL_PAYLOADS = [
    ("'", "single-quote"),
    ("''", "double single-quote"),
    ("'--", "comment terminator"),
    ("' OR '1'='1", "always-true OR"),
    ("' OR 1=1--", "always-true numeric"),
    ("' OR 'x'='x", "string always-true"),
    ("admin'--", "login bypass"),
    ("' UNION SELECT NULL--", "UNION probe"),
    ('" OR "1"="1', "double-quote always-true"),
    ("' AND SLEEP(2)--", "MySQL sleep"),
    ("'; SELECT pg_sleep(2)--", "Postgres sleep"),
    ("' AND 1=1 WAITFOR DELAY '0:0:2'--", "MSSQL delay"),
]

SQL_ERROR_INDICATORS = [
    "sql syntax", "mysql_fetch", "sqlite", "unclosed quotation",
    "odbc driver", "ora-", "pg::", "you have an error in your sql",
    "syntax error", "unterminated string", "supplied argument is not",
    "division by zero", "invalid query", "sqlstate",
]


class SQLInjectionCheck(AuditCheck):
    check_id = "MTS-2-6-3"
    title = "SQL Injection"
    description = (
        "Test for SQL injection vulnerabilities in the web management interface. "
        "Tests SQL injection on the login form (error-based, always-true, and time-based blind "
        "payloads) and on authenticated search/filter pages. Detects SQL error disclosure, auth "
        "bypass via SQLi, and JS dialog triggers caused by injected payloads."
    )
    section = "2.6"
    section_label = "Portal / Web Interface"
    category = "Portal"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.6.3"]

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
            description="ExplorationReport from TOOL-PORTAL-EXPLORER; enables agent-based SQL injection testing.",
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
        return _run_agent_test(agent_report, "sqli", portal_url, outcome, self._add_remediation)

    @staticmethod
    def _add_remediation(outcome: CheckOutcome) -> None:
        for rem in [
            "Use parameterised queries or prepared statements for all database calls",
            "Validate and encode all user input before use in SQL context",
            "Suppress detailed SQL error messages from HTTP responses",
            "Implement a WAF rule to block SQL injection patterns",
        ]:
            outcome.add_remediation(rem)

