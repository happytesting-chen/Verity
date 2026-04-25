"""
tools.tool_example3
=================================================================
TOOL-IAM-002  ·  List privileged accounts with MFA status.

Feeds      : IAM-002 (MFAEnrollmentCheck) via output key ``privileged_accounts``
Prerequisites:
  - iam_api_reachable    : IAM API endpoint is reachable on TCP 443
  - credentials_present  : IAM_API_TOKEN environment variable is set
Inter-tool dependencies:
  - TOOL-IAM-001         : password_policy must already be collected
                           (the account query uses the same API session)
"""

from __future__ import annotations

import os
import socket
from typing import Any, Generator

from core.base import AuditTool
from core.models import PrerequisiteSpec


class PrivilegedAccountTool(AuditTool):
    """
    Retrieves all accounts with elevated privileges and their MFA status.

    Declares a dependency on TOOL-IAM-001 so the orchestrator always runs
    the password policy tool first (they share the same API endpoint).

    Context keys consumed
    ---------------------
    iam_host : str   (default: "iam.example.com")

    Output keys produced
    --------------------
    privileged_accounts : list[dict]
        Each dict: {username: str, mfa_enrolled: bool, roles: list[str]}.
    """

    tool_id = "TOOL-IAM-002"
    title = "List privileged accounts with MFA status"
    description = (
        "Queries the IAM API for all accounts assigned elevated roles and "
        "records whether MFA is enrolled for each account."
    )
    category = "IAM"
    output_keys = ["privileged_accounts"]

    # Declares that TOOL-IAM-001 must run first
    depends_on_tool_ids: list[str] = ["TOOL-IAM-001"]

    prerequisite_specs = [
        PrerequisiteSpec(
            name="iam_api_reachable",
            description="IAM API endpoint must be reachable on TCP port 443.",
            required=True,
        ),
        PrerequisiteSpec(
            name="credentials_present",
            description="Environment variable IAM_API_TOKEN must be non-empty.",
            required=True,
        ),
    ]

    # ---- Prerequisite checks -----------------------------------------------

    def prerequisite_checks(
        self, context: dict[str, Any]
    ) -> Generator[tuple[PrerequisiteSpec, bool, str], None, None]:

        host = context.get("iam_host", "iam.example.com")

        try:
            socket.create_connection((host, 443), timeout=3).close()
            yield self.prerequisite_specs[0], True, ""
        except OSError as exc:
            yield self.prerequisite_specs[0], False, f"Cannot reach {host}:443 — {exc}"

        token = os.getenv("IAM_API_TOKEN", context.get("iam_api_token", ""))
        if token:
            yield self.prerequisite_specs[1], True, ""
        else:
            yield self.prerequisite_specs[1], False, (
                "IAM_API_TOKEN env var not set and 'iam_api_token' not in context."
            )

    # ---- Execution ---------------------------------------------------------

    def execute(self, context: dict[str, Any]) -> dict[str, Any]:
        """
        Call the IAM API and return the list of privileged accounts.

        In production replace the stub below with a real HTTP/SDK call.
        """
        # --- STUB: replace with real API call ---
        raw_accounts = [
            {"username": "admin", "roles": ["superadmin"], "mfaEnabled": True},
            {"username": "svc_ops", "roles": ["ops-admin"], "mfaEnabled": False},
            {"username": "auditor", "roles": ["read-only"], "mfaEnabled": True},
        ]
        # ----------------------------------------

        privileged = [
            {
                "username": a["username"],
                "mfa_enrolled": a["mfaEnabled"],
                "roles": a["roles"],
            }
            for a in raw_accounts
            if any(r for r in a["roles"] if "admin" in r or "root" in r)
        ]
        return {"privileged_accounts": privileged}
