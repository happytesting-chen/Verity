"""
tools.portal_exploration_tool
=============================================================
TOOL-PORTAL-EXPLORER  ·  Agentic portal exploration.

Feeds      : firmware checks via output keys ``firmware_upload_url``,
             ``firmware_upload_click_path``; portal vulnerability checks
             via ``exploration_report``

Prerequisites
-------------
portal_url  : non-empty string in context
password    : non-empty string in context
anthropic   : anthropic package installed
playwright  : playwright package installed
"""

from __future__ import annotations

import logging
from typing import Any, Generator

from core.registry.file_registry import FileRegistry
from core.base import AuditTool
from core.models import PrerequisiteSpec

logger = logging.getLogger(__name__)


class _LoggingOutcome:
    """Routes ExplorationAgent step/evidence callbacks to the tool logger."""

    def add_test_step(self, action: str, response: str, verdict: str = "") -> None:
        logger.debug("step [%s] %s — %s", verdict, action, response)

    def add_evidence(self, label: str, value: object, source: str = "") -> None:
        logger.debug("evidence [%s] %s: %s", source, label, value)


_FIRMWARE_KEYWORDS = {
    "firmware",
    "upgrade",
    "update",
    "flash",
    "image",
    "rom",
}


class PortalExplorationTool(AuditTool):
    """
    Logs in to the device admin portal using Playwright, then deploys
    ExplorationAgent (Claude-powered) to map every input field and
    navigation path behind the login.

    Context keys consumed
    ---------------------
    portal_url : str   — base URL of the admin portal
    password   : str   — admin password for authentication
    username   : str   — admin username (optional)

    Output keys produced
    --------------------
    exploration_report          : dict   — serialised ExplorationReport
    firmware_upload_url         : str    — URL of firmware upload page (only when found)
    firmware_upload_click_path  : list   — click path to reach the upload page (only when found)
    """

    tool_id = "TOOL-PORTAL-EXPLORER"
    title = "Agentic portal exploration"
    description = (
        "Logs in to the device admin portal and deploys a Claude-powered "
        "ExplorationAgent to map every input field and navigation path. "
        "Produces an ExplorationReport for portal vulnerability checks and, "
        "when the agent finds a firmware upload page, exposes its URL and "
        "click path for firmware integrity checks."
    )
    category = "Portal"
    output_keys = [
        "exploration_report",
        "firmware_upload_url",
        "firmware_upload_click_path",
        "password_change_url",
        "password_change_click_path",
    ]

    prerequisite_specs = [
        PrerequisiteSpec(
            name="portal_url_present",
            description="context['portal_url'] must be a non-empty string.",
            required=True,
        ),
        PrerequisiteSpec(
            name="password_present",
            description="context['password'] must be present for portal authentication.",
            required=True,
        ),
        PrerequisiteSpec(
            name="anthropic_installed",
            description="anthropic Python package must be installed (pip install anthropic).",
            required=True,
        ),
        PrerequisiteSpec(
            name="playwright_installed",
            description="playwright Python package must be installed (pip install playwright && playwright install chromium).",
            required=True,
        ),
    ]

    def prerequisite_checks(
        self, context: dict[str, Any], file_registry: FileRegistry
    ) -> Generator[tuple[PrerequisiteSpec, bool, str], None, None]:
        if context.get("portal_url", "").strip():
            yield self.prerequisite_specs[0], True, ""
        else:
            yield self.prerequisite_specs[
                0
            ], False, "'portal_url' missing or empty in context"

        if context.get("password", "").strip():
            yield self.prerequisite_specs[1], True, ""
        else:
            yield self.prerequisite_specs[
                1
            ], False, "'password' missing or empty in context"

        try:
            import anthropic  # noqa: F401

            yield self.prerequisite_specs[2], True, ""
        except ImportError:
            yield self.prerequisite_specs[
                2
            ], False, "anthropic not installed — run: pip install anthropic"

        try:
            import playwright  # noqa: F401

            yield self.prerequisite_specs[3], True, ""
        except ImportError:
            yield self.prerequisite_specs[
                3
            ], False, "playwright not installed — run: pip install playwright && playwright install chromium"

    def execute(
        self, context: dict[str, Any], file_registry: FileRegistry
    ) -> dict[str, Any]:
        from portal.agent_explorer import ExplorationAgent

        portal_url: str = context["portal_url"]
        password: str = context["password"]
        username: str | None = context.get("username")

        report = ExplorationAgent().explore(
            portal_url, password, username, outcome=_LoggingOutcome()
        )
        if report is None:
            logger.warning(
                "PortalExplorationTool: login failed for %s — no outputs produced",
                portal_url,
            )
            return {}

        outputs: dict[str, Any] = {"exploration_report": report.to_dict()}

        fw_field = self._find_firmware_upload_field(report)
        if fw_field is not None:
            outputs["firmware_upload_url"] = (
                fw_field.form_action or fw_field.page_url
            ).rstrip("/")
            outputs["firmware_upload_click_path"] = [
                a.to_dict() for a in fw_field.click_path
            ]
            logger.info(
                "PortalExplorationTool: firmware upload field %r found at %s",
                fw_field.label,
                outputs["firmware_upload_url"],
            )
        else:
            logger.info(
                "PortalExplorationTool: no firmware upload field discovered in portal"
            )

        if report.password_change_url:
            outputs["password_change_url"] = report.password_change_url
            outputs["password_change_click_path"] = [
                a.to_dict() for a in report.password_change_click_path
            ]
            logger.info(
                "PortalExplorationTool: password change form found at %s",
                report.password_change_url,
            )
        else:
            logger.info(
                "PortalExplorationTool: no password change form discovered in portal"
            )

        return outputs

    @staticmethod
    def _find_firmware_upload_field(report):
        # Priority: file-type input with firmware keyword in label/context/url
        for f in report.fields:
            if f.field_type == "file":
                text = " ".join(
                    [f.label, f.context, f.page_url, f.form_action, f.name]
                ).lower()
                if any(kw in text for kw in _FIRMWARE_KEYWORDS):
                    return f

        # Fallback: any field whose page or form context strongly suggests firmware upload
        for f in report.fields:
            text = " ".join([f.label, f.context, f.page_url, f.form_action]).lower()
            if any(kw in text for kw in _FIRMWARE_KEYWORDS):
                return f

        return None
