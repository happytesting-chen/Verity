"""
api_v2/portal/agent_vuln_tester.py
==================================================
VulnTestingAgent — uses Claude + Playwright to test input fields discovered
by ExplorationAgent for a specified vulnerability type.

The agent receives the field map with click paths, reasons about which fields
are relevant, generates tailored payloads, replays the click paths to reach
each field, and reports structured findings.

Requires: anthropic (pip install anthropic), playwright (pip install playwright)
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from urllib.parse import urlparse

_SKILLS_DIR = Path(__file__).parent.parent.parent / "skills"

logger = logging.getLogger(__name__)

MAX_ITERATIONS = 50


class VulnTestingAgent:
    """
    LLM-driven vulnerability tester.

    test() opens a fresh browser session using cookies from the ExplorationReport,
    gives the agent the field map + click paths, and lets Claude decide which
    fields to probe, with what payloads, and how to evaluate the results.
    """

    def __init__(self, model: str = "claude-sonnet-4-6"):
        self.model = model

    def test(
        self,
        report,
        vuln_type: str,
        portal_url: str,
        outcome=None,
    ) -> list:
        """
        Run vulnerability tests against an ExplorationReport.

        Args:
            report:     ExplorationReport from ExplorationAgent.explore().
            vuln_type:  One of "sqli", "cmdi", "xss", "auth_bypass".
            portal_url: Base URL (used to build the origin for cookie injection).

        Returns:
            list[VulnFinding] — one entry per field+payload tested.

        Raises ImportError if anthropic or playwright are not installed.
        """
        from anthropic import Anthropic
        from playwright.sync_api import sync_playwright
        from portal.models import DiscoveredField, VulnFinding
        from portal.playwright_tools import (
            PlaywrightSession,
            AttackerTools,
            TESTING_TOOLS,
        )
        from portal.prompts import build_vuln_test_prompt, format_field_map

        if not report.fields:
            logger.warning(
                "VulnTestingAgent: no fields in ExplorationReport — nothing to test"
            )
            return []

        parsed = urlparse(portal_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(ignore_https_errors=True)

        for name, value in report.login_cookies.items():
            try:
                ctx.add_cookies([{"name": name, "value": value, "url": origin}])
            except Exception:
                pass

        page = ctx.new_page()
        session = PlaywrightSession(page, ctx)
        attacker_tools = AttackerTools(dut_ip=parsed.hostname or parsed.netloc)

        # Navigate to home before testing begins.
        try:
            page.goto(report.home_url, timeout=12_000, wait_until="domcontentloaded")
        except Exception as exc:
            logger.warning("VulnTestingAgent: could not load home page — %s", exc)

        client = Anthropic()
        findings: list[dict] = []
        fields = report.fields

        field_map_text = format_field_map(fields)

        # The field map is the most expensive part to re-process; cache it.
        system_text = build_vuln_test_prompt(vuln_type, fields, field_map_text)
        system: list[dict] = []

        skill_texts: list[str] = []
        if _SKILLS_DIR.is_dir():
            for skill_file in sorted(_SKILLS_DIR.glob("*.md")):
                skill_texts.append(skill_file.read_text())
                logger.debug("VulnTestingAgent: loaded skill %s", skill_file.name)
        if skill_texts:
            system.append(
                {
                    "type": "text",
                    "text": "\n\n---\n\n".join(skill_texts),
                    "cache_control": {"type": "ephemeral"},
                }
            )
        else:
            logger.warning("VulnTestingAgent: no skills found in %s", _SKILLS_DIR)

        system.append(
            {
                "type": "text",
                "text": system_text,
                "cache_control": {"type": "ephemeral"},
            }
        )

        messages: list[dict] = [
            {
                "role": "user",
                "content": (
                    f"Begin {vuln_type} vulnerability testing. "
                    f"You are logged in and at {report.home_url}. "
                    "Review the field map in the system prompt and start testing."
                ),
            }
        ]

        try:
            for iteration in range(MAX_ITERATIONS):
                response = client.messages.create(
                    model=self.model,
                    max_tokens=4096,
                    temperature=0.3,
                    system=system,
                    tools=TESTING_TOOLS,
                    messages=messages,
                )

                messages.append({"role": "assistant", "content": response.content})

                if response.stop_reason != "tool_use":
                    logger.debug(
                        "VulnTestingAgent: agent finished after %d iterations",
                        iteration + 1,
                    )
                    break

                tool_results: list[dict] = []
                done = False

                for block in response.content:
                    if block.type != "tool_use":
                        continue

                    result = self._dispatch(
                        block.name,
                        block.input,
                        session,
                        fields,
                        findings,
                        vuln_type,
                        outcome=outcome,
                        attacker_tools=attacker_tools,
                    )

                    if block.name == "report_complete":
                        done = True

                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": json.dumps(result),
                        }
                    )

                messages.append({"role": "user", "content": tool_results})

                if done:
                    break

        finally:
            attacker_tools.cleanup()
            browser.close()
            pw.stop()

        # Convert raw finding dicts back to VulnFinding objects.
        result_objects: list[VulnFinding] = []
        for raw in findings:
            idx = raw.get("field_index", 0)
            field = fields[idx] if 0 <= idx < len(fields) else fields[0]
            result_objects.append(
                VulnFinding(
                    field=field,
                    vuln_type=raw.get("vuln_type", vuln_type),
                    payload_used=raw.get("payload_used", ""),
                    reasoning=raw.get("reasoning", ""),
                    response_excerpt=raw.get("response_excerpt", ""),
                    verdict=raw.get("verdict", "PASS"),
                    evidence=raw.get("evidence", ""),
                    verification_method=raw.get("verification_method", ""),
                )
            )

        logger.info(
            "VulnTestingAgent (%s): %d finding(s) — %d FAIL, %d PARTIAL, %d PASS",
            vuln_type,
            len(result_objects),
            sum(1 for f in result_objects if f.verdict == "FAIL"),
            sum(1 for f in result_objects if f.verdict == "PARTIAL"),
            sum(1 for f in result_objects if f.verdict == "PASS"),
        )
        return result_objects

    def _dispatch(
        self,
        name: str,
        input_: dict,
        session,
        fields: list,
        findings: list[dict],
        vuln_type: str,
        outcome=None,
        attacker_tools=None,
    ) -> dict:
        if name == "replay_click_path":
            idx = input_.get("field_index", 0)
            if not (0 <= idx < len(fields)):
                return {
                    "ok": False,
                    "error": f"field_index {idx} out of range (0–{len(fields) - 1})",
                }
            field = fields[idx]
            click_path = [a.to_dict() for a in field.click_path]
            result = session.replay_click_path(click_path)
            logger.debug(
                "VulnTestingAgent: replayed click path for field %d (%r) — ok=%s",
                idx,
                field.label,
                result.get("ok"),
            )
            if outcome is not None:
                outcome.add_test_step(
                    f"Navigate to field {idx} ({field.label!r})",
                    f"ok={result.get('ok')}, url={result.get('url', '')}",
                    "OK" if result.get("ok") else "FAIL",
                )
            return result

        elif name == "report_finding":
            finding = {
                "field_index": input_.get("field_index", 0),
                "vuln_type": vuln_type,
                "payload_used": input_.get("payload_used", ""),
                "reasoning": input_.get("reasoning", ""),
                "response_excerpt": input_.get("response_excerpt", "")[:500],
                "verdict": input_.get("verdict", "PASS"),
                "evidence": input_.get("evidence", ""),
                "verification_method": input_.get("verification_method", ""),
            }
            findings.append(finding)
            logger.debug(
                "VulnTestingAgent: finding recorded — field %d, verdict=%s, payload=%r, verification=%r",
                finding["field_index"],
                finding["verdict"],
                finding["payload_used"],
                finding["verification_method"],
            )
            return {"ok": True, "total_findings": len(findings)}

        elif name in (
            "get_attacker_ip",
            "start_listener",
            "check_listener",
            "stop_listener",
            "run_curl",
        ):
            if attacker_tools is None:
                return {"ok": False, "error": "attacker tools not initialised"}
            if name == "get_attacker_ip":
                return attacker_tools.get_attacker_ip()
            elif name == "start_listener":
                return attacker_tools.start_listener(
                    mode=input_.get("mode", "icmp"),
                    port=input_.get("port", 4444),
                )
            elif name == "check_listener":
                return attacker_tools.check_listener(input_["listener_id"])
            elif name == "stop_listener":
                return attacker_tools.stop_listener(input_["listener_id"])
            else:
                result = attacker_tools.run_curl(
                    url=input_["url"],
                    method=input_.get("method", "GET"),
                    headers=input_.get("headers"),
                    data=input_.get("data"),
                    cookies=input_.get("cookies"),
                )
                logger.debug(
                    "VulnTestingAgent: run_curl %s %s — status=%s",
                    input_.get("method", "GET"),
                    input_["url"],
                    result.get("status_code"),
                )
                if outcome is not None:
                    outcome.add_test_step(
                        f"curl {input_.get('method', 'GET')} {input_['url']}",
                        f"status={result.get('status_code')}, ok={result.get('ok')}",
                        "OK" if result.get("ok") else "FAIL",
                    )
                return result

        elif name == "report_complete":
            return {"ok": True, "message": "Testing marked complete"}

        else:
            if name == "fill":
                logger.debug(
                    "VulnTestingAgent: injecting payload — selector=%r, value=%r",
                    input_.get("selector", ""),
                    input_.get("value", ""),
                )
            result = session.dispatch(name, input_)
            if outcome is not None:
                if name == "fill":
                    outcome.add_test_step(
                        f"Inject into {input_.get('selector', '')} with {input_.get('value', '')!r}",
                        f"ok={result.get('ok')}",
                        "OK" if result.get("ok") else "FAIL",
                    )
                elif name == "submit_form":
                    outcome.add_test_step(
                        f"Submit form ({input_.get('form_selector', 'form')})",
                        f"ok={result.get('ok')}, url_changed={result.get('url_changed', '')}, dialog={result.get('dialog')}",
                        "OK" if result.get("ok") else "FAIL",
                    )
            return result
