"""
api_v2/portal/agent_explorer.py
==================================================
ExplorationAgent — uses Claude + Playwright to exhaustively map every input
field in an admin portal, including those hidden behind JavaScript tabs,
accordions, and dynamic navigation, recording the exact click path needed
to reach each one.

Requires: anthropic (pip install anthropic), playwright (pip install playwright)
"""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger(__name__)

MAX_ITERATIONS = 60


class ExplorationAgent:
    """
    LLM-driven portal spider.

    explore() logs in via the existing PortalAuthenticator, hands the live
    authenticated page to a Claude agent, and returns an ExplorationReport
    containing every discovered field with its replayable click path.
    """

    def __init__(self, model: str = "claude-opus-4-7"):
        self.model = model

    def explore(
        self,
        portal_url: str,
        password: str,
        username: str | None = None,
        outcome=None,
    ):
        """
        Explore the portal and return an ExplorationReport.

        Raises ImportError if anthropic or playwright are not installed.
        Returns None if authentication fails.
        """
        from anthropic import Anthropic
        from playwright.sync_api import sync_playwright
        from urllib.parse import urlparse
        from checks.portal.portal_authenticator import PortalAuthenticator
        from portal.models import DiscoveredField, ExplorationReport, UIAction
        from portal.playwright_tools import PlaywrightSession, EXPLORATION_TOOLS
        from portal.prompts import EXPLORATION_SYSTEM_PROMPT

        # Step 1: deterministic Playwright login — no AI involved.
        # login() opens a browser, submits credentials, captures cookies, then
        # closes the browser. The exploration agent will open its own fresh context.
        auth = PortalAuthenticator()
        login_result = auth.login(portal_url, password, username)

        if not login_result or not login_result.get("success"):
            logger.warning("ExplorationAgent: login failed for %s", portal_url)
            return None

        home_url = login_result["current_url"]
        login_cookies = login_result["cookies"]

        # Step 2: open a fresh browser, inject the session cookies, and navigate
        # to the post-login landing page before handing control to the agent.
        parsed = urlparse(portal_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(ignore_https_errors=True)

        for name, value in login_cookies.items():
            try:
                ctx.add_cookies([{"name": name, "value": value, "url": origin}])
            except Exception:
                pass

        page = ctx.new_page()
        try:
            page.goto(home_url, timeout=15_000, wait_until="domcontentloaded")
            # Allow JS-triggered redirects (meta-refresh, window.location) to settle.
            try:
                page.wait_for_load_state("networkidle", timeout=5_000)
            except Exception:
                pass
        except Exception as exc:
            logger.warning("ExplorationAgent: failed to navigate to home page — %s", exc)
            browser.close()
            pw.stop()
            return None

        home_url = page.url  # Final URL after any post-login redirects
        session = PlaywrightSession(page, ctx)
        session.visited_urls.append(home_url)

        client = Anthropic()
        collected_fields: list[dict] = []
        notes: list[str] = []

        # System prompt uses cache_control so repeated tool-use turns
        # within the same session don't re-process the static instructions.
        system = [
            {
                "type": "text",
                "text": EXPLORATION_SYSTEM_PROMPT,
                "cache_control": {"type": "ephemeral"},
            }
        ]

        messages: list[dict] = [
            {
                "role": "user",
                "content": (
                    f"You are now logged in and at the portal home page: {home_url}\n"
                    "Begin by calling get_snapshot() to see the current page, then explore systematically."
                ),
            }
        ]

        try:
            for iteration in range(MAX_ITERATIONS):
                response = client.messages.create(
                    model=self.model,
                    max_tokens=4096,
                    system=system,
                    tools=EXPLORATION_TOOLS,
                    messages=messages,
                )

                messages.append({"role": "assistant", "content": response.content})

                if response.stop_reason != "tool_use":
                    logger.debug("ExplorationAgent: agent finished after %d iterations", iteration + 1)
                    break

                tool_results: list[dict] = []
                done = False

                for block in response.content:
                    if block.type != "tool_use":
                        continue

                    result = self._dispatch(
                        block.name, block.input, session, collected_fields, notes, outcome=outcome
                    )

                    if block.name == "report_complete":
                        done = True

                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": json.dumps(result),
                    })

                messages.append({"role": "user", "content": tool_results})

                if done:
                    break

        finally:
            browser.close()
            pw.stop()

        fields = [DiscoveredField.from_dict(f) for f in collected_fields]
        logger.info(
            "ExplorationAgent: discovered %d fields across %d pages",
            len(fields), len(session.visited_urls),
        )
        return ExplorationReport(
            home_url=home_url,
            login_cookies=login_cookies,
            fields=fields,
            pages_visited=session.visited_urls,
            notes=notes,
        )

    def _dispatch(
        self,
        name: str,
        input_: dict,
        session,
        collected_fields: list[dict],
        notes: list[str],
        outcome=None,
    ) -> dict:
        if name == "report_field":
            field = {
                "page_url": input_.get("page_url", ""),
                "selector": input_.get("selector", ""),
                "name": input_.get("name", ""),
                "field_id": input_.get("field_id", ""),
                "field_type": input_.get("field_type", "text"),
                "label": input_.get("label", ""),
                "context": input_.get("context", ""),
                "click_path": input_.get("click_path", []),
                "current_value": input_.get("current_value", ""),
                "form_action": input_.get("form_action", ""),
            }
            # Deduplicate: same (page_url, selector) should not be reported twice.
            key = (field["page_url"], field["selector"])
            if not any(
                (f["page_url"], f["selector"]) == key for f in collected_fields
            ):
                collected_fields.append(field)
                logger.debug(
                    "ExplorationAgent: field reported — %r in %r",
                    field["label"], field["context"],
                )
                if outcome is not None:
                    outcome.add_test_step(
                        f"Explore: discovered field {field['label']!r}",
                        f"Context: {field['context']} @ {field['page_url']}",
                        "FOUND",
                    )
            return {"ok": True, "total_fields": len(collected_fields)}

        elif name == "report_complete":
            note = input_.get("notes", "")
            if note:
                notes.append(note)
            if outcome is not None:
                outcome.add_test_step(
                    "Explore: exploration complete",
                    note or "All pages and tabs visited",
                    "DONE",
                )
            return {"ok": True, "message": "Exploration marked complete"}

        else:
            result = session.dispatch(name, input_)
            if outcome is not None:
                if name == "navigate":
                    outcome.add_test_step(
                        f"Navigate to {input_.get('url', '')!r}",
                        f"ok={result.get('ok')}, url={result.get('url', '')}",
                        "OK" if result.get("ok") else "FAIL",
                    )
                elif name == "click":
                    outcome.add_test_step(
                        f"Click: {input_.get('description') or input_.get('selector', '')}",
                        f"ok={result.get('ok')}, url_changed={result.get('url_changed', '')}",
                        "OK" if result.get("ok") else "FAIL",
                    )
            return result
