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
        from urllib.parse import urlparse
        from portal.portal_authenticator import PortalAuthenticator
        from portal.models import DiscoveredField, ExplorationReport, UIAction
        from portal.playwright_tools import (
            PlaywrightSession,
            EXPLORATION_TOOLS,
            discover_portal_urls,
        )
        from portal.prompts import EXPLORATION_SYSTEM_PROMPT

        # Step 1: login and keep the browser open so the full authenticated session
        # (cookies, localStorage, JS memory) is available for both BFS and LLM phases.
        # Using login() + fresh browser + cookie injection loses non-cookie session state
        # and causes sub-page authentication failures on many router portals.
        try:
            import playwright as _pw_check  # noqa: F401

            _playwright_installed = True
        except ImportError:
            _playwright_installed = False

        auth = PortalAuthenticator()
        login_result, pw, browser, ctx, page = auth.login_keep_open(
            portal_url, password, username
        )

        if pw is None:
            if not _playwright_installed:
                logger.warning(
                    "ExplorationAgent: Playwright is not installed — "
                    "run: pip install playwright && playwright install chromium"
                )
            else:
                logger.warning(
                    "ExplorationAgent: login_keep_open returned no session for %s — "
                    "the authenticator could not complete login (see log above)",
                    portal_url,
                )
            return None

        if not login_result or not login_result.get("success"):
            logger.warning("ExplorationAgent: login failed for %s", portal_url)
            browser.close()
            pw.stop()
            return None

        home_url = login_result["current_url"]
        login_cookies = login_result["cookies"]

        # Step 2: deterministic BFS — discover every reachable page URL before
        # handing control to the LLM.  Three passes per page: href links,
        # hover-revealed links, JS-click navigation.  Uses the live authenticated
        # page so all sub-page requests carry the real session state.
        netloc = urlparse(home_url).netloc
        logger.info("ExplorationAgent: starting deterministic BFS from %s", home_url)
        discovered_urls = discover_portal_urls(
            page, home_url, netloc, max_pages=80, bfs_logger=logger
        )
        logger.info(
            "ExplorationAgent: BFS found %d page(s) — returning to home for LLM phase",
            len(discovered_urls),
        )

        # Return to home (best-effort) so the LLM starts from a known state.
        try:
            page.goto(home_url, timeout=12_000, wait_until="domcontentloaded")
            try:
                page.wait_for_load_state("networkidle", timeout=5_000)
            except Exception:
                pass
        except Exception:
            pass

        session = PlaywrightSession(page, ctx)
        if portal_url not in discovered_urls:
            session.visited_urls.append(portal_url)
        session.visited_urls.extend(discovered_urls)

        client = Anthropic()
        collected_fields: list[dict] = []
        notes: list[str] = []
        password_change_form: dict | None = None

        # System prompt cached so repeated tool-use turns don't re-process it.
        system = [
            {
                "type": "text",
                "text": EXPLORATION_SYSTEM_PROMPT,
                "cache_control": {"type": "ephemeral"},
            }
        ]

        page_list_text = "\n".join(
            f"  {i + 1}. {u}" for i, u in enumerate(discovered_urls)
        )
        messages: list[dict] = [
            {
                "role": "user",
                "content": (
                    f"A deterministic pre-crawl has discovered {len(discovered_urls)} page(s) in this portal:\n\n"
                    f"{page_list_text}\n\n"
                    f"You are currently at the home page: {home_url}\n"
                    "Begin by calling get_snapshot() to inspect it, then work through every URL in the list above."
                ),
            }
        ]

        # Allow ~5 agent turns per discovered page, minimum 60.
        max_iterations = max(60, len(discovered_urls) * 5)

        try:
            for iteration in range(max_iterations):
                response = client.messages.create(
                    model=self.model,
                    max_tokens=4096,
                    system=system,
                    tools=EXPLORATION_TOOLS,
                    messages=messages,
                )

                messages.append({"role": "assistant", "content": response.content})

                if response.stop_reason != "tool_use":
                    logger.debug(
                        "ExplorationAgent: agent finished after %d iterations",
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
                        collected_fields,
                        notes,
                        password_change_form=password_change_form,
                        outcome=outcome,
                    )
                    if block.name == "report_password_change_form" and result.get("ok"):
                        password_change_form = block.input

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
            browser.close()
            pw.stop()

        fields = [DiscoveredField.from_dict(f) for f in collected_fields]
        logger.info(
            "ExplorationAgent: discovered %d fields across %d pages\n%s",
            len(fields),
            len(session.visited_urls),
            self._build_portal_tree(session.visited_urls, fields),
        )
        report = ExplorationReport(
            home_url=home_url,
            login_cookies=login_cookies,
            fields=fields,
            pages_visited=session.visited_urls,
            notes=notes,
        )
        if password_change_form:
            report.password_change_url = password_change_form.get("page_url", "")
            report.password_change_form_selector = password_change_form.get(
                "form_selector", ""
            )
            report.password_change_click_path = [
                UIAction.from_dict(a)
                for a in password_change_form.get("click_path", [])
            ]
            logger.info(
                "ExplorationAgent: password change form recorded at %s",
                report.password_change_url,
            )
        return report

    @staticmethod
    def _build_portal_tree(pages_visited: list[str], fields: list) -> str:
        from urllib.parse import urlparse

        fields_by_page: dict[str, list] = {}
        for f in fields:
            fields_by_page.setdefault(f.page_url, []).append(f)

        all_pages = sorted(set(pages_visited), key=lambda u: urlparse(u).path)
        lines: list[str] = []

        for i, page_url in enumerate(all_pages):
            is_last_page = i == len(all_pages) - 1
            page_prefix = "└── " if is_last_page else "├── "
            child_indent = "    " if is_last_page else "│   "

            path = urlparse(page_url).path or "/"
            page_fields = fields_by_page.get(page_url, [])
            count = (
                f"  ({len(page_fields)} field{'s' if len(page_fields) != 1 else ''})"
                if page_fields
                else "  (no fields)"
            )
            lines.append(f"{page_prefix}{path}{count}")

            for j, field in enumerate(page_fields):
                is_last_field = j == len(page_fields) - 1
                field_prefix = child_indent + ("└── " if is_last_field else "├── ")
                label = field.label or field.name or "?"
                lines.append(
                    f"{field_prefix}[{field.field_type}] {label}  ·  {field.context}"
                )

        return "\n".join(lines)

    def _dispatch(
        self,
        name: str,
        input_: dict,
        session,
        collected_fields: list[dict],
        notes: list[str],
        password_change_form: dict | None = None,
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
                "form_id": input_.get("form_id", ""),
                "options": input_.get("options", []),
            }
            # Deduplicate: same (page_url, selector) should not be reported twice.
            key = (field["page_url"], field["selector"])
            if not any((f["page_url"], f["selector"]) == key for f in collected_fields):
                collected_fields.append(field)
                logger.debug(
                    "ExplorationAgent: field reported — %r in %r",
                    field["label"],
                    field["context"],
                )
                if outcome is not None:
                    outcome.add_test_step(
                        f"Explore: discovered field {field['label']!r}",
                        f"Context: {field['context']} @ {field['page_url']}",
                        "FOUND",
                    )
            return {"ok": True, "total_fields": len(collected_fields)}

        elif name == "report_password_change_form":
            url = input_.get("page_url", "")
            already_recorded = password_change_form is not None
            if outcome is not None:
                outcome.add_test_step(
                    f"Explore: password change form {'already recorded' if already_recorded else 'recorded'} at {url!r}",
                    f"form_selector={input_.get('form_selector', '')!r}",
                    "SKIP" if already_recorded else "FOUND",
                )
            if already_recorded:
                return {
                    "ok": True,
                    "message": "Password change form already recorded — ignoring duplicate",
                }
            return {"ok": True, "message": f"Password change form recorded at {url}"}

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
