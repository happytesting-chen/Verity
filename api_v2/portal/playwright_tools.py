"""
api_v2/portal/playwright_tools.py
==================================================
PlaywrightSession wraps a live Playwright page and exposes browser operations
as both direct Python methods and as Anthropic tool schemas.

Used by ExplorationAgent (explore) and VulnTestingAgent (test) — each creates
its own PlaywrightSession around its own browser context.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from portal.models import UIAction

logger = logging.getLogger(__name__)

_SKIP_INPUT_TYPES = frozenset({
    "password", "submit", "button", "hidden", "file",
    "image", "reset", "checkbox", "radio", "color",
})

_TAB_SELECTORS = (
    '[role="tab"]',
    '[data-toggle="tab"]', '[data-toggle="collapse"]',
    '[data-bs-toggle="tab"]', '[data-bs-toggle="collapse"]',
    '.tab', '.tab-link', '.nav-link',
    '.accordion-header', '.accordion-button',
    '.sidebar-item > a', '.menu-link',
)

_SUBMIT_SELECTOR = (
    'input[type="submit"], button[type="submit"], '
    'button:not([type]):not([aria-haspopup]):not([data-toggle])'
)


class PlaywrightSession:
    """
    Wraps a Playwright page with a clean tool interface.

    All methods return a dict with at minimum {"ok": bool}. Errors are caught
    and returned as {"ok": False, "error": str} so the agent can handle them
    gracefully rather than crashing the tool-use loop.
    """

    def __init__(self, page, ctx):
        self.page = page
        self.ctx = ctx
        self.visited_urls: list[str] = []
        self.agent_notes: list[str] = []
        self._last_dialog: dict | None = None

        self.page.on("dialog", self._handle_dialog)

    def _handle_dialog(self, dialog) -> None:
        self._last_dialog = {"type": dialog.type, "message": dialog.message}
        try:
            dialog.dismiss()
        except Exception:
            pass

    # ── Core browser operations ────────────────────────────────────────────────

    def navigate(self, url: str) -> dict:
        try:
            self.page.goto(url, timeout=12_000, wait_until="domcontentloaded")
            self._settle()
            if url not in self.visited_urls:
                self.visited_urls.append(url)
            return {"ok": True, "url": self.page.url, "snapshot": self.get_snapshot()}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def click(self, selector: str, description: str = "") -> dict:
        try:
            el = self.page.query_selector(selector)
            if el is None:
                return {"ok": False, "error": f"Element not found: {selector!r}"}
            prev_url = self.page.url
            el.click(timeout=5_000)
            self._settle()
            url_changed = self.page.url != prev_url
            if url_changed and self.page.url not in self.visited_urls:
                self.visited_urls.append(self.page.url)
            return {
                "ok": True,
                "url": self.page.url,
                "url_changed": url_changed,
                "snapshot": self.get_snapshot(),
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def hover(self, selector: str) -> dict:
        try:
            el = self.page.query_selector(selector)
            if el is None:
                return {"ok": False, "error": f"Element not found: {selector!r}"}
            el.hover(timeout=3_000)
            self.page.wait_for_timeout(400)
            return {"ok": True, "snapshot": self.get_snapshot()}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def fill(self, selector: str, value: str) -> dict:
        try:
            el = self.page.query_selector(selector)
            if el is None:
                return {"ok": False, "error": f"Element not found: {selector!r}"}
            el.fill(value, timeout=5_000)
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def submit_form(self, form_selector: str = "form") -> dict:
        try:
            self._last_dialog = None
            form = self.page.query_selector(form_selector)
            submit = form.query_selector(_SUBMIT_SELECTOR) if form else None
            if submit is None:
                submit = self.page.query_selector(_SUBMIT_SELECTOR)
            prev_url = self.page.url
            if submit:
                submit.click(timeout=5_000)
            else:
                inp = self.page.query_selector('input[type="text"], input[type="number"]')
                if inp:
                    inp.press("Enter")
                else:
                    return {"ok": False, "error": "No submit button found"}
            self._settle()
            return {
                "ok": True,
                "url": self.page.url,
                "url_changed": self.page.url != prev_url,
                "dialog": self._last_dialog,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def get_response(self) -> dict:
        try:
            body = self.page.content()
        except Exception:
            body = ""
        return {
            "url": self.page.url,
            "body_excerpt": body[:4000],
            "body_length": len(body),
            "dialog": self._last_dialog,
        }

    # ── Page snapshot ──────────────────────────────────────────────────────────

    def get_snapshot(self) -> dict:
        try:
            return {
                "url": self.page.url,
                "title": self._safe_title(),
                "inputs": self._collect_inputs()[:50],
                "tabs": self._collect_tabs()[:30],
                "links": self._collect_links()[:20],
            }
        except Exception as exc:
            return {"error": str(exc), "url": self.page.url}

    def _safe_title(self) -> str:
        try:
            return self.page.title()
        except Exception:
            return ""

    def _collect_inputs(self) -> list[dict]:
        inputs: list[dict] = []
        seen: set[str] = set()
        for el in self.page.query_selector_all("input, textarea, select"):
            try:
                ftype = (el.get_attribute("type") or "text").lower()
                if ftype in _SKIP_INPUT_TYPES or not el.is_visible():
                    continue
                name = el.get_attribute("name") or ""
                fid = el.get_attribute("id") or ""
                selector = self._build_selector(name, fid, ftype)
                if selector in seen:
                    continue
                seen.add(selector)
                val = ""
                try:
                    if ftype not in ("file", "checkbox", "radio"):
                        val = (el.input_value() or "")[:80]
                except Exception:
                    pass
                inputs.append({
                    "name": name,
                    "id": fid,
                    "type": ftype,
                    "label": self._find_label(fid, el),
                    "placeholder": (el.get_attribute("placeholder") or "")[:60],
                    "selector": selector,
                    "current_value": val,
                })
            except Exception:
                pass
        return inputs

    def _collect_tabs(self) -> list[dict]:
        tabs: list[dict] = []
        seen: set[str] = set()
        for sel in _TAB_SELECTORS:
            for el in self.page.query_selector_all(sel):
                try:
                    if not el.is_visible():
                        continue
                    text = (el.text_content() or "").strip()[:60]
                    name = el.get_attribute("name") or ""
                    fid = el.get_attribute("id") or ""
                    css = self._build_selector(name, fid, "")
                    if not css or css in seen or not text:
                        continue
                    seen.add(css)
                    tabs.append({"text": text, "selector": css})
                except Exception:
                    pass
        return tabs

    def _collect_links(self) -> list[dict]:
        from urllib.parse import urlparse
        try:
            host = urlparse(self.page.url).netloc
        except Exception:
            host = ""
        links: list[dict] = []
        seen: set[str] = set()
        for el in self.page.query_selector_all("a[href]"):
            try:
                if not el.is_visible():
                    continue
                href = el.get_attribute("href") or ""
                if not href or href.startswith(("javascript:", "mailto:", "#", "tel:")):
                    continue
                if href.startswith("http") and host and urlparse(href).netloc != host:
                    continue
                if href in seen:
                    continue
                seen.add(href)
                links.append({"href": href, "text": (el.text_content() or "").strip()[:50]})
            except Exception:
                pass
        return links

    def _build_selector(self, name: str, fid: str, ftype: str) -> str:
        if name:
            return f'[name="{name}"]'
        if fid:
            return f'#{fid}'
        if ftype:
            return f'input[type="{ftype}"]'
        return ""

    def _find_label(self, fid: str, el) -> str:
        if fid:
            try:
                lbl = self.page.query_selector(f'label[for="{fid}"]')
                if lbl:
                    return (lbl.text_content() or "").strip()[:80]
            except Exception:
                pass
        for attr in ("aria-label", "title"):
            try:
                v = (el.get_attribute(attr) or "").strip()[:80]
                if v:
                    return v
            except Exception:
                pass
        return ""

    # ── Click-path replay ──────────────────────────────────────────────────────

    def replay_click_path(self, click_path: list) -> dict:
        """Replay a recorded click path to navigate to a specific field."""
        results = []
        for raw in click_path:
            action = UIAction.from_dict(raw) if isinstance(raw, dict) else raw
            if action.type == "navigate" and action.url:
                r = self.navigate(action.url)
            elif action.type == "click" and action.selector:
                r = self.click(action.selector, action.description)
            elif action.type == "hover" and action.selector:
                r = self.hover(action.selector)
            elif action.type == "wait":
                self.page.wait_for_timeout(500)
                r = {"ok": True}
            else:
                r = {"ok": False, "error": f"Unknown action: {action.type}"}
            results.append({"action": action.type, "ok": r.get("ok", False)})
            if not r.get("ok", True):
                return {"ok": False, "failed_at": action.type, "error": r.get("error"), "results": results}
        return {"ok": True, "url": self.page.url, "results": results}

    # ── Internal ───────────────────────────────────────────────────────────────

    def _settle(self) -> None:
        try:
            self.page.wait_for_load_state("networkidle", timeout=5_000)
        except Exception:
            try:
                self.page.wait_for_load_state("domcontentloaded", timeout=2_000)
            except Exception:
                pass
        self.page.wait_for_timeout(250)

    # ── Anthropic tool dispatch ────────────────────────────────────────────────

    def dispatch(self, name: str, input_: dict) -> dict:
        try:
            if name == "navigate":
                return self.navigate(input_["url"])
            elif name == "click":
                return self.click(input_["selector"], input_.get("description", ""))
            elif name == "hover":
                return self.hover(input_["selector"])
            elif name == "fill":
                return self.fill(input_["selector"], input_["value"])
            elif name == "submit_form":
                return self.submit_form(input_.get("form_selector", "form"))
            elif name == "get_response":
                return self.get_response()
            elif name == "get_snapshot":
                return self.get_snapshot()
            elif name == "replay_click_path":
                return self.replay_click_path(input_["click_path"])
            else:
                return {"ok": False, "error": f"Unknown tool: {name}"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


# ── Anthropic tool schema definitions ─────────────────────────────────────────

BASE_TOOLS: list[dict] = [
    {
        "name": "navigate",
        "description": "Navigate to a URL. Returns the new page snapshot with all visible inputs, tabs, and links.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "Absolute URL to navigate to"}},
            "required": ["url"],
        },
    },
    {
        "name": "click",
        "description": (
            "Click an element by CSS selector. Returns the new page snapshot. "
            "Use for tabs, nav links, accordions, and other navigation elements."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "selector": {"type": "string", "description": "CSS selector of the element to click"},
                "description": {"type": "string", "description": "Human-readable label for this click (recorded in click_path)"},
            },
            "required": ["selector", "description"],
        },
    },
    {
        "name": "hover",
        "description": "Hover over an element to trigger dropdown or tooltip visibility.",
        "input_schema": {
            "type": "object",
            "properties": {"selector": {"type": "string", "description": "CSS selector of element to hover"}},
            "required": ["selector"],
        },
    },
    {
        "name": "get_snapshot",
        "description": "Get the current page state: URL, title, visible input fields, interactive tabs, and navigation links.",
        "input_schema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "fill",
        "description": "Fill a text input field with a value without submitting.",
        "input_schema": {
            "type": "object",
            "properties": {
                "selector": {"type": "string", "description": "CSS selector of the input field"},
                "value": {"type": "string", "description": "Value to fill"},
            },
            "required": ["selector", "value"],
        },
    },
    {
        "name": "submit_form",
        "description": "Click the submit button in a form and wait for the response.",
        "input_schema": {
            "type": "object",
            "properties": {
                "form_selector": {"type": "string", "description": "CSS selector of the form (default: 'form')"},
            },
            "required": [],
        },
    },
    {
        "name": "get_response",
        "description": "Get the current page body and any JavaScript dialog (alert/confirm) that was triggered.",
        "input_schema": {"type": "object", "properties": {}, "required": []},
    },
]

EXPLORATION_EXTRA_TOOLS: list[dict] = [
    {
        "name": "report_field",
        "description": (
            "Record a discovered input field. Call this for every non-password input you find. "
            "Include the complete click_path needed to reach it from the home page."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "page_url": {"type": "string", "description": "URL of the page this field belongs to"},
                "selector": {"type": "string", "description": "CSS selector ([name='x'] or #id preferred)"},
                "name": {"type": "string", "description": "HTML name attribute"},
                "field_id": {"type": "string", "description": "HTML id attribute"},
                "field_type": {"type": "string", "description": "text, number, email, textarea, select, etc."},
                "label": {"type": "string", "description": "Visible label text for this field"},
                "context": {"type": "string", "description": "Section or tab this field is in (e.g. 'Wireless > Security tab')"},
                "click_path": {
                    "type": "array",
                    "description": "Ordered list of actions from home page to reach this field",
                    "items": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "enum": ["navigate", "click", "hover", "wait"]},
                            "selector": {"type": "string"},
                            "url": {"type": "string"},
                            "description": {"type": "string"},
                        },
                        "required": ["type"],
                    },
                },
                "current_value": {"type": "string", "description": "Pre-filled value if any"},
                "form_action": {"type": "string", "description": "Form action URL"},
            },
            "required": ["page_url", "selector", "name", "field_type", "label", "context", "click_path"],
        },
    },
    {
        "name": "report_complete",
        "description": "Signal that you have finished exploring the portal. Call when all pages and tabs have been visited.",
        "input_schema": {
            "type": "object",
            "properties": {"notes": {"type": "string", "description": "Any observations worth noting"}},
            "required": [],
        },
    },
]

TESTING_EXTRA_TOOLS: list[dict] = [
    {
        "name": "replay_click_path",
        "description": (
            "Navigate to a specific field by replaying its recorded click path. "
            "Call this before fill() to ensure you are on the right page with the right tab open."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "field_index": {
                    "type": "integer",
                    "description": "0-based index of the field in the field map",
                },
            },
            "required": ["field_index"],
        },
    },
    {
        "name": "report_finding",
        "description": "Record the result of testing one field with one payload.",
        "input_schema": {
            "type": "object",
            "properties": {
                "field_index": {"type": "integer", "description": "Index of the field tested"},
                "payload_used": {"type": "string", "description": "The exact payload string submitted"},
                "reasoning": {"type": "string", "description": "Why you chose this payload for this field"},
                "response_excerpt": {"type": "string", "description": "Relevant portion of the response"},
                "verdict": {"type": "string", "enum": ["FAIL", "PARTIAL", "PASS"]},
                "evidence": {"type": "string", "description": "Specific evidence supporting the verdict"},
            },
            "required": ["field_index", "payload_used", "reasoning", "response_excerpt", "verdict", "evidence"],
        },
    },
    {
        "name": "report_complete",
        "description": "Signal that vulnerability testing is complete.",
        "input_schema": {
            "type": "object",
            "properties": {"notes": {"type": "string"}},
            "required": [],
        },
    },
]

# Exploration agent gets read-only tools only — no fill or submit_form so it
# cannot accidentally modify any configuration or trigger a logout.
_EXPLORATION_BASE = [t for t in BASE_TOOLS if t["name"] not in ("fill", "submit_form")]
EXPLORATION_TOOLS = _EXPLORATION_BASE + EXPLORATION_EXTRA_TOOLS
TESTING_TOOLS = BASE_TOOLS + TESTING_EXTRA_TOOLS
