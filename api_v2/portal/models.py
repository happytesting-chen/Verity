"""
api_v2/portal/models.py
==================================================
Shared data models for the two-agent portal pipeline.

ExplorationAgent   → ExplorationReport (list of DiscoveredField with click_paths)
VulnTestingAgent   → list[VulnFinding]
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass
class UIAction:
    """A single replayable browser action in a click path."""

    type: Literal["navigate", "click", "hover", "select", "wait"]
    selector: str | None = None   # CSS selector (for click/hover)
    url: str | None = None        # target URL (for navigate)
    value: str | None = None      # option value (for select)
    description: str = ""         # human-readable label for logging

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None and v != ""}

    @staticmethod
    def from_dict(d: dict) -> UIAction:
        return UIAction(
            type=d.get("type", "click"),
            selector=d.get("selector"),
            url=d.get("url"),
            value=d.get("value"),
            description=d.get("description", ""),
        )


@dataclass
class DiscoveredField:
    """
    A single input field found during portal exploration.

    click_path is the ordered sequence of UIActions that must be replayed
    from the post-login home page to make this field visible and interactive.
    """

    page_url: str
    selector: str
    name: str
    field_id: str
    field_type: str               # text, number, email, textarea, select, …
    label: str                    # visible label text
    context: str                  # tab / section / page area
    click_path: list[UIAction]
    current_value: str = ""
    form_action: str = ""
    form_id: str = ""
    options: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = {
            "page_url": self.page_url,
            "selector": self.selector,
            "name": self.name,
            "field_id": self.field_id,
            "field_type": self.field_type,
            "label": self.label,
            "context": self.context,
            "click_path": [a.to_dict() for a in self.click_path],
            "current_value": self.current_value,
            "form_action": self.form_action,
            "form_id": self.form_id,
        }
        if self.options:
            d["options"] = self.options
        return d

    @staticmethod
    def from_dict(d: dict) -> DiscoveredField:
        return DiscoveredField(
            page_url=d.get("page_url", ""),
            selector=d.get("selector", ""),
            name=d.get("name", ""),
            field_id=d.get("field_id", ""),
            field_type=d.get("field_type", "text"),
            label=d.get("label", ""),
            context=d.get("context", ""),
            click_path=[UIAction.from_dict(a) for a in d.get("click_path", [])],
            current_value=d.get("current_value", ""),
            form_action=d.get("form_action", ""),
            form_id=d.get("form_id", ""),
            options=d.get("options", []),
        )


@dataclass
class ExplorationReport:
    """Full output of one ExplorationAgent run."""

    home_url: str
    login_cookies: dict[str, str]
    fields: list[DiscoveredField]
    pages_visited: list[str]
    notes: list[str] = field(default_factory=list)
    password_change_url: str = ""
    password_change_form_selector: str = ""
    password_change_click_path: list[UIAction] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = {
            "home_url": self.home_url,
            "login_cookies": self.login_cookies,
            "fields": [f.to_dict() for f in self.fields],
            "pages_visited": self.pages_visited,
            "notes": self.notes,
        }
        if self.password_change_url:
            d["password_change_url"] = self.password_change_url
            d["password_change_form_selector"] = self.password_change_form_selector
            d["password_change_click_path"] = [a.to_dict() for a in self.password_change_click_path]
        return d

    @staticmethod
    def from_dict(d: dict) -> ExplorationReport:
        return ExplorationReport(
            home_url=d.get("home_url", ""),
            login_cookies=d.get("login_cookies", {}),
            fields=[DiscoveredField.from_dict(f) for f in d.get("fields", [])],
            pages_visited=d.get("pages_visited", []),
            notes=d.get("notes", []),
            password_change_url=d.get("password_change_url", ""),
            password_change_form_selector=d.get("password_change_form_selector", ""),
            password_change_click_path=[UIAction.from_dict(a) for a in d.get("password_change_click_path", [])],
        )


@dataclass
class VulnFinding:
    """One vulnerability test result produced by VulnTestingAgent."""

    field: DiscoveredField
    vuln_type: str
    payload_used: str
    reasoning: str
    response_excerpt: str
    verdict: Literal["FAIL", "PARTIAL", "PASS"]
    evidence: str
    verification_method: str = ""
