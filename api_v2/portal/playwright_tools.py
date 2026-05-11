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
import subprocess
import threading
from typing import Any

from portal.models import UIAction

logger = logging.getLogger(__name__)

_SKIP_INPUT_TYPES = frozenset(
    {
        "password",
        "submit",
        "button",
        "hidden",
        "file",
        "image",
        "reset",
        "checkbox",
        "color",
    }
)

_TAB_SELECTORS = (
    # ARIA / Bootstrap tab patterns
    '[role="tab"]',
    '[data-toggle="tab"]',
    '[data-toggle="collapse"]',
    '[data-bs-toggle="tab"]',
    '[data-bs-toggle="collapse"]',
    '[data-toggle="dropdown"]',
    '[data-bs-toggle="dropdown"]',
    # Generic tab/nav class patterns
    ".tab",
    ".tab-link",
    ".nav-link",
    ".accordion-header",
    ".accordion-button",
    # Sidebar and menu link patterns (covers most router admin UI conventions)
    ".sidebar-item > a",
    ".menu-link",
    ".menu-item > a",
    ".nav-item > a",
    "nav li > a",
    "#nav li > a",
    "#menu li > a",
    "#sidebar li > a",
    ".sidebar li > a",
    ".sidebar-nav li > a",
    ".side-nav li > a",
    ".left-nav li > a",
    ".left-menu li > a",
    "ul.menu > li > a",
    "ul.nav > li > a",
    # Dropdown triggers
    ".dropdown-toggle",
    "li.dropdown > a",
    "li.has-dropdown > a",
    # onclick-driven nav links common in older router firmware
    'a[onclick]:not([href^="javascript:void"])',
)

_DROPDOWN_ITEM_SELECTORS = (
    ".dropdown-menu a",
    ".sub-menu a",
    ".submenu a",
    "ul.dropdown a",
    "li.open > ul a",
    "li.show > ul a",
    "li.active > ul > li a",
)

_SUBMIT_SELECTOR = (
    'input[type="submit"], button[type="submit"], '
    "button:not([type]):not([aria-haspopup]):not([data-toggle])"
)

# ── BFS portal discovery constants ────────────────────────────────────────────

_NON_URL_KEYWORDS = frozenset(
    {
        "true",
        "false",
        "null",
        "undefined",
        "none",
        "void",
        "nan",
        "infinity",
    }
)

# Broader than _TAB_SELECTORS — used by the BFS hover pass, not the LLM snapshot.
_NAV_HOVER_SELECTORS = (
    "nav li",
    "nav > ul > li",
    ".nav-item",
    ".menu-item",
    ".navbar-item",
    "[data-toggle='dropdown']",
    "[aria-haspopup='true']",
    "[aria-haspopup='menu']",
    ".dropdown > a",
    ".dropdown-toggle",
    "li[onmouseover]",
    "a[onmouseover]",
)

_BFS_JS_CLICK_SELECTORS = (
    'a[href="javascript:void(0)"]',
    'a[href^="javascript:"]',
    'a[href="#"]',
    "a:not([href])",
    'button:not([type="submit"]):not([type="reset"])',
    '[role="button"]:not([type="submit"])',
    "[onclick]:not(input):not(form)",
)

_DANGER_KEYWORDS = frozenset(
    {
        "apply",
        "save",
        "submit",
        "confirm",
        "ok",
        "reset",
        "reboot",
        "restart",
        "relaunch",
        "restore",
        "factory",
        "default",
        "delete",
        "remove",
        "erase",
        "format",
        "clear",
        "flush",
        "update",
        "upgrade",
        "flash",
        "install",
        "logout",
        "log out",
        "sign out",
        "disconnect",
        "enable",
        "disable",
        "boot",
        "shutdown",
        "poweroff",
        "power off",
    }
)

_DANGER_CLASSES = frozenset(
    {
        "btn-danger",
        "btn-warning",
        "text-danger",
        "text-warning",
        "is-danger",
        "is-warning",
        "danger",
        "warning",
    }
)

# URL path substrings that indicate a destructive or session-ending action.
# Checked against the lowercase path component of any URL before navigation.
_DANGER_URL_FRAGMENTS = frozenset(
    {
        "logout",
        "logoff",
        "log-out",
        "log_out",
        "signout",
        "sign-out",
        "sign_out",
        "reboot",
        "restart",
        "relaunch",
        "shutdown",
        "poweroff",
        "power-off",
        "power_off",
        "factory_reset",
        "factory-reset",
        "factoryreset",
    }
)

_MAX_HOVER_TARGETS = 25
_MAX_JS_CLICK_TARGETS = 40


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
        if not _is_safe_url(url):
            logger.warning("PlaywrightSession.navigate: blocked dangerous URL %s", url)
            return {
                "ok": False,
                "blocked": True,
                "error": f"Refused: URL matches a danger pattern — {url}",
            }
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
            if not _is_safe_element_to_click(el):
                label = (el.text_content() or selector).strip()[:50]
                logger.warning(
                    "PlaywrightSession.click: blocked dangerous element %r", label
                )
                return {
                    "ok": False,
                    "blocked": True,
                    "error": f"Refused: element matches a danger pattern — {label!r}",
                }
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
            self.page.wait_for_timeout(600)
            return {"ok": True, "snapshot": self.get_snapshot()}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def select_option(self, selector: str, value: str) -> dict:
        """Select an option in a <select> element or activate a radio button by value."""
        try:
            el = self.page.query_selector(selector)
            if el is None:
                return {"ok": False, "error": f"Element not found: {selector!r}"}
            tag = el.evaluate("el => el.tagName.toLowerCase()")
            if tag == "select":
                self.page.select_option(selector, value=value)
                return {"ok": True}
            # Radio group — find the button with the matching value and click it.
            radio_sel = f'{selector}[value="{value}"]'
            radio = self.page.query_selector(radio_sel)
            if radio is None:
                return {
                    "ok": False,
                    "error": f"No radio with value {value!r} for {selector!r}",
                }
            radio.click(timeout=3_000)
            return {"ok": True}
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
                inp = self.page.query_selector(
                    'input[type="text"], input[type="number"]'
                )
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
            all_inputs = self._collect_inputs()
            cap = 50
            truncated = len(all_inputs) > cap
            result = {
                "url": self.page.url,
                "title": self._safe_title(),
                "inputs": all_inputs[:cap],
                "tabs": self._collect_tabs()[:30],
                "links": self._collect_links()[:20],
                "dropdown_items": self._collect_dropdown_items()[:20],
            }
            if truncated:
                result["inputs_truncated"] = True
                result["total_inputs"] = len(all_inputs)
            return result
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
        for el in self.page.query_selector_all(
            "input, textarea, select, [contenteditable='true']"
        ):
            try:
                tag = el.evaluate("el => el.tagName.toLowerCase()") or "input"
                if tag == "input":
                    ftype = (el.get_attribute("type") or "text").lower()
                elif tag == "select":
                    ftype = "select"
                elif tag == "textarea":
                    ftype = "textarea"
                else:
                    ftype = "text"  # contenteditable

                if ftype in _SKIP_INPUT_TYPES or not el.is_visible():
                    continue

                name = el.get_attribute("name") or ""
                fid = el.get_attribute("id") or ""

                # Radio: group all same-name buttons into one entry with all options.
                if ftype == "radio":
                    group_sel = f'[name="{name}"]' if name else ""
                    if not group_sel or group_sel in seen:
                        continue
                    seen.add(group_sel)
                    options, current_value = [], ""
                    for r in self.page.query_selector_all(
                        f'input[type="radio"][name="{name}"]'
                    ):
                        try:
                            val = r.get_attribute("value") or ""
                            lbl = self._find_label(r.get_attribute("id") or "", r)
                            options.append({"value": val, "label": lbl or val})
                            if r.is_checked():
                                current_value = val
                        except Exception:
                            pass
                    inputs.append(
                        {
                            "name": name,
                            "id": fid,
                            "type": "radio",
                            "label": self._find_label(fid, el),
                            "placeholder": "",
                            "selector": group_sel,
                            "current_value": current_value,
                            "options": options,
                        }
                    )
                    continue

                selector = self._build_selector(el, name, fid, ftype)
                if not selector or selector in seen:
                    continue
                seen.add(selector)

                val, options = "", []
                try:
                    if ftype == "select":
                        val = (el.input_value() or "")[:80]
                        for opt in el.query_selector_all("option"):
                            try:
                                ov = (
                                    opt.get_attribute("value")
                                    or (opt.text_content() or "").strip()
                                )
                                ol = (opt.text_content() or "").strip()
                                options.append({"value": ov, "label": ol})
                            except Exception:
                                pass
                    elif tag == "div" or el.get_attribute("contenteditable"):
                        val = (el.text_content() or "")[:80]
                    elif ftype not in ("file", "checkbox"):
                        val = (el.input_value() or "")[:80]
                except Exception:
                    pass

                entry: dict = {
                    "name": name,
                    "id": fid,
                    "type": ftype,
                    "label": self._find_label(fid, el),
                    "placeholder": (el.get_attribute("placeholder") or "")[:60],
                    "selector": selector,
                    "current_value": val,
                }
                if options:
                    entry["options"] = options
                inputs.append(entry)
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
                    css = self._build_selector(el, name, fid, "")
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
                links.append(
                    {"href": href, "text": (el.text_content() or "").strip()[:50]}
                )
            except Exception:
                pass
        return links

    def _collect_dropdown_items(self) -> list[dict]:
        """Collect links from dropdown menus currently visible after a hover."""
        items: list[dict] = []
        seen: set[str] = set()
        for sel in _DROPDOWN_ITEM_SELECTORS:
            for el in self.page.query_selector_all(sel):
                try:
                    if not el.is_visible():
                        continue
                    href = el.get_attribute("href") or ""
                    text = (el.text_content() or "").strip()[:60]
                    key = href or text
                    if not text or key in seen:
                        continue
                    seen.add(key)
                    items.append({"href": href, "text": text})
                except Exception:
                    pass
        return items

    def _build_selector(self, el, name: str, fid: str, ftype: str) -> str:
        if name:
            return f'[name="{name}"]'
        if fid:
            return f"#{fid}"
        # No name or id — compute a positional :nth-match() selector so each
        # anonymous input gets a unique, replayable CSS selector.
        try:
            tag = el.evaluate("el => el.tagName.toLowerCase()")
            if tag == "input":
                q = f'input[type="{ftype}"]'
            elif tag in ("textarea", "select"):
                q = tag
            else:
                q = "[contenteditable='true']"
            idx = el.evaluate(
                f"(el) => Array.from(document.querySelectorAll({json.dumps(q)})).indexOf(el)"
            )
            if idx >= 0:
                return f"{q}:nth-match({idx + 1})"
        except Exception:
            pass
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
        # DOM-walk fallbacks for firmware UIs that don't use for= attributes.
        try:
            text = el.evaluate("""
                (el) => {
                    // 1. Nearest <label> ancestor (no for= needed)
                    const lbl = el.closest('label');
                    if (lbl) {
                        const t = lbl.textContent.trim();
                        if (t) return t;
                    }
                    // 2. Previous sibling element with visible text
                    let sib = el.previousElementSibling;
                    if (sib) {
                        const t = sib.textContent.trim();
                        if (t) return t;
                    }
                    // 3. First <td> of the enclosing <tr> (table-layout portals)
                    const tr = el.closest('tr');
                    if (tr && tr.cells && tr.cells.length > 0) {
                        const t = tr.cells[0].textContent.trim();
                        if (t) return t;
                    }
                    return '';
                }
            """)
            if text:
                return text[:80]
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
            elif action.type == "select" and action.selector and action.value:
                r = self.select_option(action.selector, action.value)
            elif action.type == "wait":
                self.page.wait_for_timeout(500)
                r = {"ok": True}
            else:
                r = {"ok": False, "error": f"Unknown action: {action.type}"}
            results.append({"action": action.type, "ok": r.get("ok", False)})
            if not r.get("ok", True):
                return {
                    "ok": False,
                    "failed_at": action.type,
                    "error": r.get("error"),
                    "results": results,
                }
        return {"ok": True, "url": self.page.url, "results": results}

    # ── Internal ───────────────────────────────────────────────────────────────

    def _settle(self) -> None:
        try:
            self.page.wait_for_load_state("networkidle", timeout=8_000)
        except Exception:
            try:
                self.page.wait_for_load_state("domcontentloaded", timeout=3_000)
            except Exception:
                pass
        self.page.wait_for_timeout(500)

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
            elif name == "select_option":
                return self.select_option(input_["selector"], input_["value"])
            elif name == "replay_click_path":
                return self.replay_click_path(input_["click_path"])
            else:
                return {"ok": False, "error": f"Unknown tool: {name}"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


# ── Attacker-side out-of-band tools ───────────────────────────────────────────


class AttackerTools:
    """
    Host-side tools for out-of-band payload verification.

    Exposes IP discovery, an ICMP listener (tcpdump) for ping-based cmdi
    confirmation, and a TCP listener (netcat) for reverse-shell verification.

    Note: start_listener(mode='icmp') requires tcpdump with CAP_NET_RAW or
    root privileges.
    """

    def __init__(self, dut_ip: str) -> None:
        import socket

        try:
            self._dut_ip = socket.gethostbyname(dut_ip)
        except Exception:
            self._dut_ip = dut_ip
        self._listeners: dict[str, dict] = {}
        self._next_id = 1

    def get_attacker_ip(self) -> dict:
        """Return the local IP on the interface facing the DUT."""
        import socket

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((self._dut_ip, 80))
                ip = s.getsockname()[0]
            return {"ok": True, "attacker_ip": ip, "dut_ip": self._dut_ip}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def start_listener(self, mode: str, port: int = 4444) -> dict:
        """Start tcpdump (mode='icmp') or netcat (mode='tcp') in the background."""
        import shutil

        lid = str(self._next_id)
        self._next_id += 1
        lines: list[str] = []

        if mode == "icmp":
            tcpdump = shutil.which("tcpdump")
            if not tcpdump:
                return {
                    "ok": False,
                    "error": "tcpdump not found — install it or grant CAP_NET_RAW",
                }
            cmd = [
                tcpdump,
                "-n",
                "-l",
                "-i",
                "any",
                f"icmp and src host {self._dut_ip}",
            ]
        elif mode == "tcp":
            nc = shutil.which("nc") or shutil.which("ncat") or shutil.which("netcat")
            if not nc:
                return {"ok": False, "error": "nc/ncat/netcat not found"}
            cmd = [nc, "-lvnp", str(port)]
        else:
            return {
                "ok": False,
                "error": f"unknown mode {mode!r} — use 'icmp' or 'tcp'",
            }

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
        except PermissionError:
            return {
                "ok": False,
                "error": f"permission denied running {cmd[0]} — try sudo or grant CAP_NET_RAW",
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

        def _reader() -> None:
            for line in proc.stdout:
                lines.append(line.rstrip())

        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        self._listeners[lid] = {"proc": proc, "lines": lines, "thread": t}
        result: dict = {
            "ok": True,
            "listener_id": lid,
            "mode": mode,
            "cmd": " ".join(cmd),
        }
        if mode == "tcp":
            result["port"] = port
        return result

    def check_listener(self, listener_id: str) -> dict:
        """Poll a listener for captured output."""
        entry = self._listeners.get(listener_id)
        if entry is None:
            return {"ok": False, "error": f"no listener with id {listener_id!r}"}
        lines = entry["lines"]
        return {
            "ok": True,
            "running": entry["proc"].poll() is None,
            "line_count": len(lines),
            "output": lines[-30:],
            "captured": len(lines) > 0,
        }

    def stop_listener(self, listener_id: str) -> dict:
        """Stop a listener and return all captured output."""
        entry = self._listeners.pop(listener_id, None)
        if entry is None:
            return {"ok": False, "error": f"no listener with id {listener_id!r}"}
        proc = entry["proc"]
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            pass
        entry["thread"].join(timeout=1)
        lines = entry["lines"]
        return {
            "ok": True,
            "output": lines,
            "line_count": len(lines),
            "captured": len(lines) > 0,
        }

    def run_curl(
        self,
        url: str,
        method: str = "GET",
        headers: dict | None = None,
        data: str | None = None,
        cookies: dict | None = None,
        timeout: int = 15,
    ) -> dict:
        """Send an arbitrary HTTP request via curl, bypassing the browser.

        Useful for encoded payloads that Playwright normalises before submission,
        header injection, and direct endpoint access with session cookies.
        """
        import shutil

        curl = shutil.which("curl")
        if not curl:
            return {"ok": False, "error": "curl not found on PATH"}

        cmd = [
            curl,
            "-sk",
            "-X",
            method.upper(),
            "--max-time",
            str(timeout),
            "-D",
            "-",
        ]

        if headers:
            for k, v in headers.items():
                cmd += ["-H", f"{k}: {v}"]

        if cookies:
            cmd += ["-b", "; ".join(f"{k}={v}" for k, v in cookies.items())]

        if data is not None:
            cmd += ["--data-raw", data]
            if headers is None or not any(
                k.lower() == "content-type" for k in (headers or {})
            ):
                cmd += ["-H", "Content-Type: application/x-www-form-urlencoded"]

        cmd.append(url)

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 5,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"curl timed out after {timeout}s"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

        raw = proc.stdout
        # Split HTTP header block from body (handles redirects by taking the last block).
        parts = raw.split("\r\n\r\n")
        header_block = parts[-2] if len(parts) >= 2 else ""
        body = parts[-1][:4000] if parts else raw[:4000]

        status_code = None
        for line in header_block.splitlines():
            if line.startswith("HTTP/"):
                try:
                    status_code = int(line.split()[1])
                except Exception:
                    pass

        return {
            "ok": True,
            "status_code": status_code,
            "response_headers": header_block,
            "body": body,
            "body_length": len(raw),
            "stderr": proc.stderr[:500] if proc.stderr else "",
        }

    def cleanup(self) -> None:
        for entry in self._listeners.values():
            try:
                entry["proc"].terminate()
            except Exception:
                pass
        self._listeners.clear()


# ── BFS portal discovery functions ────────────────────────────────────────────


def _is_crawlable_href(href: str) -> bool:
    """
    Return True only if href looks like a real navigable path.

    Rejects javascript:/mailto:/tel:/data: schemes, purely numeric values
    (tab indices), known non-URL keywords, and all-uppercase-alpha first path
    segments (option/mode values used by many router UIs, e.g. "ALWAYS",
    "/WPA/WPA2-Personal"). Segments containing digits are kept ("HNAP1").
    """
    h = href.strip()
    if not h:
        return False
    if h.startswith(("javascript:", "mailto:", "tel:", "data:")):
        return False
    h_stripped = h.lstrip("/")
    if h_stripped.isdigit():
        return False
    if h.lower() in _NON_URL_KEYWORDS:
        return False
    first_seg = h_stripped.split("/")[0]
    if first_seg and first_seg.isalpha() and first_seg.isupper():
        return False
    return True


def _is_safe_url(url: str) -> bool:
    """Return False if the URL path contains a fragment that indicates a destructive action."""
    try:
        from urllib.parse import urlparse

        path = urlparse(url).path.lower()
        return not any(kw in path for kw in _DANGER_URL_FRAGMENTS)
    except Exception:
        return True


def _is_safe_to_click(el) -> bool:
    """
    Return False if el looks like a destructive action button rather than a
    navigation element. Three checks:
      1. Label contains a danger keyword.
      2. Element is an <a> tag — anchor links are navigation even when inside a form.
         Non-anchor elements (buttons, inputs) inside a form are action triggers and
         are blocked, because the original heuristic assumed only action buttons live
         in forms. Many router UIs embed their sidebar <a> links inside a wrapping
         <form>, so blanket form-child exclusion misses those navigation links.
      3. Element carries a CSS class associated with destructive actions.
    """
    try:
        label = (
            (el.text_content() or "") + " " + (el.get_attribute("aria-label") or "")
        ).lower()
        if any(kw in label for kw in _DANGER_KEYWORDS):
            return False
        tag = el.evaluate("el => el.tagName.toLowerCase()")
        if tag != "a" and el.evaluate("el => !!el.closest('form')"):
            return False
        classes = set((el.get_attribute("class") or "").split())
        if classes & _DANGER_CLASSES:
            return False
    except Exception:
        pass
    return True


def _is_safe_element_to_click(el) -> bool:
    """
    Guard for LLM-driven clicks. Differs from _is_safe_to_click in two ways:
      - Does NOT exclude form children (the LLM legitimately clicks tabs/dropdowns inside forms).
      - Also checks the element's href against _DANGER_URL_FRAGMENTS.
    """
    try:
        label = (
            (el.text_content() or "") + " " + (el.get_attribute("aria-label") or "")
        ).lower()
        if any(kw in label for kw in _DANGER_KEYWORDS):
            return False
        href = (el.get_attribute("href") or "").strip()
        if href and not _is_safe_url(href):
            return False
        classes = set((el.get_attribute("class") or "").split())
        if classes & _DANGER_CLASSES:
            return False
    except Exception:
        pass
    return True


def discover_portal_urls(
    page,
    start_url: str,
    netloc: str,
    max_pages: int = 60,
    bfs_logger=None,
) -> list[str]:
    """
    Deterministic BFS over the authenticated portal.

    Three passes per page:
      1. Standard <a href> same-host links (filtered by _is_crawlable_href).
      2. Hover-revealed links (nav/dropdown triggers from _NAV_HOVER_SELECTORS).
      3. JS-click navigation (javascript:void / href="#" / bare buttons).

    bfs_logger: optional logger to use for BFS progress messages. Defaults to
    this module's logger, but callers should pass their own so BFS output
    appears under the caller's logger name in the log config.

    Returns an ordered list of discovered page URLs starting with start_url.
    The page object is left at an arbitrary URL after this call; the caller
    should navigate back to start_url if needed.
    """
    _log = bfs_logger or logger

    queue: list[str] = [start_url]
    visited: set[str] = {start_url}
    ordered: list[str] = [start_url]

    while queue and len(visited) < max_pages:
        url = queue.pop(0)

        _log.info("BFS [%d/%d] visiting: %s", len(ordered), max_pages, url)

        try:
            page.goto(url, timeout=10_000, wait_until="domcontentloaded")
            try:
                page.wait_for_load_state("networkidle", timeout=5_000)
            except Exception:
                pass
        except Exception:
            _log.info("BFS: failed to load %s — skipping", url)
            continue

        for new_url in _bfs_collect_href_links(page, url, netloc, visited):
            visited.add(new_url)
            ordered.append(new_url)
            queue.append(new_url)
            _log.info("BFS: found (href)     %s", new_url)

        for new_url in _bfs_collect_hover_urls(page, url, netloc, visited):
            visited.add(new_url)
            ordered.append(new_url)
            queue.append(new_url)
            _log.info("BFS: found (hover)    %s", new_url)

        for new_url in _bfs_collect_js_click_urls(page, url, netloc, visited):
            visited.add(new_url)
            ordered.append(new_url)
            queue.append(new_url)
            _log.info("BFS: found (js-click) %s", new_url)

    _log.info(
        "discover_portal_urls: BFS complete — %d page(s) discovered from %s",
        len(ordered),
        start_url,
    )
    return ordered


def _bfs_collect_href_links(
    page, page_url: str, netloc: str, visited: set
) -> list[str]:
    from urllib.parse import urljoin, urlparse

    found: list[str] = []
    seen: set[str] = set()
    for a in page.query_selector_all("a[href]"):
        try:
            href = a.get_attribute("href") or ""
            if not _is_crawlable_href(href):
                continue
            abs_href = urljoin(page_url, href).split("#")[0]
            if not _is_safe_url(abs_href):
                logger.debug("BFS: skipping dangerous href %s", abs_href)
                continue
            p = urlparse(abs_href)
            if (
                p.scheme in ("http", "https")
                and p.netloc == netloc
                and abs_href not in visited
                and abs_href not in seen
            ):
                found.append(abs_href)
                seen.add(abs_href)
        except Exception:
            continue
    return found


def _bfs_collect_hover_urls(
    page, page_url: str, netloc: str, visited: set
) -> list[str]:
    """Hover each nav trigger and collect hrefs revealed that weren't previously visible."""
    from urllib.parse import urljoin, urlparse

    new_urls: list[str] = []
    seen: set[str] = set()

    initially_visible: set[str] = set()
    for a in page.query_selector_all("a[href]"):
        try:
            if a.is_visible():
                href = a.get_attribute("href") or ""
                if _is_crawlable_href(href):
                    initially_visible.add(urljoin(page_url, href).split("#")[0])
        except Exception:
            pass

    hover_count = 0
    for selector in _NAV_HOVER_SELECTORS:
        if hover_count >= _MAX_HOVER_TARGETS:
            break
        try:
            elements = page.query_selector_all(selector)
        except Exception:
            continue

        for el in elements:
            if hover_count >= _MAX_HOVER_TARGETS:
                break
            try:
                if not el.is_visible():
                    continue
                el.hover(timeout=1_500)
                page.wait_for_timeout(400)
                hover_count += 1

                for a in page.query_selector_all("a[href]"):
                    try:
                        href = a.get_attribute("href") or ""
                        if not _is_crawlable_href(href):
                            continue
                        abs_href = urljoin(page_url, href).split("#")[0]
                        if not _is_safe_url(abs_href):
                            continue
                        if (
                            abs_href in seen
                            or abs_href in initially_visible
                            or abs_href in visited
                        ):
                            continue
                        p = urlparse(abs_href)
                        if (
                            p.scheme in ("http", "https")
                            and p.netloc == netloc
                            and a.is_visible()
                        ):
                            new_urls.append(abs_href)
                            seen.add(abs_href)
                    except Exception:
                        continue
            except Exception:
                continue

    return new_urls


def _bfs_collect_js_click_urls(
    page, page_url: str, netloc: str, visited: set
) -> list[str]:
    """Click JS-driven nav elements (href="#", javascript:void, bare buttons) and collect URL changes."""
    from urllib.parse import urlparse

    new_urls: list[str] = []
    clicked_labels: set[str] = set()
    click_count = 0

    while click_count < _MAX_JS_CLICK_TARGETS:
        el_to_click = None
        label_to_click = None
        for selector in _BFS_JS_CLICK_SELECTORS:
            try:
                for el in page.query_selector_all(selector):
                    try:
                        if not el.is_visible():
                            continue
                        label = (
                            el.text_content() or el.get_attribute("aria-label") or ""
                        ).strip()[:50]
                        if label in clicked_labels:
                            continue
                        if not _is_safe_to_click(el):
                            continue
                        el_to_click = el
                        label_to_click = label
                        break
                    except Exception:
                        continue
            except Exception:
                continue
            if el_to_click:
                break

        if not el_to_click:
            break

        clicked_labels.add(label_to_click)
        pre_url = page.url

        try:
            el_to_click.click(timeout=2_000)
            try:
                page.wait_for_load_state("networkidle", timeout=3_000)
            except Exception:
                page.wait_for_timeout(400)

            click_count += 1
            post_url = page.url.split("#")[0]

            if post_url.rstrip("/") != pre_url.split("#")[0].rstrip("/"):
                p = urlparse(post_url)
                if p.scheme in ("http", "https") and p.netloc == netloc:
                    if post_url not in visited and post_url not in new_urls:
                        new_urls.append(post_url)
                try:
                    page.goto(page_url, timeout=8_000, wait_until="domcontentloaded")
                except Exception:
                    pass
        except Exception:
            try:
                if page.url.split("#")[0].rstrip("/") != page_url.rstrip("/"):
                    page.goto(page_url, timeout=8_000, wait_until="domcontentloaded")
            except Exception:
                pass

    return new_urls


# ── Anthropic tool schema definitions ─────────────────────────────────────────

BASE_TOOLS: list[dict] = [
    {
        "name": "navigate",
        "description": "Navigate to a URL. Returns the new page snapshot with all visible inputs, tabs, and links.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Absolute URL to navigate to"}
            },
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
                "selector": {
                    "type": "string",
                    "description": "CSS selector of the element to click",
                },
                "description": {
                    "type": "string",
                    "description": "Human-readable label for this click (recorded in click_path)",
                },
            },
            "required": ["selector", "description"],
        },
    },
    {
        "name": "hover",
        "description": "Hover over an element to trigger dropdown or tooltip visibility.",
        "input_schema": {
            "type": "object",
            "properties": {
                "selector": {
                    "type": "string",
                    "description": "CSS selector of element to hover",
                }
            },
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
                "selector": {
                    "type": "string",
                    "description": "CSS selector of the input field",
                },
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
                "form_selector": {
                    "type": "string",
                    "description": "CSS selector of the form (default: 'form')",
                },
            },
            "required": [],
        },
    },
    {
        "name": "get_response",
        "description": "Get the current page body and any JavaScript dialog (alert/confirm) that was triggered.",
        "input_schema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "select_option",
        "description": (
            "Choose a value in a <select> dropdown or activate a radio button. "
            "Use the selector from the field map (e.g. [name='mode']) and the exact option value. "
            "Call this instead of fill() for select and radio fields."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "selector": {
                    "type": "string",
                    "description": "CSS selector of the <select> or radio group",
                },
                "value": {
                    "type": "string",
                    "description": "The option value to select",
                },
            },
            "required": ["selector", "value"],
        },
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
                "page_url": {
                    "type": "string",
                    "description": "URL of the page this field belongs to",
                },
                "selector": {
                    "type": "string",
                    "description": "CSS selector ([name='x'] or #id preferred)",
                },
                "name": {"type": "string", "description": "HTML name attribute"},
                "field_id": {"type": "string", "description": "HTML id attribute"},
                "field_type": {
                    "type": "string",
                    "description": "text, number, email, textarea, select, etc.",
                },
                "label": {
                    "type": "string",
                    "description": "Visible label text for this field",
                },
                "context": {
                    "type": "string",
                    "description": "Section or tab this field is in (e.g. 'Wireless > Security tab')",
                },
                "click_path": {
                    "type": "array",
                    "description": "Ordered list of actions from home page to reach this field",
                    "items": {
                        "type": "object",
                        "properties": {
                            "type": {
                                "type": "string",
                                "enum": ["navigate", "click", "hover", "wait"],
                            },
                            "selector": {"type": "string"},
                            "url": {"type": "string"},
                            "description": {"type": "string"},
                        },
                        "required": ["type"],
                    },
                },
                "current_value": {
                    "type": "string",
                    "description": "Pre-filled value if any",
                },
                "form_action": {"type": "string", "description": "Form action URL"},
                "form_id": {
                    "type": "string",
                    "description": (
                        "Short identifier shared by every field in the same HTML form "
                        "(e.g. 'wireless_security'). Assign the same form_id to all fields "
                        "that must be submitted together. Leave empty for standalone fields."
                    ),
                },
                "options": {
                    "type": "array",
                    "description": "Available choices for select or radio fields — copy from the snapshot.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "value": {"type": "string"},
                            "label": {"type": "string"},
                        },
                    },
                },
            },
            "required": [
                "page_url",
                "selector",
                "name",
                "field_type",
                "label",
                "context",
                "click_path",
            ],
        },
    },
    {
        "name": "report_password_change_form",
        "description": (
            "Record the password change form when you identify one. "
            "Call this whenever you reach a page or section whose purpose is to let the user "
            "change, update, or set their password — regardless of how many password fields are "
            "visible. Use the heading, form label, link text, or page context to judge whether "
            "it is a password change form; do not rely on counting fields."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "page_url": {
                    "type": "string",
                    "description": "URL of the page containing the password change form",
                },
                "form_selector": {
                    "type": "string",
                    "description": "CSS selector of the form element, if identifiable (e.g. 'form#change-pw', 'form'). Leave empty if not determinable.",
                },
                "click_path": {
                    "type": "array",
                    "description": "Ordered list of actions from the home page to reach this form",
                    "items": {
                        "type": "object",
                        "properties": {
                            "type": {
                                "type": "string",
                                "enum": ["navigate", "click", "hover", "wait"],
                            },
                            "selector": {"type": "string"},
                            "url": {"type": "string"},
                            "description": {"type": "string"},
                        },
                        "required": ["type"],
                    },
                },
            },
            "required": ["page_url", "click_path"],
        },
    },
    {
        "name": "report_complete",
        "description": "Signal that you have finished exploring the portal. Call when all pages and tabs have been visited.",
        "input_schema": {
            "type": "object",
            "properties": {
                "notes": {
                    "type": "string",
                    "description": "Any observations worth noting",
                }
            },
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
                "field_index": {
                    "type": "integer",
                    "description": "Index of the field tested",
                },
                "payload_used": {
                    "type": "string",
                    "description": "The exact payload string submitted",
                },
                "reasoning": {
                    "type": "string",
                    "description": "Why you chose this payload for this field",
                },
                "response_excerpt": {
                    "type": "string",
                    "description": "Relevant portion of the response",
                },
                "verdict": {"type": "string", "enum": ["FAIL", "PARTIAL", "PASS"]},
                "evidence": {
                    "type": "string",
                    "description": "Specific evidence supporting the verdict",
                },
                "verification_method": {
                    "type": "string",
                    "description": (
                        "How you confirmed or ruled out the vulnerability. "
                        "Be specific: e.g. 'tcpdump captured 4 ICMP packets from 192.168.1.1', "
                        "'reverse shell obtained — ran id, got uid=0(root)', "
                        "'SQL error string mysql_fetch_array in response body', "
                        "'page title changed to VERITY-XSS confirming JS execution', "
                        "'no reflection of probe in response after 3 payloads'."
                    ),
                },
            },
            "required": [
                "field_index",
                "payload_used",
                "reasoning",
                "response_excerpt",
                "verdict",
                "evidence",
                "verification_method",
            ],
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

ATTACKER_TOOLS: list[dict] = [
    {
        "name": "get_attacker_ip",
        "description": (
            "Return the local IP address on the network interface facing the DUT. "
            "Call this once before building any out-of-band payloads (ping, reverse shell)."
        ),
        "input_schema": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "start_listener",
        "description": (
            "Start an out-of-band listener on the attacker machine.\n"
            "mode='icmp': runs tcpdump filtered to ICMP packets from the DUT — start this "
            "before injecting ping payloads to confirm command execution.\n"
            "mode='tcp': runs netcat on the given port — use for reverse shell verification.\n"
            "Returns a listener_id to poll with check_listener and stop with stop_listener.\n"
            "Note: icmp mode requires tcpdump with CAP_NET_RAW or root."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["icmp", "tcp"],
                    "description": "'icmp' for ping verification, 'tcp' for reverse shell",
                },
                "port": {
                    "type": "integer",
                    "description": "TCP port for reverse shell listener (default 4444)",
                },
            },
            "required": ["mode"],
        },
    },
    {
        "name": "check_listener",
        "description": (
            "Poll a running listener for captured output. Call this after submitting a payload "
            "to check whether out-of-band execution was confirmed. Call it 2-3 times to allow "
            "time for the DUT to respond."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "listener_id": {
                    "type": "string",
                    "description": "ID returned by start_listener",
                },
            },
            "required": ["listener_id"],
        },
    },
    {
        "name": "stop_listener",
        "description": "Stop a listener and return all captured output.",
        "input_schema": {
            "type": "object",
            "properties": {
                "listener_id": {
                    "type": "string",
                    "description": "ID returned by start_listener",
                },
            },
            "required": ["listener_id"],
        },
    },
    {
        "name": "run_curl",
        "description": (
            "Send a raw HTTP request via curl, bypassing the browser entirely. "
            "Use this to:\n"
            "• Send URL-encoded or double-encoded payloads the browser would normalise "
            "(e.g. %27 for SQLi, %0a for cmdi newline injection, %3C for XSS)\n"
            "• Inject into HTTP headers (User-Agent, Cookie, Referer, X-Forwarded-For)\n"
            "• POST directly to a form action URL with session cookies, bypassing all "
            "client-side validation (maxlength, pattern, JS guards)\n"
            "• Test endpoints not reachable through the browser UI\n"
            "Set the 'cookies' field using the login_cookies from the ExplorationReport "
            "so the request arrives authenticated. "
            "Returns status code, response headers, and up to 4 KB of the body."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Full URL to request (e.g. the form's action URL)",
                },
                "method": {
                    "type": "string",
                    "enum": [
                        "GET",
                        "POST",
                        "PUT",
                        "DELETE",
                        "HEAD",
                        "OPTIONS",
                        "PATCH",
                    ],
                    "description": "HTTP method (default: GET)",
                },
                "headers": {
                    "type": "object",
                    "description": "Extra request headers as key/value pairs",
                    "additionalProperties": {"type": "string"},
                },
                "data": {
                    "type": "string",
                    "description": (
                        "Raw request body. For form submissions use "
                        "application/x-www-form-urlencoded format "
                        "(e.g. 'username=admin%27--&password=x'). "
                        "Content-Type is set automatically unless overridden in headers."
                    ),
                },
                "cookies": {
                    "type": "object",
                    "description": "Cookies to send as key/value pairs (use login_cookies from the exploration report)",
                    "additionalProperties": {"type": "string"},
                },
            },
            "required": ["url"],
        },
    },
]

# Exploration agent gets read-only tools only — no fill or submit_form so it
# cannot accidentally modify any configuration or trigger a logout.
_EXPLORATION_BASE = [t for t in BASE_TOOLS if t["name"] not in ("fill", "submit_form")]
EXPLORATION_TOOLS = _EXPLORATION_BASE + EXPLORATION_EXTRA_TOOLS
TESTING_TOOLS = BASE_TOOLS + TESTING_EXTRA_TOOLS + ATTACKER_TOOLS
