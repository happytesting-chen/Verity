"""
portal/portal_crawler.py — Playwright-based admin portal crawler

Provides PortalCrawler with:

  crawl_authenticated(login_url, password, username=None)
      Authenticate and crawl the portal in the same browser context.
      Calls PortalAuthenticator.login_keep_open() internally, then hands the
      live authenticated page to _crawl_impl() without opening a second browser.

  crawl(start_url, cookies)
      Explore the authenticated portal by following same-host hyperlinks,
      hover-triggered dropdown menus, and JavaScript-driven navigation elements.
      start_url should be the post-login landing page, not the login page.

  navigate_check(page, url, timeout)
      Navigate an authenticated Playwright page and return body/dialog state.

  fill_form(page, action_url, field_data, navigate_first)
      Fill and submit a form on an authenticated Playwright page.

All methods assume cookies are already injected into the Playwright context
before navigate_check / fill_form are called.
"""

from __future__ import annotations

import logging
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)

MAX_CRAWL_PAGES = 60
MAX_CRAWL_DEPTH = 5

_MAX_HOVER_TARGETS = 12
_MAX_JS_CLICK_TARGETS = 20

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


def _is_crawlable_href(href: str) -> bool:
    """
    Return True only if href looks like a real navigable path.

    Rejects:
      • Empty or whitespace-only strings
      • javascript:, mailto:, tel:, data: schemes
      • Purely numeric values ("1", "2", "/3") — tab indices
      • Known non-URL keywords ("true", "false", "null", …)
      • All-uppercase alphabetic words / first path segments — these are
        option or mode values masquerading as hrefs in many router UIs
        (e.g. "ALWAYS", "NEVER", "/WPA/WPA2-Personal").
        Segments that contain digits are kept: "HNAP1" is a real endpoint.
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


_HOVER_SELECTORS = (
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

_JS_CLICK_SELECTORS = (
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


def _is_safe_to_click(el) -> bool:
    try:
        label = (
            (el.text_content() or "") + " " + (el.get_attribute("aria-label") or "")
        ).lower()
        if any(kw in label for kw in _DANGER_KEYWORDS):
            return False
        if el.evaluate("el => !!el.closest('form')"):
            return False
        classes = set((el.get_attribute("class") or "").split())
        if classes & _DANGER_CLASSES:
            return False
    except Exception:
        pass
    return True


class PortalCrawler:
    """Playwright-based helper for crawling and interacting with device admin portals."""

    def crawl_authenticated(
        self,
        login_url: str,
        password: str,
        username: str | None = None,
    ) -> dict:
        """
        Authenticate and crawl the portal using the same browser context.

        Returns:
            {
                "login":     dict | None,
                "pages":     dict,
                "form_map":  dict,
                "tree_text": str,
            }
        """
        from portal.portal_authenticator import PortalAuthenticator

        _empty: dict = {"pages": {}, "form_map": {}, "tree_text": ""}

        auth = PortalAuthenticator()
        login_result, pw, browser, ctx, page = auth.login_keep_open(
            login_url, password, username
        )

        if pw is None:
            return {"login": login_result, **_empty}

        try:
            if not login_result or not login_result.get("success"):
                return {"login": login_result, **_empty}

            home_url = login_result["current_url"]
            parsed = urlparse(home_url)
            netloc = parsed.netloc
            base_origin = f"{parsed.scheme}://{netloc}"

            crawl = self._crawl_impl(home_url, ctx, page, netloc, base_origin)
            return {"login": login_result, **crawl}
        finally:
            browser.close()
            pw.stop()

    def crawl(self, start_url: str, cookies: dict) -> dict:
        """
        Crawl the authenticated admin portal from start_url.

        Three discovery passes run on each page:
          1. Standard <a href> link following (HTTP/HTTPS same-host URLs).
          2. Hover-menu exploration.
          3. JS-click exploration.

        Returns:
            {
                "pages":     {url: {"forms": [form_dict], "links": [str]}},
                "form_map":  {url: [form_dict]},
                "tree_text": str,
            }
        """
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return {"pages": {}, "form_map": {}, "tree_text": ""}

        parsed_start = urlparse(start_url)
        netloc = parsed_start.netloc
        base_origin = f"{parsed_start.scheme}://{netloc}"

        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(ignore_https_errors=True)

        for name, value in cookies.items():
            try:
                ctx.add_cookies([{"name": name, "value": value, "url": base_origin}])
            except Exception:
                pass

        page = ctx.new_page()
        try:
            result = self._crawl_impl(start_url, ctx, page, netloc, base_origin)
        finally:
            browser.close()
            pw.stop()
        return result

    # ── JS interaction helpers ─────────────────────────────────────────────────

    def _crawl_impl(
        self,
        start_url: str,
        ctx,
        page,
        netloc: str,
        base_origin: str,
    ) -> dict:
        visited: dict[str, dict] = {}
        form_map: dict[str, list] = {}
        queue: list[tuple[str, int]] = [(start_url, 0)]

        logger.debug("[CRAWL] Starting crawl from %s", start_url)

        while queue and len(visited) < MAX_CRAWL_PAGES:
            url, depth = queue.pop(0)
            norm = url.split("#")[0]
            if norm in visited:
                continue

            logger.debug(
                "[CRAWL] Page %d/%d (depth=%d): %s",
                len(visited) + 1,
                MAX_CRAWL_PAGES,
                depth,
                norm,
            )

            try:
                page.goto(norm, timeout=10_000, wait_until="domcontentloaded")
                try:
                    page.wait_for_load_state("networkidle", timeout=5_000)
                except Exception:
                    pass
            except Exception:
                logger.debug("[CRAWL] Failed to load %s — skipping", norm)
                visited[norm] = {"forms": [], "links": []}
                continue

            # ── Pass 1: collect forms and standard href links ──────────────────
            forms = self._collect_forms(page, norm)
            if forms:
                form_map[norm] = forms
                logger.debug("[CRAWL]   Forms: %d form(s) collected", len(forms))

            links: list[str] = []
            if depth < MAX_CRAWL_DEPTH:
                for a in page.query_selector_all("a[href]"):
                    try:
                        href = a.get_attribute("href") or ""
                        if not _is_crawlable_href(href):
                            continue
                        abs_href = urljoin(norm, href).split("#")[0]
                        p = urlparse(abs_href)
                        if (
                            p.scheme in ("http", "https")
                            and p.netloc == netloc
                            and abs_href not in visited
                        ):
                            links.append(abs_href)
                    except Exception:
                        continue

                logger.debug(
                    "[CRAWL]   Pass 1 (href links): %d link(s) found", len(links)
                )

                # ── Pass 2: hover menus ───────────────────────────────────────
                logger.debug("[CRAWL]   Pass 2 (hover menus): scanning %s", norm)
                hover_links = self._collect_hover_links(page, norm, netloc, visited)
                if hover_links:
                    logger.debug(
                        "[CRAWL]   Pass 2: %d new link(s) revealed by hover",
                        len(hover_links),
                    )
                links.extend(hover_links)

                # ── Pass 3: JS-click navigation ───────────────────────────────
                logger.debug("[CRAWL]   Pass 3 (JS clicks): scanning %s", norm)
                js_links, js_forms = self._explore_js_clicks(
                    page, norm, netloc, visited
                )
                if js_links:
                    logger.debug(
                        "[CRAWL]   Pass 3: %d new URL(s) from JS navigation",
                        len(js_links),
                    )
                for js_page_url, js_form_list in js_forms.items():
                    if js_form_list:
                        logger.debug(
                            "[CRAWL]   Pass 3: %d new form(s) revealed at %s",
                            len(js_form_list),
                            js_page_url,
                        )
                        existing = form_map.setdefault(js_page_url, [])
                        seen_actions = {f["action"] for f in existing}
                        for f in js_form_list:
                            if f["action"] not in seen_actions:
                                existing.append(f)
                                seen_actions.add(f["action"])
                links.extend(js_links)

            links = list(dict.fromkeys(links))
            visited[norm] = {"forms": forms, "links": links}

            for link in links:
                if link not in visited:
                    queue.append((link, depth + 1))

        logger.debug(
            "[CRAWL] Complete: %d page(s) visited, %d page(s) with forms",
            len(visited),
            len(form_map),
        )
        tree_text = self._build_tree_text(list(visited.keys()), base_origin)
        return {"pages": visited, "form_map": form_map, "tree_text": tree_text}

    def _collect_hover_links(
        self,
        page,
        page_url: str,
        netloc: str,
        visited: dict,
    ) -> list[str]:
        new_links: list[str] = []
        seen_hrefs: set[str] = set()

        initially_visible: set[str] = set()
        for a in page.query_selector_all("a[href]"):
            try:
                if a.is_visible():
                    href = a.get_attribute("href") or ""
                    if _is_crawlable_href(href):
                        initially_visible.add(urljoin(page_url, href).split("#")[0])
            except Exception:
                pass

        initially_visible_js: set[str] = set()
        for js_sel in _JS_CLICK_SELECTORS:
            try:
                for el in page.query_selector_all(js_sel):
                    try:
                        if el.is_visible():
                            label = (
                                el.text_content()
                                or el.get_attribute("aria-label")
                                or ""
                            ).strip()[:80]
                            if label:
                                initially_visible_js.add(label)
                    except Exception:
                        pass
            except Exception:
                pass

        hover_count = 0
        seen_js_labels: set[str] = set()

        for selector in _HOVER_SELECTORS:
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
                    trigger_text = (el.text_content() or "").strip()
                    logger.debug("[CRAWL]   Hover: '%s' (%s)", trigger_text, selector)
                    el.hover(timeout=1_500)
                    page.wait_for_timeout(400)
                    hover_count += 1

                    newly_visible: list[tuple[str, str]] = []
                    for a in page.query_selector_all("a[href]"):
                        try:
                            href = a.get_attribute("href") or ""
                            if not _is_crawlable_href(href):
                                continue
                            abs_href = urljoin(page_url, href).split("#")[0]
                            if abs_href in seen_hrefs or abs_href in initially_visible:
                                continue
                            p = urlparse(abs_href)
                            if (
                                p.scheme in ("http", "https")
                                and p.netloc == netloc
                                and abs_href not in visited
                                and a.is_visible()
                            ):
                                newly_visible.append((abs_href, href))
                                seen_hrefs.add(abs_href)
                        except Exception:
                            continue

                    newly_visible_js: list[tuple[str, str]] = []
                    for js_sel in _JS_CLICK_SELECTORS:
                        try:
                            for js_el in page.query_selector_all(js_sel):
                                try:
                                    if not js_el.is_visible():
                                        continue
                                    label = (
                                        js_el.text_content()
                                        or js_el.get_attribute("aria-label")
                                        or ""
                                    ).strip()[:80]
                                    if not label:
                                        continue
                                    if (
                                        label in initially_visible_js
                                        or label in seen_js_labels
                                    ):
                                        continue
                                    if not _is_safe_to_click(js_el):
                                        continue
                                    newly_visible_js.append((label, js_sel))
                                    seen_js_labels.add(label)
                                except Exception:
                                    continue
                        except Exception:
                            continue

                    for click_idx, (abs_href, raw_href) in enumerate(newly_visible):
                        new_links.append(abs_href)
                        logger.debug(
                            "[CRAWL]   Hover-click (%d/%d): %s",
                            click_idx + 1,
                            len(newly_visible),
                            abs_href,
                        )
                        try:
                            fresh_trigger = None
                            for candidate in page.query_selector_all(selector):
                                try:
                                    if (
                                        candidate.text_content() or ""
                                    ).strip() == trigger_text and candidate.is_visible():
                                        fresh_trigger = candidate
                                        break
                                except Exception:
                                    continue
                            if fresh_trigger:
                                fresh_trigger.hover(timeout=1_500)
                                page.wait_for_timeout(300)

                            a_el = page.query_selector(f'a[href="{raw_href}"]')
                            if a_el and a_el.is_visible():
                                a_el.click(timeout=2_000)
                                try:
                                    page.wait_for_load_state(
                                        "domcontentloaded", timeout=5_000
                                    )
                                except Exception:
                                    page.wait_for_timeout(500)

                            page.goto(
                                page_url, timeout=8_000, wait_until="domcontentloaded"
                            )
                        except Exception:
                            try:
                                page.goto(
                                    page_url,
                                    timeout=8_000,
                                    wait_until="domcontentloaded",
                                )
                            except Exception:
                                pass

                    for js_label, js_sel in newly_visible_js:
                        logger.debug("[CRAWL]   Hover JS-click: '%s'", js_label)
                        try:
                            fresh_trigger = None
                            for candidate in page.query_selector_all(selector):
                                try:
                                    if (
                                        candidate.text_content() or ""
                                    ).strip() == trigger_text and candidate.is_visible():
                                        fresh_trigger = candidate
                                        break
                                except Exception:
                                    continue
                            if fresh_trigger:
                                fresh_trigger.hover(timeout=1_500)
                                page.wait_for_timeout(300)

                            js_el = None
                            for candidate in page.query_selector_all(js_sel):
                                try:
                                    candidate_label = (
                                        candidate.text_content()
                                        or candidate.get_attribute("aria-label")
                                        or ""
                                    ).strip()[:80]
                                    if (
                                        candidate_label == js_label
                                        and candidate.is_visible()
                                    ):
                                        js_el = candidate
                                        break
                                except Exception:
                                    continue

                            if js_el:
                                pre_url = page.url
                                js_el.click(timeout=2_000)
                                try:
                                    page.wait_for_load_state(
                                        "domcontentloaded", timeout=5_000
                                    )
                                except Exception:
                                    page.wait_for_timeout(500)

                                post_url = page.url.split("#")[0]
                                if post_url.rstrip("/") != pre_url.split("#")[0].rstrip(
                                    "/"
                                ):
                                    p = urlparse(post_url)
                                    if (
                                        p.scheme in ("http", "https")
                                        and p.netloc == netloc
                                        and post_url not in visited
                                        and post_url not in seen_hrefs
                                    ):
                                        logger.debug(
                                            "[CRAWL]   Hover JS-click navigated to %s",
                                            post_url,
                                        )
                                        new_links.append(post_url)
                                        seen_hrefs.add(post_url)

                            page.goto(
                                page_url, timeout=8_000, wait_until="domcontentloaded"
                            )
                        except Exception:
                            try:
                                page.goto(
                                    page_url,
                                    timeout=8_000,
                                    wait_until="domcontentloaded",
                                )
                            except Exception:
                                pass

                except Exception:
                    continue

        return new_links

    def _explore_js_clicks(
        self,
        page,
        page_url: str,
        netloc: str,
        visited: dict,
    ) -> tuple[list[str], dict[str, list]]:
        new_urls: list[str] = []
        extra_forms: dict[str, list] = {}
        clicked_labels: set[str] = set()
        click_count = 0

        while click_count < _MAX_JS_CLICK_TARGETS:
            el_to_click = None
            label_to_click = None
            for selector in _JS_CLICK_SELECTORS:
                try:
                    for el in page.query_selector_all(selector):
                        try:
                            if not el.is_visible():
                                continue
                            label = (
                                el.text_content()
                                or el.get_attribute("aria-label")
                                or ""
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
            logger.debug("[CRAWL]   JS click: '%s'", label_to_click)
            pre_url = page.url
            pre_form_actions = {f["action"] for f in self._collect_forms(page, pre_url)}

            try:
                el_to_click.click(timeout=2_000)
                try:
                    page.wait_for_load_state("networkidle", timeout=3_000)
                except Exception:
                    page.wait_for_timeout(400)

                click_count += 1
                post_url = page.url.split("#")[0]

                if post_url.rstrip("/") != pre_url.split("#")[0].rstrip("/"):
                    logger.debug("[CRAWL]   JS click navigated to %s", post_url)
                    p = urlparse(post_url)
                    if p.scheme in ("http", "https") and p.netloc == netloc:
                        if post_url not in visited and post_url not in new_urls:
                            new_urls.append(post_url)
                    try:
                        page.goto(
                            page_url, timeout=8_000, wait_until="domcontentloaded"
                        )
                    except Exception:
                        pass
                else:
                    post_forms = self._collect_forms(page, post_url)
                    new_forms = [
                        f for f in post_forms if f["action"] not in pre_form_actions
                    ]
                    if new_forms:
                        logger.debug(
                            "[CRAWL]   JS click revealed %d new form(s)", len(new_forms)
                        )
                        extra_forms.setdefault(post_url, []).extend(new_forms)

            except Exception:
                try:
                    if page.url.split("#")[0].rstrip("/") != page_url.rstrip("/"):
                        page.goto(
                            page_url, timeout=8_000, wait_until="domcontentloaded"
                        )
                except Exception:
                    pass

        return new_urls, extra_forms

    # ── Security testing helpers ───────────────────────────────────────────────

    def navigate_check(self, page, url: str, timeout: int = 8_000) -> dict:
        """
        Navigate *page* to *url* and return the rendered DOM body plus any JS
        dialog that was triggered.

        Returns:
            {
                "body":             str,
                "url":              str,
                "dialog_triggered": bool,
                "dialog_message":   str,
                "status":           int,
            }
        """
        dialog_triggered = False
        dialog_message = ""
        status = 0
        target_base = url.split("?")[0]

        def _on_dialog(dialog) -> None:
            nonlocal dialog_triggered, dialog_message
            dialog_triggered = True
            dialog_message = dialog.message
            dialog.dismiss()

        def _on_response(response) -> None:
            nonlocal status
            if response.url.split("?")[0] == target_base:
                status = response.status

        page.on("dialog", _on_dialog)
        page.on("response", _on_response)
        try:
            page.goto(url, timeout=timeout, wait_until="domcontentloaded")
        except Exception:
            try:
                page.wait_for_load_state("domcontentloaded", timeout=3_000)
            except Exception:
                pass
        finally:
            page.remove_listener("dialog", _on_dialog)
            page.remove_listener("response", _on_response)

        return {
            "body": page.content(),
            "url": page.url,
            "dialog_triggered": dialog_triggered,
            "dialog_message": dialog_message,
            "status": status,
        }

    def fill_form(
        self,
        page,
        action_url: str,
        field_data: dict,
        navigate_first: bool = True,
    ) -> dict:
        """
        Navigate to *action_url*, fill *field_data* into the form, submit it,
        and return the resulting page state plus any JS dialog.

        Returns:
            {
                "body":             str,
                "url":              str,
                "dialog_triggered": bool,
                "dialog_message":   str,
            }
        """
        dialog_triggered = False
        dialog_message = ""

        def _on_dialog(dialog) -> None:
            nonlocal dialog_triggered, dialog_message
            dialog_triggered = True
            dialog_message = dialog.message
            dialog.dismiss()

        page.on("dialog", _on_dialog)
        try:
            if navigate_first:
                try:
                    page.goto(action_url, timeout=10_000, wait_until="domcontentloaded")
                except Exception:
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=3_000)
                    except Exception:
                        pass

            for name, value in field_data.items():
                try:
                    page.fill(f'[name="{name}"]', str(value), timeout=3_000)
                except Exception:
                    pass

            submit_btn = page.query_selector(
                'input[type="submit"], button[type="submit"], button:not([type])'
            )
            if submit_btn:
                try:
                    submit_btn.click()
                    page.wait_for_load_state("domcontentloaded", timeout=8_000)
                except Exception:
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=3_000)
                    except Exception:
                        pass
            elif field_data:
                last_field = list(field_data.keys())[-1]
                try:
                    page.press(f'[name="{last_field}"]', "Enter")
                    page.wait_for_load_state("domcontentloaded", timeout=8_000)
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            page.remove_listener("dialog", _on_dialog)

        return {
            "body": page.content(),
            "url": page.url,
            "dialog_triggered": dialog_triggered,
            "dialog_message": dialog_message,
        }

    # ── Private helpers ────────────────────────────────────────────────────────

    def _collect_forms(self, page, page_url: str) -> list[dict]:
        """Return all forms and their input fields from the current page."""
        forms: list[dict] = []
        for form_el in page.query_selector_all("form"):
            try:
                action = form_el.get_attribute("action") or page_url
                if not action.startswith("http"):
                    action = urljoin(page_url, action)
                method = (form_el.get_attribute("method") or "GET").upper()
                inputs: list[dict] = []
                for inp in form_el.query_selector_all("input, select, textarea"):
                    inp_name = inp.get_attribute("name")
                    if not inp_name:
                        continue
                    tag = inp.evaluate("el => el.tagName.toLowerCase()")
                    inputs.append(
                        {
                            "name": inp_name,
                            "type": (
                                inp.get_attribute("type") if tag == "input" else tag
                            ),
                            "id": inp.get_attribute("id"),
                            "placeholder": inp.get_attribute("placeholder"),
                        }
                    )
                if inputs:
                    forms.append({"action": action, "method": method, "fields": inputs})
            except Exception:
                continue
        return forms

    def _build_tree_text(self, urls: list[str], base_origin: str) -> str:
        """Build a human-readable directory tree from a flat list of URLs."""
        if not urls:
            return ""

        paths = sorted({urlparse(u).path or "/" for u in urls})
        tree: dict = {}
        for path in paths:
            parts = [p for p in path.split("/") if p]
            node = tree
            for part in parts:
                node = node.setdefault(part, {})

        lines = [base_origin + "/"]
        self._render_tree(tree, lines, prefix="")
        return "\n".join(lines)

    def _render_tree(
        self, node: dict, lines: list, prefix: str, path: str = ""
    ) -> None:
        items = list(node.items())
        for i, (name, children) in enumerate(items):
            is_last = i == len(items) - 1
            connector = "└── " if is_last else "├── "
            lines.append(f"{prefix}{connector}{name}")
            child_prefix = prefix + ("    " if is_last else "│   ")
            if children:
                self._render_tree(children, lines, child_prefix, f"{path}/{name}")
