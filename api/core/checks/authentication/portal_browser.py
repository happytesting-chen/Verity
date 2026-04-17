"""
authentication/portal_browser.py — Playwright-based admin portal browser

Provides PortalBrowser with three public methods:

  detect_login_fields(login_url)
      Inspect the login page and return the form field names actually present
      (e.g. password-only vs username + password) without attempting to log in.

  login(login_url, password, username=None)
      Authenticate against the portal, filling only the fields that exist.
      Returns session cookies that can be applied to a requests.Session.

  crawl(start_url, cookies)
      Explore the authenticated portal by following same-host hyperlinks.
      Returns a URL directory tree (for evidence) and a map of every form found
      on each page (for use by security checks).

All methods return None / empty results if Playwright is not installed,
allowing callers to degrade gracefully to a MANUAL result.

Install Playwright:
    pip install playwright
    playwright install chromium
"""

from __future__ import annotations

import logging
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)

# Safety limits for the portal crawl
MAX_CRAWL_PAGES = 60
MAX_CRAWL_DEPTH = 5

# Substrings checked against a text input's name / id / placeholder to decide
# whether it is the username field rather than some other text field.
_USERNAME_HINTS = {"user", "username", "login", "email", "name", "account", "userid"}


class PortalBrowser:
    """
    Playwright-based helper for authenticating and exploring device admin portals.
    """

    # ── Public API ─────────────────────────────────────────────────────────────

    def detect_login_fields(self, login_url: str) -> dict | None:
        """
        Navigate to login_url and inspect the login form without submitting it.

        Returns:
            {
                "form_action":   str,            # URL the form POSTs to
                "has_username":  bool,
                "username_field": str | None,    # name attribute of the username input
                "password_field": str,           # name attribute of the password input
                "extra_fields":  list[dict],     # hidden inputs e.g. CSRF tokens
                                                 # [{"name": ..., "value": ...}, ...]
            }
            or None if Playwright is unavailable or no password field is found.
        """
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            logger.warning(
                "Playwright not installed — "
                "run: pip install playwright && playwright install chromium"
            )
            return None

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)
            page = ctx.new_page()
            try:
                page.goto(login_url, timeout=15_000, wait_until="domcontentloaded")
                info = self._detect_form_fields(page, login_url)
            except Exception as exc:
                logger.error("detect_login_fields: %s — %s", login_url, exc)
                info = None
            finally:
                browser.close()

        return info

    def login(
        self,
        login_url: str,
        password: str,
        username: str | None = None,
    ) -> dict | None:
        """
        Authenticate against the admin portal.

        Detection order:
          1. If the login page references /HNAP1/ try HNAP challenge-response
             first (D-Link, some Linksys devices).  If that fails, fall through.
          2. Detect the real form field names via DOM inspection.
          3. Fill the form and submit.  Instead of waiting for a full-page
             navigation (which never fires on AJAX portals), wait for the
             network to go idle, then evaluate success by comparing cookies
             and DOM state.

        Success criteria (any one is sufficient):
          • Page URL changed away from the login URL.
          • The password <input> disappeared from the DOM.
          • New session cookies appeared or an existing session cookie changed.

        Args:
            login_url: URL of the admin portal login page.
            password:  Admin password (may be empty string "").
            username:  Admin username; omitted when the form has no username field.

        Returns:
            {
                "success":          bool,
                "login_method":     str,   # "form-POST" | "HNAP" | "JSON-API" | "AJAX-POST"
                "cookies":          dict,
                "current_url":      str,
                "final_body":       str,
                "nav_responses":    list[dict],
                "fields_submitted": dict,   # password value masked as "***"
                "field_info":       dict | None,
            }
            or None if Playwright is unavailable.
        """
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            logger.warning(
                "Playwright not installed — "
                "run: pip install playwright && playwright install chromium"
            )
            return None

        _STATIC_EXTS = (
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif",
            ".ico", ".woff", ".woff2", ".ttf", ".svg", ".map",
        )
        _SESSION_NAMES = {
            "session", "sessionid", "sess", "phpsessid", "jsessionid",
            "sid", "auth", "token", "uid", "access_token", "admin_session",
        }

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)
            page = ctx.new_page()

            nav_responses: list[dict] = []

            def _record_response(response) -> None:
                nav_responses.append(
                    {
                        "url": response.url,
                        "status": response.status,
                        "location": response.headers.get("location", ""),
                    }
                )

            page.on("response", _record_response)

            try:
                page.goto(login_url, timeout=15_000, wait_until="domcontentloaded")
            except Exception as exc:
                logger.error("login: failed to load %s — %s", login_url, exc)
                browser.close()
                return None

            page_source = page.content()

            # ── 1. HNAP detection ─────────────────────────────────────────────
            if "/HNAP1/" in page_source or "hnap1" in page_source.lower():
                logger.debug(
                    "login: HNAP indicators in page source — trying HNAP auth first"
                )
                hnap = self._login_hnap(login_url, username or "Admin", password)
                if hnap:
                    browser.close()
                    return hnap
                logger.debug("login: HNAP auth failed — falling back to form login")

            # ── 2. Detect form fields ─────────────────────────────────────────
            field_info = self._detect_form_fields(page, login_url)
            if not field_info:
                logger.warning("login: no password field found at %s", login_url)
                browser.close()
                return None

            fields_submitted: dict = {}

            # Snapshot cookies before submitting so we can detect new ones
            pre_cookies = {c["name"]: c["value"] for c in ctx.cookies()}

            # Capture non-static outgoing requests to identify the auth mechanism
            captured_requests: list[dict] = []

            def _capture_req(request) -> None:
                url = request.url
                if any(url.lower().endswith(e) for e in _STATIC_EXTS):
                    return
                if request.resource_type in ("document", "xhr", "fetch", "other"):
                    captured_requests.append(
                        {
                            "url": url,
                            "method": request.method,
                            "resource_type": request.resource_type,
                            "post_data": request.post_data,
                        }
                    )

            page.on("request", _capture_req)

            # Fill username only if the form has a username field
            if (
                field_info["has_username"]
                and username
                and field_info["username_selector"]
            ):
                try:
                    page.fill(field_info["username_selector"], username, timeout=5_000)
                    fields_submitted[field_info["username_field"]] = username
                except Exception:
                    pass

            # Always fill the password field
            try:
                page.fill(field_info["password_selector"], password, timeout=5_000)
                fields_submitted[field_info["password_field"]] = "***"
            except Exception as exc:
                logger.warning("login: could not fill password field — %s", exc)
                browser.close()
                return None

            nav_responses.clear()

            # ── 3. Submit ─────────────────────────────────────────────────────
            # Click the button (or press Enter) WITHOUT wrapping in
            # expect_navigation — that call throws on AJAX portals that never
            # trigger a full-page load.  Instead, wait for the network to
            # settle afterward.
            try:
                submit_btn = page.query_selector(
                    'input[type="submit"], button[type="submit"], button:not([type])'
                )
                if submit_btn:
                    submit_btn.click()
                else:
                    page.press(field_info["password_selector"], "Enter")
            except Exception as exc:
                logger.debug("login: submit click failed — %s", exc)

            # Wait for the network to quiet down (covers both full-page
            # navigation and pure-AJAX login flows)
            try:
                page.wait_for_load_state("networkidle", timeout=8_000)
            except Exception:
                try:
                    page.wait_for_load_state("domcontentloaded", timeout=3_000)
                except Exception:
                    pass

            page.remove_listener("response", _record_response)
            page.remove_listener("request", _capture_req)

            current_url = page.url
            final_body = page.content()

            # ── 4. Success detection ──────────────────────────────────────────
            post_cookies = {c["name"]: c["value"] for c in ctx.cookies()}

            # New cookies, or a changed value in a session-named cookie
            session_changed = any(
                k not in pre_cookies for k in post_cookies
            ) or any(
                post_cookies.get(k) != pre_cookies.get(k)
                for k in post_cookies
                if any(sn in k.lower() for sn in _SESSION_NAMES)
            )

            still_has_pw_field = bool(
                page.query_selector(f'[name="{field_info["password_field"]}"]')
            )
            url_changed = current_url.rstrip("/") != login_url.rstrip("/")

            success = url_changed or (not still_has_pw_field) or session_changed

            # ── 5. Detect login mechanism ─────────────────────────────────────
            login_method = "form-POST"
            for req in captured_requests:
                if "/HNAP1/" in req["url"]:
                    login_method = "HNAP"
                    break
                if req["resource_type"] in ("xhr", "fetch"):
                    pd = req.get("post_data") or ""
                    try:
                        import json as _json
                        _json.loads(pd)
                        login_method = "JSON-API"
                    except Exception:
                        login_method = f"AJAX-{req['method']}"
                    break

            logger.debug(
                "login: method=%s success=%s url=%s session_changed=%s pw_gone=%s",
                login_method, success, current_url, session_changed,
                not still_has_pw_field,
            )

            browser.close()

        return {
            "success": success,
            "login_method": login_method,
            "cookies": post_cookies,
            "current_url": current_url,
            "final_body": final_body,
            "nav_responses": nav_responses,
            "fields_submitted": fields_submitted,
            "field_info": field_info,
        }

    def _login_hnap(
        self, login_url: str, username: str, password: str
    ) -> dict | None:
        """
        HNAP (Home Network Administration Protocol) challenge-response login.
        Used by D-Link DIR series, some Linksys, and related OEM devices.

        Protocol:
          1. POST an Action=request SOAP envelope → receive Challenge, PublicKey,
             Cookie.
          2. Derive PrivateKey  = HMAC-MD5(PublicKey + Password,  Challenge)
             LoginPassword      = HMAC-MD5(PrivateKey,             Challenge)
          3. POST Action=login with LoginPassword and HNAP_AUTH header.
          4. Inspect <LoginResult> for "OK".

        Returns a login result dict (same schema as login()) on success, or None.
        """
        import hmac as _hmac
        import hashlib as _hashlib
        import re as _re
        import ssl as _ssl
        import time as _time
        import urllib.request
        import urllib.error
        from urllib.parse import urlparse

        parsed = urlparse(login_url)
        hnap_url = f"{parsed.scheme}://{parsed.netloc}/HNAP1/"

        ssl_ctx = _ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = _ssl.CERT_NONE
        use_ssl = parsed.scheme == "https"

        def _urlopen(req):
            return urllib.request.urlopen(
                req, timeout=8, context=ssl_ctx if use_ssl else None
            )

        # ── Step 1: challenge ─────────────────────────────────────────────────
        challenge_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soap:Envelope xmlns:xsi="http://www.w3.org/1999/XMLSchema-instance"'
            ' xmlns:xsd="http://www.w3.org/1999/XMLSchema"'
            ' xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            "<soap:Body>"
            '<Login xmlns="http://purenetworks.com/HNAP1/">'
            "<Action>request</Action>"
            f"<Username>{username}</Username>"
            "<LoginPassword></LoginPassword>"
            "<Captcha></Captcha>"
            "</Login>"
            "</soap:Body>"
            "</soap:Envelope>"
        )
        try:
            req1 = urllib.request.Request(
                hnap_url,
                data=challenge_xml.encode("utf-8"),
                headers={
                    "Content-Type": "text/xml; charset=utf-8",
                    "SOAPAction": '"http://purenetworks.com/HNAP1/Login"',
                },
            )
            resp1 = _urlopen(req1)
            body1 = resp1.read().decode("utf-8", errors="replace")
            set_cookie1 = resp1.headers.get("Set-Cookie", "")
        except Exception as exc:
            logger.debug("HNAP challenge failed (%s): %s", hnap_url, exc)
            return None

        challenge_m  = _re.search(r"<Challenge>(.*?)</Challenge>",   body1)
        pubkey_m     = _re.search(r"<PublicKey>(.*?)</PublicKey>",    body1)
        cookie_m     = _re.search(r"<Cookie>(.*?)</Cookie>",          body1)

        if not challenge_m:
            logger.debug("HNAP: no <Challenge> in response — not an HNAP device")
            return None

        challenge   = challenge_m.group(1).strip()
        public_key  = pubkey_m.group(1).strip()  if pubkey_m  else ""
        uid_val     = cookie_m.group(1).strip()   if cookie_m  else ""

        # ── Step 2: key derivation ────────────────────────────────────────────
        private_key = _hmac.new(
            (public_key + password).encode("utf-8"),
            challenge.encode("utf-8"),
            _hashlib.md5,
        ).hexdigest().upper()

        login_password = _hmac.new(
            private_key.encode("utf-8"),
            challenge.encode("utf-8"),
            _hashlib.md5,
        ).hexdigest().upper()

        soap_action = '"http://purenetworks.com/HNAP1/Login"'
        ts = str(int(_time.time()) % 2_000_000_000)
        hnap_auth = (
            _hmac.new(
                private_key.encode("utf-8"),
                (ts + soap_action).encode("utf-8"),
                _hashlib.md5,
            ).hexdigest().upper()
            + " " + ts
        )

        # ── Step 3: login ─────────────────────────────────────────────────────
        login_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soap:Envelope xmlns:xsi="http://www.w3.org/1999/XMLSchema-instance"'
            ' xmlns:xsd="http://www.w3.org/1999/XMLSchema"'
            ' xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            "<soap:Body>"
            '<Login xmlns="http://purenetworks.com/HNAP1/">'
            "<Action>login</Action>"
            f"<Username>{username}</Username>"
            f"<LoginPassword>{login_password}</LoginPassword>"
            "<Captcha></Captcha>"
            "</Login>"
            "</soap:Body>"
            "</soap:Envelope>"
        )
        try:
            req2 = urllib.request.Request(
                hnap_url,
                data=login_xml.encode("utf-8"),
                headers={
                    "Content-Type": "text/xml; charset=utf-8",
                    "SOAPAction": soap_action,
                    "HNAP_AUTH": hnap_auth,
                    "Cookie": f"uid={uid_val}",
                },
            )
            resp2 = _urlopen(req2)
            body2 = resp2.read().decode("utf-8", errors="replace")
            set_cookie2 = resp2.headers.get("Set-Cookie", "")
        except Exception as exc:
            logger.debug("HNAP login request failed: %s", exc)
            return None

        result_m = _re.search(
            r"<LoginResult>(.*?)</LoginResult>", body2, _re.IGNORECASE
        )
        login_result = result_m.group(1).strip() if result_m else ""
        if "OK" not in login_result.upper():
            logger.debug("HNAP LoginResult=%r — auth failed", login_result)
            return None

        # Collect cookies from both response headers
        cookies: dict = {}
        if uid_val:
            cookies["uid"] = uid_val
        for hdr in (set_cookie1, set_cookie2):
            for segment in (hdr or "").split(","):
                kv = segment.strip().split(";")[0]
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    cookies[k.strip()] = v.strip()

        logger.info("HNAP login succeeded (%s, user=%s)", hnap_url, username)
        return {
            "success": True,
            "login_method": "HNAP",
            "cookies": cookies,
            "current_url": hnap_url,
            "final_body": body2,
            "nav_responses": [],
            "fields_submitted": {"username": username, "password": "***"},
            "field_info": None,
        }

    def crawl(self, start_url: str, cookies: dict) -> dict:
        """
        Crawl the authenticated admin portal from start_url, following all
        same-host <a href> links up to MAX_CRAWL_PAGES / MAX_CRAWL_DEPTH.

        Args:
            start_url: The post-login landing page (often the same as login_url).
            cookies:   Session cookies returned by login(), to keep the session alive.

        Returns:
            {
                "pages":    {url: {"forms": [form_dict], "links": [str]}},
                "form_map": {url: [form_dict]},  # subset of pages that have forms
                "tree_text": str,                # formatted directory tree for evidence
            }

        form_dict schema:
            {
                "action":  str,           # absolute URL the form submits to
                "method":  str,           # "GET" or "POST"
                "fields":  [             # all <input>, <select>, <textarea> elements
                    {
                        "name":        str,
                        "type":        str,        # e.g. "text", "password", "hidden"
                        "id":          str | None,
                        "placeholder": str | None,
                    },
                    ...
                ],
            }
        """
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return {"pages": {}, "form_map": {}, "tree_text": ""}

        parsed_start = urlparse(start_url)
        base_origin = f"{parsed_start.scheme}://{parsed_start.netloc}"

        visited: dict[str, dict] = {}
        form_map: dict[str, list] = {}
        queue: list[tuple[str, int]] = [(start_url, 0)]  # (url, depth)

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            ctx = browser.new_context(ignore_https_errors=True)

            # Inject the authenticated session cookies
            for name, value in cookies.items():
                try:
                    ctx.add_cookies(
                        [{"name": name, "value": value, "url": base_origin}]
                    )
                except Exception:
                    pass

            page = ctx.new_page()

            while queue and len(visited) < MAX_CRAWL_PAGES:
                url, depth = queue.pop(0)
                norm = url.split("#")[0]  # strip fragments
                if norm in visited:
                    continue

                try:
                    page.goto(norm, timeout=10_000, wait_until="domcontentloaded")
                except Exception:
                    visited[norm] = {"forms": [], "links": []}
                    continue

                forms = self._collect_forms(page, norm)
                if forms:
                    form_map[norm] = forms

                links: list[str] = []
                if depth < MAX_CRAWL_DEPTH:
                    for a in page.query_selector_all("a[href]"):
                        try:
                            href = a.get_attribute("href") or ""
                            abs_href = urljoin(norm, href).split("#")[0]
                            p = urlparse(abs_href)
                            if (
                                p.scheme in ("http", "https")
                                and p.netloc == parsed_start.netloc
                                and abs_href not in visited
                            ):
                                links.append(abs_href)
                        except Exception:
                            continue

                visited[norm] = {"forms": forms, "links": links}

                for link in links:
                    if link not in visited:
                        queue.append((link, depth + 1))

            browser.close()

        tree_text = self._build_tree_text(list(visited.keys()), base_origin)
        return {"pages": visited, "form_map": form_map, "tree_text": tree_text}

    # ── Security testing helpers ───────────────────────────────────────────────

    def navigate_check(
        self, page, url: str, timeout: int = 8_000
    ) -> dict:
        """
        Navigate *page* to *url* and return the rendered DOM body plus any JS
        dialog (alert/confirm/prompt) that was triggered.

        Pass an already-authenticated Playwright Page.  This method does NOT
        open its own browser — it operates on the page you provide.

        Returns:
            {
                "body":             str,   # page.content() after navigation
                "url":              str,   # page.url after navigation
                "dialog_triggered": bool,
                "dialog_message":   str,   # content of the first dialog, or ""
                "status":           int,   # HTTP status of the main-frame response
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
        Navigate to *action_url*, fill *field_data* into the form on the page,
        submit it, and return the resulting page state plus any JS dialog.

        Pass an already-authenticated Playwright Page.  This method does NOT
        open its own browser — it operates on the page you provide.

        Args:
            page:           Active Playwright Page (pre-loaded with auth cookies).
            action_url:     URL of the page containing the form.
            field_data:     {field_name: value} mapping to inject into inputs.
            navigate_first: Navigate to action_url before filling (default True).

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
                    with page.expect_navigation(
                        timeout=8_000, wait_until="domcontentloaded"
                    ):
                        submit_btn.click()
                except Exception:
                    try:
                        page.wait_for_load_state("domcontentloaded", timeout=3_000)
                    except Exception:
                        pass
            elif field_data:
                last_field = list(field_data.keys())[-1]
                try:
                    with page.expect_navigation(
                        timeout=8_000, wait_until="domcontentloaded"
                    ):
                        page.press(f'[name="{last_field}"]', "Enter")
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

    def _detect_form_fields(self, page, page_url: str) -> dict | None:
        """
        Inspect the current Playwright page for a login form.

        Looks for a <input type="password">, then checks whether there is also a
        text / email input that looks like a username field in the same form.
        Returns None if no password input is found.
        """
        pw_input = page.query_selector('input[type="password"]')
        if not pw_input:
            return None

        # Prefer name= for the POST body key; fall back to id=.
        # Also record the exact CSS selector so Playwright calls are unambiguous.
        pw_name_attr = pw_input.get_attribute("name")
        pw_id_attr   = pw_input.get_attribute("id")
        pw_name      = pw_name_attr or pw_id_attr or "password"
        pw_selector  = (
            f'[name="{pw_name_attr}"]' if pw_name_attr
            else f'[id="{pw_id_attr}"]' if pw_id_attr
            else 'input[type="password"]'
        )

        # Resolve the form's action URL
        form_el = page.query_selector("form")
        form_action = page_url
        if form_el:
            action = form_el.get_attribute("action") or ""
            if action:
                form_action = (
                    action
                    if action.startswith("http")
                    else urljoin(page_url, action)
                )

        # Find a username / email input by checking name, id, and placeholder
        username_field: str | None = None
        username_selector: str | None = None
        for inp in page.query_selector_all(
            'input[type="text"], input[type="email"], input:not([type])'
        ):
            name = (inp.get_attribute("name") or "").lower()
            id_ = (inp.get_attribute("id") or "").lower()
            placeholder = (inp.get_attribute("placeholder") or "").lower()
            if any(
                hint in tok
                for hint in _USERNAME_HINTS
                for tok in (name, id_, placeholder)
            ):
                u_name_attr = inp.get_attribute("name")
                u_id_attr   = inp.get_attribute("id")
                username_field    = u_name_attr or u_id_attr or "username"
                username_selector = (
                    f'[name="{u_name_attr}"]' if u_name_attr
                    else f'[id="{u_id_attr}"]' if u_id_attr
                    else None
                )
                break

        # Collect hidden inputs (CSRF tokens, session keys, etc.)
        extra_fields: list[dict] = []
        for inp in page.query_selector_all('input[type="hidden"]'):
            n = inp.get_attribute("name")
            v = inp.get_attribute("value")
            if n:
                extra_fields.append({"name": n, "value": v or ""})

        return {
            "form_action":        form_action,
            "has_username":       username_field is not None,
            "username_field":     username_field,
            "username_selector":  username_selector,
            "password_field":     pw_name,
            "password_selector":  pw_selector,
            "extra_fields":       extra_fields,
        }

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
                                inp.get_attribute("type")
                                if tag == "input"
                                else tag
                            ),
                            "id": inp.get_attribute("id"),
                            "placeholder": inp.get_attribute("placeholder"),
                        }
                    )
                if inputs:
                    forms.append(
                        {"action": action, "method": method, "fields": inputs}
                    )
            except Exception:
                continue
        return forms

    def _build_tree_text(self, urls: list[str], base_origin: str) -> str:
        """
        Build a human-readable directory tree from a flat list of URLs.

        Example output:
            http://192.168.1.1/
            ├── /status
            ├── /wireless
            │   ├── /wireless/settings
            │   └── /wireless/security
            ├── /admin
            │   └── /admin/password
            └── /diagnostics/ping
        """
        if not urls:
            return ""

        paths = sorted({urlparse(u).path or "/" for u in urls})

        # Build a nested dict representing the path tree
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
            current_path = f"{path}/{name}"
            lines.append(f"{prefix}{connector}{current_path}")
            child_prefix = prefix + ("    " if is_last else "│   ")
            if children:
                self._render_tree(children, lines, child_prefix, current_path)
