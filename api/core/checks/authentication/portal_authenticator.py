"""
authentication/portal_authenticator.py — Playwright-based admin portal authenticator

Provides PortalAuthenticator with three public methods:

  detect_login_fields(login_url)
      Inspect the login page and return the form field names actually present
      without attempting to log in.

  login(login_url, password, username=None)
      Authenticate against the portal and return session cookies plus the
      post-login landing URL (current_url).

  login_keep_open(login_url, password, username=None)
      Like login(), but leaves the browser open so the caller can reuse the
      authenticated context (e.g. hand it to PortalCrawler._crawl_impl).
      Returns (result, pw, browser, ctx, page); caller must close browser and
      stop pw when finished.

Returns None / empty results if Playwright is not installed.
"""

from __future__ import annotations

import logging
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)

_USERNAME_HINTS = {"user", "username", "login", "email", "name", "account", "userid"}


class PortalAuthenticator:
    """Playwright-based helper for authenticating against device admin portals."""

    def detect_login_fields(self, login_url: str) -> dict | None:
        """
        Navigate to login_url and inspect the login form without submitting it.

        Returns:
            {
                "form_action":    str,
                "has_username":   bool,
                "username_field": str | None,
                "password_field": str,
                "extra_fields":   list[dict],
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

        Returns:
            {
                "success":          bool,
                "login_method":     str,
                "cookies":          dict,
                "current_url":      str,   # post-login landing URL
                "final_body":       str,
                "nav_responses":    list[dict],
                "fields_submitted": dict,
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

        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(ignore_https_errors=True)
        page = ctx.new_page()

        try:
            page.goto(login_url, timeout=15_000, wait_until="domcontentloaded")
        except Exception as exc:
            logger.error("login: failed to load %s — %s", login_url, exc)
            browser.close()
            pw.stop()
            return None

        result = self._login_impl(ctx, page, login_url, password, username)
        browser.close()
        pw.stop()
        return result

    def login_keep_open(
        self,
        login_url: str,
        password: str,
        username: str | None = None,
    ) -> tuple:
        """
        Authenticate and keep the browser open for the caller to reuse.

        Returns (result, pw, browser, ctx, page) on success, where page is at
        the post-login URL with session cookies already in ctx.
        Returns (None, None, None, None, None) if Playwright is unavailable or
        the login page cannot be loaded.
        Returns (result, None, None, None, None) is not possible — any failure
        before the browser opens yields all-None.

        Caller is responsible for browser.close() and pw.stop() when done.
        """
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            logger.warning(
                "Playwright not installed — "
                "run: pip install playwright && playwright install chromium"
            )
            return None, None, None, None, None

        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(ignore_https_errors=True)
        page = ctx.new_page()

        try:
            page.goto(login_url, timeout=15_000, wait_until="domcontentloaded")
        except Exception as exc:
            logger.error("login: failed to load %s — %s", login_url, exc)
            browser.close()
            pw.stop()
            return None, None, None, None, None

        result = self._login_impl(ctx, page, login_url, password, username)
        if result is None:
            browser.close()
            pw.stop()
            return None, None, None, None, None

        return result, pw, browser, ctx, page

    # ── Private helpers ────────────────────────────────────────────────────────

    def _login_impl(
        self,
        ctx,
        page,
        login_url: str,
        password: str,
        username: str | None,
    ) -> dict | None:
        """
        Core login logic operating on an existing Playwright page already at login_url.

        Does not create or close the browser — that is the caller's responsibility.
        On success, page is left at the post-login URL with session cookies in ctx.
        Returns the result dict, or None on unrecoverable failure.
        """
        _STATIC_EXTS = (
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif",
            ".ico", ".woff", ".woff2", ".ttf", ".svg", ".map",
        )
        _SESSION_NAMES = {
            "session", "sessionid", "sess", "phpsessid", "jsessionid",
            "sid", "auth", "token", "uid", "access_token", "admin_session",
        }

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

        page_source = page.content()

        # ── HNAP detection ────────────────────────────────────────────────────
        if "/HNAP1/" in page_source or "hnap1" in page_source.lower():
            logger.debug("login: HNAP indicators found — trying HNAP auth first")
            hnap = self._login_hnap(login_url, username or "Admin", password)
            if hnap:
                # Inject HNAP cookies into the live context so the caller can
                # crawl immediately without opening a new browser.
                parsed = urlparse(login_url)
                base_origin = f"{parsed.scheme}://{parsed.netloc}"
                for name, value in hnap["cookies"].items():
                    try:
                        ctx.add_cookies(
                            [{"name": name, "value": value, "url": base_origin}]
                        )
                    except Exception:
                        pass
                try:
                    page.goto(
                        hnap["current_url"], timeout=10_000, wait_until="domcontentloaded"
                    )
                except Exception:
                    pass
                page.remove_listener("response", _record_response)
                return hnap
            logger.debug("login: HNAP auth failed — falling back to form login")

        # ── Detect form fields ────────────────────────────────────────────────
        field_info = self._detect_form_fields(page, login_url)
        if not field_info:
            logger.warning("login: no password field found at %s", login_url)
            page.remove_listener("response", _record_response)
            return None

        fields_submitted: dict = {}
        pre_cookies = {c["name"]: c["value"] for c in ctx.cookies()}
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

        try:
            page.fill(field_info["password_selector"], password, timeout=5_000)
            fields_submitted[field_info["password_field"]] = "***"
        except Exception as exc:
            logger.warning("login: could not fill password field — %s", exc)
            page.remove_listener("response", _record_response)
            page.remove_listener("request", _capture_req)
            return None

        # Clear any pre-submit responses captured since the listener was attached.
        nav_responses.clear()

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

        try:
            page.wait_for_load_state("networkidle", timeout=8_000)
        except Exception:
            try:
                page.wait_for_load_state("domcontentloaded", timeout=3_000)
            except Exception:
                pass

        # Many router UIs fire a JS setTimeout/meta-refresh redirect after the
        # login response — networkidle resolves on the *intermediate* page before
        # the timer fires.  Poll until the URL stops changing.
        for _ in range(15):  # up to ~4.5 s
            _prev = page.url
            page.wait_for_timeout(300)
            if page.url == _prev:
                break
            try:
                page.wait_for_load_state("domcontentloaded", timeout=4_000)
            except Exception:
                pass

        page.remove_listener("response", _record_response)
        page.remove_listener("request", _capture_req)

        # page.content() throws if a redirect is still in flight when called.
        # Retry after waiting for the navigation to settle.
        try:
            final_body = page.content()
        except Exception:
            try:
                page.wait_for_load_state("domcontentloaded", timeout=5_000)
            except Exception:
                pass
            try:
                final_body = page.content()
            except Exception:
                final_body = ""
        current_url = page.url
        post_cookies = {c["name"]: c["value"] for c in ctx.cookies()}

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
        HNAP challenge-response login for D-Link DIR series and related devices.
        Returns a login result dict on success, or None.
        """
        import hmac as _hmac
        import hashlib as _hashlib
        import re as _re
        import ssl as _ssl
        import time as _time
        import urllib.request
        import urllib.error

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

        challenge_m = _re.search(r"<Challenge>(.*?)</Challenge>", body1)
        pubkey_m    = _re.search(r"<PublicKey>(.*?)</PublicKey>",  body1)
        cookie_m    = _re.search(r"<Cookie>(.*?)</Cookie>",        body1)

        if not challenge_m:
            logger.debug("HNAP: no <Challenge> in response — not an HNAP device")
            return None

        challenge  = challenge_m.group(1).strip()
        public_key = pubkey_m.group(1).strip() if pubkey_m else ""
        uid_val    = cookie_m.group(1).strip()  if cookie_m  else ""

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

    def _detect_form_fields(self, page, page_url: str) -> dict | None:
        """Inspect the current Playwright page for a login form."""
        pw_input = page.query_selector('input[type="password"]')
        if not pw_input:
            return None

        pw_name_attr = pw_input.get_attribute("name")
        pw_id_attr   = pw_input.get_attribute("id")
        pw_name      = pw_name_attr or pw_id_attr or "password"
        pw_selector  = (
            f'[name="{pw_name_attr}"]' if pw_name_attr
            else f'[id="{pw_id_attr}"]' if pw_id_attr
            else 'input[type="password"]'
        )

        form_el = page.query_selector("form")
        form_action = page_url
        if form_el:
            action = form_el.get_attribute("action") or ""
            if action:
                form_action = (
                    action if action.startswith("http")
                    else urljoin(page_url, action)
                )

        username_field: str | None = None
        username_selector: str | None = None
        for inp in page.query_selector_all(
            'input[type="text"], input[type="email"], input:not([type])'
        ):
            name = (inp.get_attribute("name") or "").lower()
            id_  = (inp.get_attribute("id") or "").lower()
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

        extra_fields: list[dict] = []
        for inp in page.query_selector_all('input[type="hidden"]'):
            n = inp.get_attribute("name")
            v = inp.get_attribute("value")
            if n:
                extra_fields.append({"name": n, "value": v or ""})

        return {
            "form_action":       form_action,
            "has_username":      username_field is not None,
            "username_field":    username_field,
            "username_selector": username_selector,
            "password_field":    pw_name,
            "password_selector": pw_selector,
            "extra_fields":      extra_fields,
        }
