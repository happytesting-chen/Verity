"""
portal/field_classifier.py — Heuristic field-to-vulnerability classifier

Given a form dict (from PortalBrowser.crawl form_map) and the URL of the
page it lives on, decides which fields are worth testing for each
vulnerability class rather than blasting every field with every payload.

Vulnerability classes
---------------------
  sql  — SQL injection (login bypass, search/filter fields)
  cmd  — OS command injection (network diagnostic inputs)
  xss  — Stored XSS (configuration text fields on POST forms)

Usage
-----
    from api.core.checks.portal.field_classifier import classify_form_map

    targets = classify_form_map(prior_crawl["form_map"])
    # targets["cmd"] == [("http://192.168.1.1/diag", "host"), ...]
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# ── Keyword tables ────────────────────────────────────────────────────────────

# Field name / id / placeholder substrings that mark the *current* password
_PW_CURRENT_HINTS = frozenset({
    "current", "old", "existing", "orig", "original", "previous", "cur",
})

# … the *new* password
_PW_NEW_HINTS = frozenset({
    "new", "newpass", "newpwd", "npassword", "newpassword",
})

# … the *confirm / repeat* password
_PW_CONFIRM_HINTS = frozenset({
    "confirm", "retype", "repeat", "verify", "again", "conf",
    "reenter", "re_enter", "repassword", "repass",
})

# Page URL path substrings that indicate a password-change page
_PW_CHANGE_URL_HINTS = frozenset({
    "password", "passwd", "pwd", "changepass", "change_pass",
    "updatepass", "update_pass", "modifypass",
})

# Form action URL substrings that indicate a password-change submission target
_PW_CHANGE_ACTION_HINTS = frozenset({
    "password", "passwd", "pwd", "changepass", "change_pass",
    "updatepass", "update_pass", "modifypass",
})

# Field name / id / placeholder substrings that suggest SQL injection targets
_SQL_FIELD_HINTS = frozenset({
    "search", "query", "filter", "keyword", "find", "term",
    "username", "user", "login", "email", "account", "userid",
})

# Field name / id / placeholder substrings that suggest command injection
_CMD_FIELD_HINTS = frozenset({
    "host", "hostname", "ip", "addr", "address",
    "target", "destination", "dest",
    "ping", "traceroute", "trace", "dns",
    "domain", "server", "gateway", "remote",
})

# Form action URL substrings that indicate a diagnostic form
_CMD_ACTION_HINTS = frozenset({
    "ping", "traceroute", "diagnostic", "diag", "nslookup",
    "lookup", "tool", "netstat", "arp",
})

# Page URL path substrings that indicate a diagnostic page
_CMD_URL_HINTS = frozenset({
    "diagnostic", "diag", "ping", "traceroute", "tool",
    "network_tool", "netstat",
})

# Field name / id / placeholder substrings that suggest stored XSS targets
_XSS_FIELD_HINTS = frozenset({
    "name", "hostname", "ssid", "label", "description", "comment",
    "title", "alias", "remark", "note", "device", "wifi", "ap",
    "contact", "location", "tag", "text", "message", "info",
})

# Page URL path substrings that indicate a configuration page (XSS target)
_XSS_URL_HINTS = frozenset({
    "setup", "config", "settings", "wireless", "network", "system",
    "advanced", "management", "admin", "configure",
})

# Field types that carry no injectable value — always skipped
_SKIP_TYPES = frozenset({
    "password", "submit", "button", "hidden",
    "checkbox", "radio", "file", "image", "reset", "color",
    "range", "date", "datetime-local", "month", "week", "time",
})


# ── Password-change form detector ─────────────────────────────────────────────

def _classify_pw_change_form(
    form: dict, page_url: str
) -> dict[str, str | None] | None:
    """
    Return field-role mapping if *form* is a password-change form, else None.

    A password-change form is distinguished from a login form by having ≥ 2
    password-type inputs AND a URL/action that hints at a change operation.
    Login forms also have a password field but typically only one.

    Returns:
        {"current": str | None, "new": str, "confirm": str}
        where each value is the field's ``name`` attribute.
        ``current`` is None when the form omits the current-password field.
    """
    method = (form.get("method") or "GET").upper()
    if method != "POST":
        return None

    pw_fields = [
        f for f in form.get("fields", [])
        if (f.get("type") or "").lower() == "password"
    ]
    if len(pw_fields) < 2:
        return None  # login forms have 1; change forms have 2-3

    action = (form.get("action") or "").lower()
    url_path = urlparse(page_url).path.lower()
    if not (
        any(h in action for h in _PW_CHANGE_ACTION_HINTS)
        or any(h in url_path for h in _PW_CHANGE_URL_HINTS)
    ):
        return None

    # Assign roles by tokenising name / id / placeholder
    current_field: str | None = None
    new_field: str | None = None
    confirm_field: str | None = None

    for f in pw_fields:
        raw = " ".join([
            f.get("name") or "",
            f.get("id") or "",
            f.get("placeholder") or "",
        ]).lower()
        tokens = set(re.split(r"[_\-\s]+", raw))
        tokens.discard("")

        if tokens & _PW_CURRENT_HINTS:
            current_field = f["name"]
        elif tokens & _PW_CONFIRM_HINTS:
            confirm_field = f["name"]
        elif tokens & _PW_NEW_HINTS:
            new_field = f["name"]

    # Fall back to positional assignment when names give no signal
    if new_field is None or confirm_field is None:
        if len(pw_fields) == 2:
            new_field = pw_fields[0]["name"]
            confirm_field = pw_fields[1]["name"]
        elif len(pw_fields) >= 3:
            current_field = pw_fields[0]["name"]
            new_field = pw_fields[1]["name"]
            confirm_field = pw_fields[2]["name"]
        else:
            return None

    return {"current": current_field, "new": new_field, "confirm": confirm_field}


# ── Core classifier ───────────────────────────────────────────────────────────

def classify_form(form: dict, page_url: str) -> dict[str, list[str]]:
    """
    Classify which fields in *form* are candidates for each vulnerability.

    Args:
        form:     Form dict from PortalBrowser form_map
                  (keys: action, method, fields, has_file_input, firmware_upload).
        page_url: URL of the page the form was found on.

    Returns:
        {"sql": [field_name, ...], "cmd": [...], "xss": [...]}
        A field may appear in more than one list.
    """
    sql_fields: list[str] = []
    cmd_fields: list[str] = []
    xss_fields: list[str] = []

    action = (form.get("action") or "").lower()
    method = (form.get("method") or "GET").upper()
    fields = form.get("fields", [])
    url_path = urlparse(page_url).path.lower()

    has_password_field = any(
        (f.get("type") or "").lower() == "password" for f in fields
    )
    is_login_form = has_password_field

    is_diag_context = (
        any(h in action for h in _CMD_ACTION_HINTS)
        or any(h in url_path for h in _CMD_URL_HINTS)
    )
    is_config_page = any(h in url_path for h in _XSS_URL_HINTS)

    for field in fields:
        ftype = (field.get("type") or "text").lower()
        if ftype in _SKIP_TYPES:
            continue

        fname = field.get("name") or ""
        if not fname:
            continue

        # Tokenise name + id + placeholder for keyword matching
        raw = " ".join([
            fname,
            field.get("id") or "",
            field.get("placeholder") or "",
        ]).lower()
        tokens = set(re.split(r"[_\-\s]+", raw))
        tokens.discard("")

        # ── SQL ──────────────────────────────────────────────────────────────
        if is_login_form and ftype == "text":
            # Username sibling to a password field is the primary SQL target
            sql_fields.append(fname)
        elif tokens & _SQL_FIELD_HINTS:
            sql_fields.append(fname)

        # ── CMD ──────────────────────────────────────────────────────────────
        if is_diag_context or (tokens & _CMD_FIELD_HINTS):
            cmd_fields.append(fname)

        # ── XSS (stored) — POST forms only ───────────────────────────────────
        if method == "POST" and not is_login_form:
            if is_config_page or (tokens & _XSS_FIELD_HINTS):
                xss_fields.append(fname)

    return {"sql": sql_fields, "cmd": cmd_fields, "xss": xss_fields}


def classify_form_map(
    form_map: dict,
) -> dict:
    """
    Run :func:`classify_form` and :func:`_classify_pw_change_form` over every
    form in *form_map* and aggregate results.

    Args:
        form_map: ``{page_url: [form_dict, ...]}`` as returned by
                  ``PortalBrowser.crawl()``.

    Returns:
        {
            "sql":       [(page_url, field_name), ...],
            "cmd":       [(page_url, field_name), ...],
            "xss":       [(page_url, field_name), ...],
            "pw_change": [(page_url, {"current": str|None, "new": str, "confirm": str}), ...],
        }
    """
    result: dict = {"sql": [], "cmd": [], "xss": [], "pw_change": []}
    seen_vuln: dict[str, set[tuple[str, str]]] = {
        "sql": set(), "cmd": set(), "xss": set()
    }
    seen_pw_urls: set[str] = set()

    for page_url, forms in (form_map or {}).items():
        for form in forms:
            classification = classify_form(form, page_url)
            for vuln, field_names in classification.items():
                for fname in field_names:
                    key = (page_url, fname)
                    if key not in seen_vuln[vuln]:
                        seen_vuln[vuln].add(key)
                        result[vuln].append(key)

            pw = _classify_pw_change_form(form, page_url)
            if pw and page_url not in seen_pw_urls:
                seen_pw_urls.add(page_url)
                result["pw_change"].append((page_url, pw))

    return result
