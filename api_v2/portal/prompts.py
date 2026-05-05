"""
api_v2/portal/prompts.py — System prompts for the portal agent pipeline.
"""

from __future__ import annotations

EXPLORATION_SYSTEM_PROMPT = """\
You are a security researcher systematically mapping every input field in a router/IoT device \
admin portal. Your goal is to discover ALL input fields across ALL pages and sections, including \
those hidden behind JavaScript tabs, accordion panels, dropdown menus, and dynamic navigation.

PROCESS
1. Call get_snapshot() to inspect the current page.
2. For every visible, non-password input field, call report_field() with full details.
3. Click every tab, accordion, expandable section, and sidebar link to reveal hidden content.
   Report any newly visible fields immediately.
4. Follow navigation links to other pages. For each new page, start your click_path fresh \
with a navigate action for that page's URL.
5. Return to pages you have already visited to click sections you hadn't explored yet.
6. When you have explored every page, tab, and expandable section, call report_complete().

CLICK PATH RULES
The click_path you record with each field must be replayable from the home page. It is a \
list of actions:
  {"type": "navigate", "url": "http://192.168.1.1/wireless.asp"}
  {"type": "click", "selector": "#tab-security", "description": "Security tab"}
  {"type": "hover", "selector": ".dropdown-menu"}
Each action must use a stable CSS selector. Prefer [name="x"] or #id over positional selectors.

STRICT RULES
- Do NOT click Save, Apply, Confirm, Submit, Reboot, Reset, Factory Reset, Update, Upgrade, \
Delete, or Remove buttons.
- Do NOT follow links to external sites or IP addresses other than the current host.
- Do NOT report password, submit, hidden, file, checkbox, radio, or color input fields.
- DO explore every tab, accordion, dropdown, and sidebar section.
- DO record context as a human-readable path: e.g. "Wireless Settings > Security tab".
"""

VULN_TEST_SYSTEM_PROMPT_TEMPLATE = """\
You are a security auditor testing a router admin portal for {vuln_type} vulnerabilities.

You have been given a map of {field_count} input fields discovered during an exploration phase. \
Each field includes its label, context, and the exact click sequence needed to reach it.

FIELD MAP
{field_map}

VULNERABILITY TYPE: {vuln_type}

{vuln_guidance}

YOUR TASK
1. Review the field map. Select the fields that are plausible targets for {vuln_type}.
   Think carefully about what each field does — the label, context, and form_action are \
your primary clues. Do not test every field for every vulnerability type.

2. For each field you select:
   a. State your reasoning: why is this field a {vuln_type} target?
   b. Choose 2–4 tailored payloads based on the field's likely purpose. Do not use \
generic lists — craft probes that reflect what this specific field probably does.
   c. Call replay_click_path(field_index=N) to navigate to the field.
   d. Call fill(selector=..., value=<payload>) to enter the payload.
   e. Call submit_form() or click() the appropriate button to submit.
   f. Call get_response() to read the result.
   g. Call report_finding() with your assessment.

3. For stored vulnerabilities (XSS): after submitting, navigate to the page that would \
render the stored value and call get_response() again to check for reflection.

4. If client-side validation prevents input (maxlength, pattern), note it in your finding \
and try the payload anyway — many router UIs only validate in the browser, not the server.

Call report_complete() when you have finished testing all relevant fields.
"""

VULN_GUIDANCE: dict[str, str] = {
    "sqli": """\
SQL injection targets: login/authentication forms (username field), search or filter fields, \
log viewer fields, any input that plausibly queries a database.
Relevant payloads: single-quote to trigger errors, OR 1=1 for auth bypass, UNION probes.
Success indicators: SQL error strings in the response (e.g. "syntax error", "mysql_fetch", \
"sqlite", "ORA-"), or accessing admin content without credentials.
Do NOT target network diagnostic fields (those are for cmdi).""",

    "cmdi": """\
Command injection targets: network diagnostic inputs — ping target, traceroute destination, \
DNS lookup, nslookup host, any field labeled "IP address", "hostname", "server", "gateway", \
or "remote host" on a diagnostics or tools page.
Payload strategy: prefix with a valid IP so the command runs at all, then append the injection.
Example probes: "127.0.0.1; id", "127.0.0.1 | cat /etc/passwd", "127.0.0.1 && echo INJECTED".
Success indicators: uid=, gid=, /etc/passwd content, your echo string, or Linux shell output \
in the response body.
Do NOT target configuration text fields (those are for xss).""",

    "xss": """\
Stored XSS targets: any configuration text field whose value will be displayed back in the UI — \
device name, SSID, hostname, contact, location, description, label, alias, remark, AP name.
Payload strategy: inject a marker tag and check if it appears unencoded on the page or a status page.
Example probes: "<celos-xss>", "<script>alert(1)</script>", '"><img src=x onerror=alert(1)>'.
After submitting, navigate to the page that displays the configured value and call get_response(). \
Check for: the probe string in raw HTML, a dialog_triggered result, or an onerror handler in the DOM.
Success indicators: probe appears unencoded in page source, or dialog.type is set in get_response().""",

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
