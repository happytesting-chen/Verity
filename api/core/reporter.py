"""
modules/reporter.py
Generates HTML and JSON audit reports.
"""

import os
import json
import logging
import html as _html

logger = logging.getLogger(__name__)


def _esc(value) -> str:
    """HTML-escape a value so it renders as text and cannot execute as markup."""
    return _html.escape(str(value) if value is not None else "")


SEVERITY_COLORS = {
    "CRITICAL": "#ff2d55",
    "HIGH": "#ff9500",
    "MEDIUM": "#ffcc00",
    "LOW": "#34c759",
    "INFO": "#636e72",
}


class ReportGenerator:
    def __init__(self, report_dir: str):
        self.report_dir = report_dir
        os.makedirs(report_dir, exist_ok=True)

    def generate(self, job_id: str, job: dict) -> str:
        html = self._build_html(job_id, job)
        path = os.path.join(self.report_dir, f"report_{job_id}.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        # Also save raw JSON
        json_path = os.path.join(self.report_dir, f"report_{job_id}.json")
        with open(json_path, "w") as f:
            json.dump(job, f, indent=2, default=str)
        logger.info("Report saved: %s", path)

    def _build_html(self, job_id: str, job: dict) -> str:
        target = job.get("target", "Unknown")
        results = job.get("results", {})
        timestamp = job.get("completed_at")

        vulns = results.get("vulnerabilities", {})
        ai = results.get("ai_analysis", {})
        scan = results.get("scan", {})
        exploits = results.get("exploits", {})
        cls = results.get("cls_compliance", {})
        static = results.get("static_analysis", {})

        findings = vulns.get("findings", [])
        hosts = scan.get("hosts", [])
        risk = ai.get("risk_score", 0)
        risk_color = "#ff2d55" if risk >= 70 else "#ff9500" if risk >= 40 else "#34c759"

        # Findings rows
        finding_rows = ""
        for f in findings:
            color = SEVERITY_COLORS.get(f.get("severity", "LOW"), "#636e72")
            finding_rows += f"""
            <tr>
                <td><span class="badge" style="background:{color}">{_esc(f.get('severity','?'))}</span></td>
                <td><code>{_esc(f.get('cve_id','N/A'))}</code></td>
                <td>{_esc(f.get('ip',''))}</td>
                <td>{_esc(f.get('description',''))}</td>
                <td>{_esc(f.get('cvss','N/A'))}</td>
                <td class="patch-cell">{_esc(f.get('patch',''))}</td>
            </tr>"""

        # Hosts table
        host_rows = ""
        for h in hosts:
            ports_str = ", ".join(_esc(p["port"]) for p in h.get("ports", []))
            host_rows += f"""
            <tr>
                <td>{_esc(h.get('ip',''))}</td>
                <td>{_esc(h.get('hostname',''))}</td>
                <td>{_esc(h.get('vendor',''))}</td>
                <td>{_esc(h.get('os',{}).get('name','Unknown'))}</td>
                <td><code>{ports_str}</code></td>
            </tr>"""

        # Exploit rows
        exploit_rows = ""
        for ex in (exploits or {}).get("tests", []):
            icon = "&#x2705;" if ex["confirmed"] else "&#x274C;"
            color = SEVERITY_COLORS.get(ex.get("severity", "INFO"), "#636e72")
            exploit_rows += f"""
            <tr>
                <td>{icon} {_esc(ex['test'])}</td>
                <td>{_esc(ex['ip'])}:{_esc(ex['port'])}</td>
                <td><span class="badge" style="background:{color}">{_esc(ex.get('severity',''))}</span></td>
                <td>{_esc(ex.get('detail',''))}</td>
            </tr>"""

        # AI section
        ai_raw = ai.get("raw_response", "")
        ai_html = (
            f"<pre class='ai-raw'>{_esc(ai_raw)}</pre>"
            if ai_raw
            else "<p>AI analysis used built-in engine.</p>"
        )
        summary = _esc(ai.get("summary", "N/A"))
        attack_paths_html = "".join(f"<li>{_esc(p)}</li>" for p in ai.get("attack_paths", []))
        recs_html = "".join(f"<li>{_esc(r)}</li>" for r in ai.get("recommendations", []))
        compliance_html = "".join(
            f"<li>{_esc(c)}</li>" for c in ai.get("compliance_notes", [])
        )

        # CLS Compliance provisions — returns (html, evidence_items)
        cls_provisions_html, cls_evidence = self._build_provisions_html(
            cls.get("provisions", []), cls.get("summary", {})
        )

        # Static Analysis provisions — returns (html, evidence_items)
        static_provisions_html, static_evidence = self._build_provisions_html(
            static.get("provisions", []) if static else [],
            static.get("summary", {}) if static else {},
        )

        # SP-151-5 test results — returns (html, evidence_groups)
        sp151_html, sp151_evidence = self._build_sp151_html(results)

        # Evidence appendix
        exploit_tests = (exploits or {}).get("tests", [])
        appendix_html = self._build_evidence_appendix_html(
            scan, sp151_evidence, cls_evidence, static_evidence, exploit_tests
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CLS(IoT) Audit Report — {_esc(target)}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Courier New',monospace;background:#0a0e1a;color:#c9d1d9;line-height:1.6}}
  .header{{background:linear-gradient(135deg,#0d1117,#161b22);padding:40px;border-bottom:2px solid #30363d}}
  .header h1{{color:#58a6ff;font-size:2em;letter-spacing:2px}}
  .header .meta{{color:#8b949e;margin-top:10px;font-size:.9em}}
  .container{{max-width:1400px;margin:0 auto;padding:30px}}
  .score-card{{display:flex;gap:20px;margin:30px 0;flex-wrap:wrap}}
  .score-box{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;flex:1;min-width:140px;text-align:center}}
  .score-box .num{{font-size:2.5em;font-weight:bold}}
  .score-box .lbl{{color:#8b949e;font-size:.8em;margin-top:5px}}
  .section{{background:#161b22;border:1px solid #30363d;border-radius:8px;margin:20px 0;overflow:hidden}}
  .section-header{{background:#21262d;padding:15px 20px;border-bottom:1px solid #30363d;display:flex;align-items:center;gap:10px}}
  .section-header h2{{color:#58a6ff;font-size:1.1em;letter-spacing:1px}}
  .section-body{{padding:20px;overflow-x:auto}}
  table{{width:100%;border-collapse:collapse;font-size:.85em}}
  th{{background:#0d1117;color:#58a6ff;padding:10px;text-align:left;border-bottom:2px solid #30363d}}
  td{{padding:8px 10px;border-bottom:1px solid #21262d;vertical-align:top}}
  tr:hover td{{background:#1c2128}}
  .badge{{display:inline-block;padding:2px 8px;border-radius:4px;font-size:.75em;font-weight:bold;color:#fff}}
  .badge-pass{{background:#238636}} .badge-fail{{background:#da3633}} .badge-warn{{background:#d29922}} .badge-manual{{background:#636e72}}
  code{{background:#0d1117;padding:2px 6px;border-radius:3px;color:#79c0ff;font-size:.85em}}
  .patch-cell{{color:#3fb950;font-size:.82em}}
  .ai-raw{{background:#0d1117;padding:20px;border-radius:6px;white-space:pre-wrap;word-break:break-word;color:#c9d1d9;font-size:.82em;max-height:600px;overflow-y:auto}}
  ul{{padding-left:20px}}
  li{{margin:6px 0;color:#c9d1d9}}
  .risk-meter{{text-align:center;padding:20px}}
  .risk-num{{font-size:4em;font-weight:bold;color:{risk_color}}}
  .footer{{text-align:center;padding:30px;color:#484f58;font-size:.8em}}
  .prov-row{{background:#161b22;border:1px solid #30363d;border-radius:6px;margin:8px 0;padding:12px 16px}}
  .prov-header{{display:flex;align-items:center;gap:10px;margin-bottom:6px}}
  .prov-id{{color:#58a6ff;font-weight:bold;min-width:60px;font-size:.85em}}
  .prov-title{{flex:1;font-weight:600;font-size:.88em}}
  .prov-detail{{font-size:.8em;color:#8b949e;margin:4px 0 4px 70px}}
  .prov-detail strong{{color:#c9d1d9}}
  .step-block{{background:#0d1117;border:1px solid #30363d;border-radius:5px;margin:6px 0;font-family:'Courier New',monospace;font-size:.78em;overflow:hidden}}
  .step-action{{padding:5px 10px;color:#79c0ff;border-bottom:1px solid #21262d;white-space:pre-wrap;word-break:break-word}}
  .step-response{{padding:5px 10px;color:#c9d1d9;white-space:pre-wrap;word-break:break-word;max-height:200px;overflow-y:auto}}
  .evidence-code{{background:#0d1117;border:1px solid #30363d;border-radius:4px;margin:4px 0;padding:6px 10px;font-family:'Courier New',monospace;font-size:.78em;color:#3fb950;white-space:pre-wrap;word-break:break-word;overflow-x:auto;overflow-y:auto;max-height:300px;display:block}}
  .step-verdict-pass{{padding:4px 10px;color:#3fb950;border-top:1px solid #21262d;font-size:.9em}}
  .step-verdict-fail{{padding:4px 10px;color:#da3633;border-top:1px solid #21262d;font-size:.9em}}
  .summary-bar{{display:flex;gap:15px;margin:15px 0;flex-wrap:wrap}}
  .summary-item{{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px 16px;text-align:center;min-width:80px}}
  .summary-item .val{{font-size:1.8em;font-weight:bold}} .summary-item .lbl{{font-size:.7em;color:#8b949e}}
  .group-header{{color:#58a6ff;font-size:.95em;font-weight:bold;margin:20px 0 8px;padding:8px 0;border-bottom:1px solid #30363d}}
  .appendix-test{{margin:16px 0;border:1px solid #30363d;border-radius:6px;overflow:hidden}}
  .appendix-test-header{{background:#21262d;padding:8px 14px;display:flex;align-items:center;gap:10px}}
  .appendix-test-id{{color:#58a6ff;font-weight:bold;font-size:.85em;min-width:60px}}
  .appendix-test-title{{color:#c9d1d9;font-size:.88em;font-weight:600}}
  .appendix-test-body{{padding:12px 14px;background:#161b22}}
  .appendix-label{{color:#636e72;font-size:.72em;letter-spacing:2px;margin-bottom:4px;margin-top:10px}}
  @media(max-width:768px){{.score-card{{flex-direction:column}}}}
</style>
</head>
<body>
<div class="header">
  <h1>&#9889; CSA CLS(IoT) LEVEL 4 ASSESSMENT REPORT</h1>
  <div class="meta">
    Target: <strong>{_esc(target)}</strong> &nbsp;|&nbsp;
    Job: <code>{_esc(job_id[:8])}</code> &nbsp;|&nbsp;
    Generated: {_esc(timestamp)} &nbsp;|&nbsp;
    AI Model: {_esc(ai.get('model','built-in'))}
  </div>
</div>

<div class="container">
  <!-- Score cards -->
  <div class="score-card">
    <div class="score-box">
      <div class="num" style="color:{risk_color}">{risk}</div>
      <div class="lbl">RISK SCORE /100</div>
    </div>
    <div class="score-box">
      <div class="num" style="color:#ff2d55">{vulns.get('critical',0)}</div>
      <div class="lbl">CRITICAL</div>
    </div>
    <div class="score-box">
      <div class="num" style="color:#ff9500">{vulns.get('high',0)}</div>
      <div class="lbl">HIGH</div>
    </div>
    <div class="score-box">
      <div class="num" style="color:#ffcc00">{vulns.get('medium',0)}</div>
      <div class="lbl">MEDIUM</div>
    </div>
    <div class="score-box">
      <div class="num" style="color:#34c759">{vulns.get('low',0)}</div>
      <div class="lbl">LOW</div>
    </div>
    <div class="score-box">
      <div class="num" style="color:#58a6ff">{len(hosts)}</div>
      <div class="lbl">HOSTS</div>
    </div>
  </div>

  <!-- §2.2 Hosts / Port Scan -->
  <div class="section">
    <div class="section-header"><h2>&#x1F5A5; §2.2 DISCOVERED HOSTS &amp; PORT SCAN ({len(hosts)})</h2></div>
    <div class="section-body">
      <table>
        <tr><th>IP Address</th><th>Hostname</th><th>Vendor</th><th>OS</th><th>Open Ports</th></tr>
        {host_rows or '<tr><td colspan="5">No hosts found</td></tr>'}
      </table>
    </div>
  </div>

  <!-- SP-151-5 Penetration Test Results (MTS §2.2–§2.9 order) -->
  <div class="section">
    <div class="section-header"><h2>&#x1F9EA; CCC SP-151-5 PENETRATION TEST RESULTS</h2></div>
    <div class="section-body">
      {sp151_html or '<p style="color:#8b949e">No SP-151-5 test data available.</p>'}
    </div>
  </div>

  <!-- CLS SP-151-4 Network Compliance -->
  <div class="section">
    <div class="section-header"><h2>&#x1F6E1; CLS(IoT) SP-151-4 NETWORK COMPLIANCE</h2></div>
    <div class="section-body">
      {cls_provisions_html or '<p style="color:#8b949e">No CLS compliance data available.</p>'}
    </div>
  </div>

  <!-- CLS SP-151-4 Static / Evidence-Based Analysis -->
  <div class="section">
    <div class="section-header"><h2>&#x1F50D; CLS(IoT) SP-151-4 STATIC / EVIDENCE-BASED ANALYSIS</h2></div>
    <div class="section-body">
      {static_provisions_html or '<p style="color:#8b949e">No static analysis data available.</p>'}
    </div>
  </div>

  <!-- AI Summary -->
  <div class="section">
    <div class="section-header"><h2>&#x1F916; AI SECURITY ASSESSMENT</h2></div>
    <div class="section-body">
      <p style="margin-bottom:15px;color:#e6edf3">{summary}</p>
      <h3 style="color:#58a6ff;margin:15px 0 8px">Attack Paths</h3>
      <ul>{attack_paths_html}</ul>
      <h3 style="color:#58a6ff;margin:15px 0 8px">Recommendations</h3>
      <ul>{recs_html}</ul>
      <h3 style="color:#58a6ff;margin:15px 0 8px">Compliance Notes</h3>
      <ul>{compliance_html}</ul>
      {ai_html}
    </div>
  </div>

  <!-- Vulnerabilities -->
  <div class="section">
    <div class="section-header"><h2>&#x1F534; VULNERABILITY FINDINGS ({vulns.get('total',0)})</h2></div>
    <div class="section-body">
      <table>
        <tr><th>Severity</th><th>CVE / ID</th><th>Host</th><th>Description</th><th>CVSS</th><th>Remediation</th></tr>
        {finding_rows or '<tr><td colspan="6" style="text-align:center;color:#3fb950">&#x2705; No vulnerabilities detected</td></tr>'}
      </table>
    </div>
  </div>

  <!-- Exploit Tests -->
  {f'''<div class="section">
    <div class="section-header"><h2>&#x1F9EA; EXPLOIT VALIDATION TESTS ({(exploits or {{}}).get("confirmed",0)}/{(exploits or {{}}).get("total",0)} confirmed)</h2></div>
    <div class="section-body">
      <table>
        <tr><th>Test</th><th>Target</th><th>Severity</th><th>Result</th></tr>
        {exploit_rows}
      </table>
    </div>
  </div>''' if exploits else ''}

  <!-- Detailed Evidence Appendix -->
  {appendix_html}
</div>

<div class="footer">
  Celos — CSA CLS(IoT) Level 4 Assessment Tool &nbsp;|&nbsp; For authorized testing only &nbsp;|&nbsp;
  Report ID: {_esc(job_id)} &nbsp;|&nbsp; {_esc(timestamp)}
</div>
</body>
</html>"""

    @staticmethod
    def _scan_evidence_html(scan: dict) -> str:
        """Render the nmap command and raw output as evidence blocks."""
        command = scan.get("command", "")
        raw_output = scan.get("raw_output", "")
        if not command and not raw_output:
            return ""
        parts = []
        if command:
            parts.append(
                f'<div class="appendix-label">COMMAND</div>'
                f'<pre class="evidence-code" style="color:#79c0ff">{_esc(command)}</pre>'
            )
        if raw_output:
            parts.append(
                f'<div class="appendix-label">OUTPUT</div>'
                f'<pre class="evidence-code" style="color:#c9d1d9;max-height:500px;overflow-y:auto">{_esc(raw_output)}</pre>'
            )
        return "".join(parts)

    @staticmethod
    def _steps_html(steps: list) -> str:
        """Render test_steps as verifiable evidence blocks."""
        if not steps:
            return ""
        html = '<div style="margin-top:8px"><div class="appendix-label">EVIDENCE STEPS</div>'
        for s in steps:
            action = s.get("action", "")
            response = s.get("response", "")
            verdict = s.get("verdict", "")
            verdict_cls = (
                "step-verdict-fail"
                if verdict.startswith(("FAIL", "WARN"))
                else "step-verdict-pass"
            )
            verdict_block = (
                f'<div class="{verdict_cls}">{_esc(verdict)}</div>' if verdict else ""
            )
            html += (
                f'<div class="step-block">'
                f'<div class="step-action">&#x2192; {_esc(action)}</div>'
                f'<div class="step-response">&#x2190; {_esc(response)}</div>'
                f"{verdict_block}"
                f"</div>"
            )
        html += "</div>"
        return html

    @staticmethod
    def _result_badge(result: str) -> str:
        """Return an HTML badge span for a provision result."""
        cls_map = {
            "PASS": "badge-pass",
            "FAIL": "badge-fail",
            "WARNING": "badge-warn",
            "MANUAL": "badge-manual",
        }
        css = cls_map.get(result, "badge-manual")
        return f'<span class="badge {css}">{result}</span>'

    def _build_provisions_html(
        self, provisions: list, summary: dict
    ) -> tuple[str, list]:
        """
        Build HTML for a list of CLS provisions with summary bar.
        Returns (html, evidence_items) where evidence_items is a list of dicts:
          {"id": ..., "title": ..., "evidence": [...], "steps": [...]}
        """
        if not provisions:
            return "", []

        total = summary.get("total", len(provisions))
        passed = summary.get("passed", 0)
        failed = summary.get("failed", 0)
        warning = summary.get("warning", 0)
        manual = summary.get("manual", 0)
        pct = summary.get("compliance_pct", 0)
        pct_color = "#3fb950" if pct >= 80 else "#d29922" if pct >= 50 else "#da3633"

        html = f"""
        <div class="summary-bar">
          <div class="summary-item"><div class="val" style="color:{pct_color}">{pct}%</div><div class="lbl">COMPLIANCE</div></div>
          <div class="summary-item"><div class="val" style="color:#3fb950">{passed}</div><div class="lbl">PASSED</div></div>
          <div class="summary-item"><div class="val" style="color:#da3633">{failed}</div><div class="lbl">FAILED</div></div>
          <div class="summary-item"><div class="val" style="color:#d29922">{warning}</div><div class="lbl">WARNING</div></div>
          <div class="summary-item"><div class="val" style="color:#636e72">{manual}</div><div class="lbl">MANUAL</div></div>
          <div class="summary-item"><div class="val" style="color:#58a6ff">{total}</div><div class="lbl">TOTAL</div></div>
        </div>"""

        # Sort: FAIL first, then WARNING, MANUAL, PASS
        priority = {"FAIL": 0, "WARNING": 1, "MANUAL": 2, "PASS": 3}
        sorted_provs = sorted(
            provisions, key=lambda p: priority.get(p.get("result", ""), 9)
        )

        evidence_items = []
        for p in sorted_provs:
            badge = self._result_badge(p.get("result", "MANUAL"))
            prov_id = p.get("provision", "")
            title = p.get("title", "")
            issues_html = ""
            for issue in p.get("issues", []):
                issues_html += f'<div class="prov-detail" style="color:#da3633">&#x26A0; {_esc(issue)}</div>'
            remediation_html = ""
            for rem in p.get("remediation", []):
                remediation_html += f'<div class="prov-detail" style="color:#d29922">&#x1F527; {_esc(rem)}</div>'
            ref = p.get("reference", "")
            ref_html = (
                f'<div class="prov-detail" style="color:#636e72;font-style:italic">{_esc(ref)}</div>'
                if ref
                else ""
            )

            html += f"""
            <div class="prov-row">
              <div class="prov-header">
                <span class="prov-id">{_esc(prov_id)}</span>
                <span class="prov-title">{_esc(title)}</span>
                {badge}
              </div>
              {issues_html}{remediation_html}{ref_html}
            </div>"""

            # Collect evidence for appendix
            steps = p.get("test_steps", [])
            evidence = p.get("evidence", [])
            if evidence or steps:
                evidence_items.append(
                    {
                        "id": prov_id,
                        "title": title,
                        "evidence": evidence,
                        "steps": steps,
                    }
                )

        return html, evidence_items

    def _build_sp151_html(self, results: dict) -> tuple[str, list]:
        """
        Build HTML for SP-151-5 penetration test results.
        Returns (html, evidence_groups) where evidence_groups is a list of dicts:
          {"group": group_label, "checks": [{"id":..., "title":..., "evidence":[...], "steps":[...]}, ...]}
        """
        groups = [
            ("2.2 — Ports and Services", [
                "mts_2_2_1_open_ports", "mts_2_2_2_known_exploits",
            ]),
            ("2.3 — Firmware", [
                "mts_2_3_1_firmware_retrieval", "mts_2_3_2_account_audit", "mts_2_3_3_process_audit",
            ]),
            ("2.4 — Firmware Updates", [
                "mts_2_4_1_channel_security", "mts_2_4_2_downgrade_protection", "mts_2_4_3_signature_verify",
                "mts_2_4_4_tampered_firmware", "mts_2_4_5_firmware_encryption",
            ]),
            ("2.5 — Communications", [
                "mts_2_5_1_secure_protocols", "mts_2_5_2_mgmt_encryption",
                "mts_2_5_3_heartbleed", "mts_2_5_3_poodle", "mts_2_5_4_telemetry",
            ]),
            ("2.6 — Configuration Portal", [
                "mts_2_6_1_endpoint_discovery", "mts_2_6_2_auth_bypass", "mts_2_6_3_sql_injection",
                "mts_2_6_4_command_injection", "mts_2_6_5_session_security", "mts_2_6_6_xss",
            ]),
            ("2.7 — Mobile Application", [
                "mts_2_7_1_mobile_app_binary", "mts_2_7_2_mobile_app_data_storage",
                "mts_2_7_3_mobile_app_network_security", "mts_2_7_4_mobile_app_authentication",
                "mts_2_7_5_mobile_app_platform_interaction", "mts_2_7_6_mobile_app_code_quality",
            ]),
            ("2.8 — Authentication", [
                "mts_2_8_1_brute_force", "mts_2_8_3_breach_corpus",
            ]),
            ("2.9 — Other Attacks", [
                "mts_2_9_1_physical_tamper_resistance", "mts_2_9_2_sca_and_fault_injection",
                "mts_2_9_3_jtag_debug_port_testing", "mts_2_9_3_uart_serial_console_testing",
                "mts_2_9_4_unnecessary_exposed_physical_interfaces", "mts_2_9_5_usb_attack_surface_testing",
            ]),
            ("2.10 — Wireless / Access Control", [
                "mts_2_10_1_wps_pin", "mts_2_10_2_disabled_services",
                "mts_2_10_3_password_complexity", "mts_2_10_4_wlan_isolation",
            ]),
        ]

        all_checks = []
        for _, keys in groups:
            for k in keys:
                check = results.get(k)
                if check:
                    all_checks.append(check)

        if not all_checks:
            return "", []

        # Summary
        counts = {"PASS": 0, "FAIL": 0, "WARNING": 0, "MANUAL": 0}
        for c in all_checks:
            r = c.get("result", "MANUAL")
            counts[r] = counts.get(r, 0) + 1
        total = len(all_checks)
        passed = counts["PASS"]
        pct = round(passed / max(total, 1) * 100)
        pct_color = "#3fb950" if pct >= 80 else "#d29922" if pct >= 50 else "#da3633"

        html = f"""
        <div class="summary-bar">
          <div class="summary-item"><div class="val" style="color:{pct_color}">{pct}%</div><div class="lbl">PASS RATE</div></div>
          <div class="summary-item"><div class="val" style="color:#3fb950">{counts['PASS']}</div><div class="lbl">PASSED</div></div>
          <div class="summary-item"><div class="val" style="color:#da3633">{counts['FAIL']}</div><div class="lbl">FAILED</div></div>
          <div class="summary-item"><div class="val" style="color:#d29922">{counts['WARNING']}</div><div class="lbl">WARNING</div></div>
          <div class="summary-item"><div class="val" style="color:#636e72">{counts['MANUAL']}</div><div class="lbl">MANUAL</div></div>
          <div class="summary-item"><div class="val" style="color:#58a6ff">{total}</div><div class="lbl">TOTAL</div></div>
        </div>"""

        evidence_groups = []
        for group_label, keys in groups:
            checks = [results.get(k) for k in keys if results.get(k)]
            if not checks:
                continue
            html += f'<div class="group-header">{group_label}</div>'
            group_ev_checks = []
            for c in checks:
                badge = self._result_badge(c.get("result", "MANUAL"))
                test_id = c.get("test_id", "")
                title = c.get("title", "")
                issues_html = ""
                for issue in c.get("issues", []):
                    issues_html += f'<div class="prov-detail" style="color:#da3633">&#x26A0; {_esc(issue)}</div>'
                remediation_html = ""
                for rem in c.get("remediation", []):
                    remediation_html += f'<div class="prov-detail" style="color:#d29922">&#x1F527; {_esc(rem)}</div>'
                ref = c.get("reference", "")
                ref_html = (
                    f'<div class="prov-detail" style="color:#636e72;font-style:italic">{_esc(ref)}</div>'
                    if ref
                    else ""
                )

                evidence_html = ""
                for ev in c.get("evidence", []):
                    evidence_html += f'<div class="appendix-label">EVIDENCE</div><pre class="evidence-code">{_esc(ev)}</pre>'
                steps_html = self._steps_html(c.get("test_steps", []))

                html += f"""
                <div class="prov-row">
                  <div class="prov-header">
                    <span class="prov-id">{_esc(test_id)}</span>
                    <span class="prov-title">{_esc(title)}</span>
                    {badge}
                  </div>
                  {issues_html}{remediation_html}{ref_html}{evidence_html}{steps_html}
                </div>"""

                # Collect for appendix (kept for CLS/static/exploit use; SP-151-5 appendix removed)
                steps = c.get("test_steps", [])
                evidence = c.get("evidence", [])
                if evidence or steps:
                    group_ev_checks.append(
                        {
                            "id": test_id,
                            "title": title,
                            "evidence": evidence,
                            "steps": steps,
                        }
                    )

            if group_ev_checks:
                evidence_groups.append(
                    {"group": group_label, "checks": group_ev_checks}
                )

        return html, evidence_groups

    def _build_evidence_appendix_html(
        self,
        scan: dict,
        sp151_evidence: list,
        cls_evidence: list,
        static_evidence: list,
        exploit_tests: list | None = None,
    ) -> str:
        """
        Build the Detailed Evidence Appendix section at the bottom of the report.
        SP-151-5 evidence is now inline under each check, so the appendix covers:
        Port scan → SP-151-4 Network → SP-151-4 Static → Exploit Validation
        """
        exploit_tests = exploit_tests or []
        exploit_with_steps = [t for t in exploit_tests if t.get("test_steps")]

        has_scan = scan.get("command") or scan.get("raw_output")
        has_cls = bool(cls_evidence)
        has_static = bool(static_evidence)
        has_exploit = bool(exploit_with_steps)

        if not (has_scan or has_cls or has_static or has_exploit):
            return ""

        body = ""

        # Port scan evidence
        if has_scan:
            scan_ev = self._scan_evidence_html(scan)
            body += f"""
            <div class="appendix-test">
              <div class="appendix-test-header">
                <span class="appendix-test-id">§2.2</span>
                <span class="appendix-test-title">Port Scan — nmap</span>
              </div>
              <div class="appendix-test-body">{scan_ev}</div>
            </div>"""

        # SP-151-4 Network Compliance evidence
        if cls_evidence:
            body += '<div class="group-header" style="margin-top:24px">SP-151-4 Network Compliance</div>'
            for item in cls_evidence:
                ev_html = ""
                for ev in item.get("evidence", []):
                    ev_html += f'<pre class="evidence-code">{_esc(ev)}</pre>'
                steps_html = self._steps_html(item.get("steps", []))
                body += f"""
                <div class="appendix-test">
                  <div class="appendix-test-header">
                    <span class="appendix-test-id">{_esc(item['id'])}</span>
                    <span class="appendix-test-title">{_esc(item['title'])}</span>
                  </div>
                  <div class="appendix-test-body">{ev_html}{steps_html}</div>
                </div>"""

        # SP-151-4 Static Analysis evidence
        if static_evidence:
            body += '<div class="group-header" style="margin-top:24px">SP-151-4 Static Analysis</div>'
            for item in static_evidence:
                ev_html = ""
                for ev in item.get("evidence", []):
                    ev_html += f'<pre class="evidence-code">{_esc(ev)}</pre>'
                steps_html = self._steps_html(item.get("steps", []))
                body += f"""
                <div class="appendix-test">
                  <div class="appendix-test-header">
                    <span class="appendix-test-id">{_esc(item['id'])}</span>
                    <span class="appendix-test-title">{_esc(item['title'])}</span>
                  </div>
                  <div class="appendix-test-body">{ev_html}{steps_html}</div>
                </div>"""

        # Exploit validation evidence
        if exploit_with_steps:
            body += '<div class="group-header" style="margin-top:24px">Exploit Validation</div>'
            for t in exploit_with_steps:
                test_name = t.get("test", "")
                ip = t.get("ip", "")
                port = t.get("port", 0)
                detail = t.get("detail", "")
                ev_str = t.get("evidence", "")
                steps_html = self._steps_html(t.get("test_steps", []))
                ev_html = (
                    f'<pre class="evidence-code">{_esc(ev_str)}</pre>'
                    if ev_str
                    else ""
                )
                target_str = f"{ip}:{port}" if port else ip
                body += f"""
                <div class="appendix-test">
                  <div class="appendix-test-header">
                    <span class="appendix-test-id" style="min-width:120px">{_esc(test_name)}</span>
                    <span class="appendix-test-title">{_esc(target_str)} — {_esc(detail)}</span>
                  </div>
                  <div class="appendix-test-body">{ev_html}{steps_html}</div>
                </div>"""

        return f"""
  <div class="section">
    <div class="section-header"><h2>&#x1F4CB; DETAILED EVIDENCE APPENDIX</h2></div>
    <div class="section-body">{body}</div>
  </div>"""
