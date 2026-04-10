"""
modules/reporter.py
Generates HTML and JSON pentest reports.
"""

import os
import json
import logging

logger = logging.getLogger(__name__)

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
                <td><span class="badge" style="background:{color}">{f.get('severity','?')}</span></td>
                <td><code>{f.get('cve_id','N/A')}</code></td>
                <td>{f.get('ip','')}</td>
                <td>{f.get('description','')}</td>
                <td>{f.get('cvss','N/A')}</td>
                <td class="patch-cell">{f.get('patch','')}</td>
            </tr>"""

        # Hosts table
        host_rows = ""
        for h in hosts:
            ports_str = ", ".join(str(p["port"]) for p in h.get("ports", []))
            host_rows += f"""
            <tr>
                <td>{h.get('ip','')}</td>
                <td>{h.get('hostname','')}</td>
                <td>{h.get('vendor','')}</td>
                <td>{h.get('os',{}).get('name','Unknown')}</td>
                <td><code>{ports_str}</code></td>
            </tr>"""

        # Exploit rows
        exploit_rows = ""
        for ex in (exploits or {}).get("tests", []):
            icon = "&#x2705;" if ex["confirmed"] else "&#x274C;"
            color = SEVERITY_COLORS.get(ex.get("severity", "INFO"), "#636e72")
            exploit_rows += f"""
            <tr>
                <td>{icon} {ex['test']}</td>
                <td>{ex['ip']}:{ex['port']}</td>
                <td><span class="badge" style="background:{color}">{ex.get('severity','')}</span></td>
                <td>{ex.get('detail','')}</td>
            </tr>"""

        # AI section
        ai_raw = ai.get("raw_response", "")
        ai_html = (
            f"<pre class='ai-raw'>{ai_raw}</pre>"
            if ai_raw
            else "<p>AI analysis used built-in engine.</p>"
        )
        summary = ai.get("summary", "N/A")
        attack_paths_html = "".join(f"<li>{p}</li>" for p in ai.get("attack_paths", []))
        recs_html = "".join(f"<li>{r}</li>" for r in ai.get("recommendations", []))
        compliance_html = "".join(
            f"<li>{c}</li>" for c in ai.get("compliance_notes", [])
        )

        # CLS Compliance provisions
        cls_provisions_html = self._build_provisions_html(
            cls.get("provisions", []), cls.get("summary", {})
        )

        # Static Analysis provisions
        static_provisions_html = self._build_provisions_html(
            static.get("provisions", []) if static else [],
            static.get("summary", {}) if static else {},
        )

        # SP-151-5 test results
        sp151_html = self._build_sp151_html(results)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>PenTest Report — {target}</title>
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
  .step-block{{background:#0d1117;border:1px solid #30363d;border-radius:5px;margin:6px 0 6px 70px;font-family:'Courier New',monospace;font-size:.78em;overflow:hidden}}
  .step-action{{padding:5px 10px;color:#79c0ff;border-bottom:1px solid #21262d}}
  .step-response{{padding:5px 10px;color:#c9d1d9;white-space:pre-wrap;word-break:break-all}}
  .step-verdict-pass{{padding:4px 10px;color:#3fb950;border-top:1px solid #21262d;font-size:.9em}}
  .step-verdict-fail{{padding:4px 10px;color:#da3633;border-top:1px solid #21262d;font-size:.9em}}
  .summary-bar{{display:flex;gap:15px;margin:15px 0;flex-wrap:wrap}}
  .summary-item{{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px 16px;text-align:center;min-width:80px}}
  .summary-item .val{{font-size:1.8em;font-weight:bold}} .summary-item .lbl{{font-size:.7em;color:#8b949e}}
  .group-header{{color:#58a6ff;font-size:.95em;font-weight:bold;margin:20px 0 8px;padding:8px 0;border-bottom:1px solid #30363d}}
  @media(max-width:768px){{.score-card{{flex-direction:column}}}}
</style>
</head>
<body>
<div class="header">
  <h1>&#9889; CSA CLS(IoT) LEVEL 4 ASSESSMENT REPORT</h1>
  <div class="meta">
    Target: <strong>{target}</strong> &nbsp;|&nbsp;
    Job: <code>{job_id[:8]}</code> &nbsp;|&nbsp;
    Generated: {timestamp} &nbsp;|&nbsp;
    AI Model: {ai.get('model','built-in')}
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

  <!-- CLS Network Compliance (SP-151-4) -->
  <div class="section">
    <div class="section-header"><h2>&#x1F6E1; CLS(IoT) SP-151-4 NETWORK COMPLIANCE</h2></div>
    <div class="section-body">
      {cls_provisions_html or '<p style="color:#8b949e">No CLS compliance data available.</p>'}
    </div>
  </div>

  <!-- Static Analysis (SP-151-4 non-network provisions) -->
  <div class="section">
    <div class="section-header"><h2>&#x1F50D; CLS(IoT) SP-151-4 STATIC / EVIDENCE-BASED ANALYSIS</h2></div>
    <div class="section-body">
      {static_provisions_html or '<p style="color:#8b949e">No static analysis data available.</p>'}
    </div>
  </div>

  <!-- SP-151-5 Penetration Test Results -->
  <div class="section">
    <div class="section-header"><h2>&#x1F9EA; SP-151-5 PENETRATION TEST RESULTS</h2></div>
    <div class="section-body">
      {sp151_html or '<p style="color:#8b949e">No SP-151-5 test data available.</p>'}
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

  <!-- Hosts -->
  <div class="section">
    <div class="section-header"><h2>&#x1F5A5; DISCOVERED HOSTS ({len(hosts)})</h2></div>
    <div class="section-body">
      <table>
        <tr><th>IP Address</th><th>Hostname</th><th>Vendor</th><th>OS</th><th>Open Ports</th></tr>
        {host_rows or '<tr><td colspan="5">No hosts found</td></tr>'}
      </table>
    </div>
  </div>
</div>

<div class="footer">
  Verity — CSA CLS(IoT) Level 4 Assessment Tool &nbsp;|&nbsp; For authorized testing only &nbsp;|&nbsp;
  Report ID: {job_id} &nbsp;|&nbsp; {timestamp}
</div>
</body>
</html>"""

    @staticmethod
    def _steps_html(steps: list) -> str:
        """Render test_steps as verifiable evidence blocks."""
        if not steps:
            return ""
        html = '<div style="margin-left:70px;margin-top:8px"><div style="color:#636e72;font-size:.72em;letter-spacing:2px;margin-bottom:4px">EVIDENCE STEPS</div>'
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
                f'<div class="{verdict_cls}">{verdict}</div>' if verdict else ""
            )
            html += (
                f'<div class="step-block">'
                f'<div class="step-action">&#x2192; {action}</div>'
                f'<div class="step-response">&#x2190; {response}</div>'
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

    def _build_provisions_html(self, provisions: list, summary: dict) -> str:
        """Build HTML for a list of CLS provisions with summary bar."""
        if not provisions:
            return ""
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

        for p in sorted_provs:
            badge = self._result_badge(p.get("result", "MANUAL"))
            issues_html = ""
            for issue in p.get("issues", []):
                issues_html += f'<div class="prov-detail" style="color:#da3633">&#x26A0; {issue}</div>'
            evidence_html = ""
            for ev in p.get("evidence", []):
                evidence_html += (
                    f'<div class="prov-detail" style="color:#3fb950">{ev}</div>'
                )
            remediation_html = ""
            for rem in p.get("remediation", []):
                remediation_html += f'<div class="prov-detail" style="color:#d29922">&#x1F527; {rem}</div>'
            ref = p.get("reference", "")
            ref_html = (
                f'<div class="prov-detail" style="color:#636e72;font-style:italic">{ref}</div>'
                if ref
                else ""
            )

            steps_html = self._steps_html(p.get("test_steps", []))
            html += f"""
            <div class="prov-row">
              <div class="prov-header">
                <span class="prov-id">{p.get('provision','')}</span>
                <span class="prov-title">{p.get('title','')}</span>
                {badge}
              </div>
              {issues_html}{evidence_html}{steps_html}{remediation_html}{ref_html}
            </div>"""

        return html

    def _build_sp151_html(self, results: dict) -> str:
        """Build HTML for SP-151-5 penetration test results."""
        groups = [
            ("Port & Service Tests (§2.2 / §2.8)", ["ps2", "ps3", "ps4"]),
            ("Firmware Analysis (§2.3)", ["fw2", "fw3"]),
            ("Firmware Update (§2.4)", ["fu1", "fu2", "fu3", "fu4", "fu5"]),
            ("Communications (§2.5)", ["co1", "co2", "co3", "co4_co5"]),
            (
                "Portal / Web Interface (§2.6)",
                ["cp1", "cp2", "cp3_cp4", "cp5", "cp6", "cp7"],
            ),
            ("Authentication (§2.8 / §2.10)", ["au1", "au2_au3_au4", "au5", "au6"]),
            ("Mobile Application (§2.7)", ["ma1", "ma2", "ma3", "ma4", "ma5", "ma6"]),
            (
                "Other Attacks — Physical / Hardware (§2.9)",
                ["oa1", "oa2", "oa3", "oa4", "oa5"],
            ),
        ]

        all_checks = []
        for _, keys in groups:
            for k in keys:
                check = results.get(k)
                if check:
                    all_checks.append(check)

        if not all_checks:
            return ""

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

        for group_label, keys in groups:
            checks = [results.get(k) for k in keys if results.get(k)]
            if not checks:
                continue
            html += f'<div class="group-header">{group_label}</div>'
            for c in checks:
                badge = self._result_badge(c.get("result", "MANUAL"))
                test_id = c.get("test_id", "")
                title = c.get("title", "")
                issues_html = ""
                for issue in c.get("issues", []):
                    issues_html += f'<div class="prov-detail" style="color:#da3633">&#x26A0; {issue}</div>'
                evidence_html = ""
                for ev in c.get("evidence", []):
                    evidence_html += (
                        f'<div class="prov-detail" style="color:#3fb950">{ev}</div>'
                    )
                remediation_html = ""
                for rem in c.get("remediation", []):
                    remediation_html += f'<div class="prov-detail" style="color:#d29922">&#x1F527; {rem}</div>'
                ref = c.get("reference", "")
                ref_html = (
                    f'<div class="prov-detail" style="color:#636e72;font-style:italic">{ref}</div>'
                    if ref
                    else ""
                )

                steps_html = self._steps_html(c.get("test_steps", []))
                html += f"""
                <div class="prov-row">
                  <div class="prov-header">
                    <span class="prov-id">{test_id}</span>
                    <span class="prov-title">{title}</span>
                    {badge}
                  </div>
                  {issues_html}{evidence_html}{steps_html}{remediation_html}{ref_html}
                </div>"""

        return html
