"""
modules/reporter.py
Generates HTML and JSON pentest reports.
"""

import os
import json
import logging
from datetime import datetime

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
        for ex in exploits.get("tests", []):
            icon = "✅" if ex["confirmed"] else "❌"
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
  code{{background:#0d1117;padding:2px 6px;border-radius:3px;color:#79c0ff;font-size:.85em}}
  .patch-cell{{color:#3fb950;font-size:.82em}}
  .ai-raw{{background:#0d1117;padding:20px;border-radius:6px;white-space:pre-wrap;word-break:break-word;color:#c9d1d9;font-size:.82em;max-height:600px;overflow-y:auto}}
  ul{{padding-left:20px}}
  li{{margin:6px 0;color:#c9d1d9}}
  .risk-meter{{text-align:center;padding:20px}}
  .risk-num{{font-size:4em;font-weight:bold;color:{risk_color}}}
  .footer{{text-align:center;padding:30px;color:#484f58;font-size:.8em}}
  @media(max-width:768px){{.score-card{{flex-direction:column}}}}
</style>
</head>
<body>
<div class="header">
  <h1>⚡ IoT/ROUTER PENETRATION TEST REPORT</h1>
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

  <!-- AI Summary -->
  <div class="section">
    <div class="section-header"><h2>🤖 AI SECURITY ASSESSMENT</h2></div>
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
    <div class="section-header"><h2>🔴 VULNERABILITY FINDINGS ({vulns.get('total',0)})</h2></div>
    <div class="section-body">
      <table>
        <tr><th>Severity</th><th>CVE / ID</th><th>Host</th><th>Description</th><th>CVSS</th><th>Remediation</th></tr>
        {finding_rows or '<tr><td colspan="6" style="text-align:center;color:#3fb950">✅ No vulnerabilities detected</td></tr>'}
      </table>
    </div>
  </div>

  <!-- Exploit Tests -->
  {f'''<div class="section">
    <div class="section-header"><h2>🧪 EXPLOIT VALIDATION TESTS ({exploits.get("confirmed",0)}/{exploits.get("total",0)} confirmed)</h2></div>
    <div class="section-body">
      <table>
        <tr><th>Test</th><th>Target</th><th>Severity</th><th>Result</th></tr>
        {exploit_rows}
      </table>
    </div>
  </div>''' if exploits else ''}

  <!-- Hosts -->
  <div class="section">
    <div class="section-header"><h2>🖥️ DISCOVERED HOSTS ({len(hosts)})</h2></div>
    <div class="section-body">
      <table>
        <tr><th>IP Address</th><th>Hostname</th><th>Vendor</th><th>OS</th><th>Open Ports</th></tr>
        {host_rows or '<tr><td colspan="5">No hosts found</td></tr>'}
      </table>
    </div>
  </div>
</div>

<div class="footer">
  IoT PenTest Tool &nbsp;|&nbsp; For authorized testing only &nbsp;|&nbsp;
  Report ID: {job_id} &nbsp;|&nbsp; {timestamp}
</div>
</body>
</html>"""
