"""
modules/ai_engine.py
AI analysis using Ollama (local GPU) with fallback to rule-based analysis.
Supports: llama3, mistral, phi3, codellama, etc.
"""

import json
import logging
import urllib.request
import urllib.error
from typing import Any

logger = logging.getLogger(__name__)

OLLAMA_BASE  = "http://localhost:11434"
PREFERRED_MODELS = ["llama3", "mistral", "phi3", "gemma2", "llama2"]

SYSTEM_PROMPT = """You are an expert IoT and router penetration tester and security researcher.
You analyze network scan results and vulnerability findings and provide:
1. Clear, actionable security assessments
2. Severity-ranked vulnerability explanations
3. Specific, practical patch and remediation steps
4. Attack path analysis (how an attacker could chain vulnerabilities)
5. Compliance notes (e.g., NIST, OWASP IoT Top 10)

Always structure your responses with clear sections. Be technical but practical.
For each finding, explain: WHY it's dangerous, HOW it can be exploited, and HOW to fix it.
"""


class AIEngine:
    def __init__(self):
        self._model = None
        self._available = None

    # ── Availability ──────────────────────────────────────────────────────────
    def is_available(self) -> bool:
        if self._available is not None:
            return self._available
        try:
            req  = urllib.request.Request(f"{OLLAMA_BASE}/api/tags")
            resp = urllib.request.urlopen(req, timeout=3)
            data = json.loads(resp.read())
            models = [m["name"].split(":")[0] for m in data.get("models", [])]
            for preferred in PREFERRED_MODELS:
                if preferred in models:
                    self._model = preferred
                    break
            if not self._model and models:
                self._model = models[0]
            self._available = bool(self._model)
            logger.info("Ollama available, using model: %s", self._model)
        except Exception as exc:
            logger.warning("Ollama not available: %s", exc)
            self._available = False
        return self._available

    def get_model(self) -> str:
        self.is_available()
        return self._model or "N/A"

    # ── Core LLM call ─────────────────────────────────────────────────────────
    def _call_ollama(self, prompt: str, system: str = SYSTEM_PROMPT,
                     max_tokens: int = 2048) -> str:
        payload = json.dumps({
            "model":   self._model,
            "prompt":  prompt,
            "system":  system,
            "stream":  False,
            "options": {"num_predict": max_tokens, "temperature": 0.3}
        }).encode()
        req = urllib.request.Request(
            f"{OLLAMA_BASE}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        resp = urllib.request.urlopen(req, timeout=120)
        data = json.loads(resp.read())
        return data.get("response", "")

    # ── Main analysis ─────────────────────────────────────────────────────────
    def analyze(self, audit_results: dict) -> dict:
        vulns    = audit_results.get("vulnerabilities", {})
        scan     = audit_results.get("scan", {})
        findings = vulns.get("findings", [])
        target   = audit_results.get("target", "unknown")

        # Build rule-based analysis regardless (always returned)
        rule_analysis = self._rule_based_analysis(audit_results)

        if not self.is_available() or not findings:
            return {
                "provider":         "rule-based",
                "model":            "built-in",
                "summary":          rule_analysis["summary"],
                "attack_paths":     rule_analysis["attack_paths"],
                "risk_score":       rule_analysis["risk_score"],
                "recommendations":  rule_analysis["recommendations"],
                "compliance_notes": rule_analysis["compliance_notes"],
                "raw_response":     None,
            }

        # Construct compact prompt
        findings_text = "\n".join(
            f"- [{f['severity']}] {f.get('cve_id','MISC')} | {f['description']} "
            f"(CVSS {f.get('cvss', 'N/A')})"
            for f in findings[:20]
        )
        services_text = ", ".join(
            f"{s['service']}:{s['port']}"
            for s in audit_results.get("enumeration", {}).get("services", [])[:15]
        )
        host_count = len(scan.get("hosts", []))
        os_info    = ", ".join(
            h.get("os", {}).get("name", "unknown")
            for h in scan.get("hosts", []) if h.get("os")
        ) or "unknown"

        prompt = f"""## PENTEST AUDIT RESULTS
Target: {target}
Hosts: {host_count}
OS: {os_info}
Open Services: {services_text}

## VULNERABILITIES FOUND ({vulns.get('total', 0)} total)
Critical: {vulns.get('critical', 0)} | High: {vulns.get('high', 0)} | \
Medium: {vulns.get('medium', 0)} | Low: {vulns.get('low', 0)}

{findings_text}

## YOUR TASK
Provide a professional penetration test analysis with:
1. **Executive Summary** (3-4 sentences, risk level: CRITICAL/HIGH/MEDIUM/LOW)
2. **Top 3 Most Dangerous Findings** with exploitation scenarios
3. **Attack Chain Analysis** (how an attacker could pivot through these vulnerabilities)
4. **Prioritized Remediation Roadmap** (immediate/short-term/long-term actions)
5. **OWASP IoT Top 10 Mapping** for applicable findings
6. **Overall Risk Score** (0-100) with justification
"""
        try:
            raw = self._call_ollama(prompt)
            return {
                "provider":         "ollama",
                "model":            self._model,
                "summary":          rule_analysis["summary"],
                "attack_paths":     rule_analysis["attack_paths"],
                "risk_score":       rule_analysis["risk_score"],
                "recommendations":  rule_analysis["recommendations"],
                "compliance_notes": rule_analysis["compliance_notes"],
                "raw_response":     raw,
            }
        except Exception as exc:
            logger.error("Ollama call failed: %s", exc)
            return {**rule_analysis, "provider": "rule-based-fallback",
                    "model": "built-in", "raw_response": None}

    # ── Ad-hoc query ──────────────────────────────────────────────────────────
    def query(self, question: str, context: dict | None = None) -> str:
        if not self.is_available():
            return self._rule_based_query(question)
        ctx_str = ""
        if context:
            vulns = context.get("vulnerabilities", {})
            ctx_str = (
                f"\n\nContext — Target: {context.get('target')}, "
                f"Findings: {vulns.get('total', 0)} "
                f"(Critical: {vulns.get('critical', 0)})"
            )
        try:
            return self._call_ollama(question + ctx_str)
        except Exception as exc:
            return f"AI query failed: {exc}"

    # ── Rule-based fallback ───────────────────────────────────────────────────
    def _rule_based_analysis(self, audit_results: dict) -> dict:
        vulns    = audit_results.get("vulnerabilities", {})
        findings = vulns.get("findings", [])
        critical = vulns.get("critical", 0)
        high     = vulns.get("high", 0)
        medium   = vulns.get("medium", 0)

        # Risk score
        score = min(100, critical * 20 + high * 10 + medium * 3)

        # Summary
        total = vulns.get("total", 0)
        if critical > 0:
            level = "CRITICAL"
        elif high > 0:
            level = "HIGH"
        elif medium > 0:
            level = "MEDIUM"
        else:
            level = "LOW"

        summary = (
            f"Overall risk level: {level}. "
            f"Detected {total} vulnerabilities across {len(audit_results.get('scan', {}).get('hosts', []))} host(s). "
            f"{critical} critical and {high} high-severity issues require immediate attention."
        )

        # Attack paths
        attack_paths = []
        types = {f.get("type") for f in findings}
        cve_ids = {f.get("cve_id", "") for f in findings}
        if "DEFAULT_CREDENTIALS" in types:
            attack_paths.append(
                "Default credentials → admin panel access → firewall rule modification → full network compromise")
        if any("telnet" in str(f.get("description", "")).lower() for f in findings):
            attack_paths.append(
                "Cleartext Telnet → credential sniffing via ARP poisoning → lateral movement")
        if "CVE-2014-9222" in cve_ids:
            attack_paths.append(
                "Misfortune Cookie (TR-069) → session forgery → router config takeover → DNS hijack")
        if any("UPnP" in str(f.get("description", "")) for f in findings):
            attack_paths.append(
                "UPnP SSRF → internal port forwarding → bypass NAT → expose internal services")
        if not attack_paths:
            attack_paths.append("No clear attack chain identified; individual vulnerabilities may still be exploitable")

        # Recommendations
        recs = []
        seen_ports = {f.get("cve_id") for f in findings}
        for f in findings[:5]:
            recs.append(f"[{f['severity']}] {f.get('patch', 'Apply vendor patch')}")

        # Compliance
        compliance = []
        if any(f["type"] == "DEFAULT_CREDENTIALS" for f in findings):
            compliance.append("OWASP IoT #2: Insecure Network Services — Change default credentials")
        if any("telnet" in str(f.get("description", "")).lower() for f in findings):
            compliance.append("OWASP IoT #7: Insecure Data Transfer — Replace cleartext protocols")
        if any(f["type"] == "MISCONFIGURATION" for f in findings):
            compliance.append("NIST SP 800-213: IoT device configuration hardening required")

        return {
            "summary":          summary,
            "attack_paths":     attack_paths,
            "risk_score":       score,
            "recommendations":  recs,
            "compliance_notes": compliance,
        }

    @staticmethod
    def _rule_based_query(question: str) -> str:
        q = question.lower()
        if "telnet" in q:
            return ("Telnet transmits all data including credentials in plaintext. "
                    "Disable it and replace with SSH (port 22). "
                    "Many routers allow SSH in advanced settings.")
        if "mqtt" in q:
            return ("MQTT without TLS (port 1883) exposes IoT messages to sniffing. "
                    "Enable TLS on port 8883 and require client certificates or username/password auth.")
        if "upnp" in q:
            return ("UPnP allows devices to automatically open ports — attackers can abuse this "
                    "to expose internal services. Disable UPnP in your router's WAN settings.")
        if "default" in q or "credential" in q or "password" in q:
            return ("Default credentials are the #1 IoT attack vector. "
                    "Always change admin/admin, admin/password, and root/root on first boot. "
                    "Enable account lockout after failed attempts.")
        return ("Please install Ollama (https://ollama.ai) and pull a model "
                "(e.g. `ollama pull llama3`) to enable AI-powered analysis on your RTX 4060 GPU.")
