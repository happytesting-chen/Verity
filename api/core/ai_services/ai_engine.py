"""
modules/ai_engine.py
AI analysis using Ollama (local GPU) with fallback to rule-based analysis.
Supports: llama3, mistral, phi3, codellama, etc.
"""

import logging

from .service_manager import ServiceManager

logger = logging.getLogger(__name__)


class AIEngine:
    def __init__(self):
        self._service_manager = ServiceManager()
        logger.info(f"\n{self._service_manager.status()}")

    # ── Availability ──────────────────────────────────────────────────────────
    def is_available(self) -> bool:
        return self._service_manager.is_available

    # ── Active Provider ───────────────────────────────────────────────────────
    def active_provider(self) -> str:
        return self._service_manager.active_provider

    # ── Main analysis ─────────────────────────────────────────────────────────
    def analyze(self, audit_results: dict) -> dict:
        vulns = audit_results.get("vulnerabilities", {})
        scan = audit_results.get("scan", {})
        findings = vulns.get("findings", [])
        target = audit_results.get("target", "unknown")

        if not self.is_available() or not findings:
            return {
                "provider": None,
                "model": None,
                "raw_response": None,
            }

        # Construct compact prompt
        findings_text = "\n".join(
            f"- [{f['severity']}] {f.get('cve_id','MISC')} | {f['description']} "
            f"(CVSS {f.get('cvss', 'N/A')})"
            for f in findings[:20]
        )
        services = []
        for host in scan.get("hosts", []):
            for port_info in host.get("ports", []):
                services.append({
                    "service": port_info.get("service", ""),
                    "port": port_info["port"],
                })
        services_text = ", ".join(f"{s['service']}:{s['port']}" for s in services)
        host_count = len(scan.get("hosts", []))
        os_info = (
            ", ".join(
                h.get("os", {}).get("name", "unknown")
                for h in scan.get("hosts", [])
                if h.get("os")
            )
            or "unknown"
        )

        prompt = f"""## CLS(IoT) AUDIT RESULTS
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
            ai_response = self._service_manager.chat(prompt)
            return {
                "provider": ai_response.provider,
                "model": ai_response.model,
                "raw_response": ai_response.content,
            }
        except Exception as exc:
            logger.error(f"AI service provider ({self._service_manager.active_provider}) call failed: {exc}")
            return {
                "provider": None,
                "model": None,
                "raw_response": None,
            }

    # ── Ad-hoc query ──────────────────────────────────────────────────────────
    def query(self, question: str, context: dict | None = None) -> str:
        if not self.is_available():
            return "AI is currently not available. Please configure AI settings to enable AI-powered analysis."
        ctx_str = ""
        if context:
            vulns = context.get("vulnerabilities", {})
            ctx_str = (
                f"\n\nContext — Target: {context.get('target')}, "
                f"Findings: {vulns.get('total', 0)} "
                f"(Critical: {vulns.get('critical', 0)})"
            )
        try:
            ai_response = self._service_manager.chat(question + ctx_str)
            return ai_response.content
        except Exception as exc:
            return f"AI service provider ({self._service_manager.active_provider}) query failed: {exc}"
