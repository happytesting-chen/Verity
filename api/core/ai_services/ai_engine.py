"""
modules/ai_engine.py
AI analysis using Ollama (local GPU) with fallback to rule-based analysis.
Supports: llama3, mistral, phi3, codellama, etc.
"""

import logging
from collections.abc import Generator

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
        context_str = self._build_context(audit_results)

        prompt = f"""
{context_str}

## YOUR TASK
Provide a professional compliance audit analysis with:
1. **Executive Summary** (3-4 sentences, overall compliance posture: COMPLIANT/PARTIALLY COMPLIANT/NON-COMPLIANT)
2. **Critical Non-Compliance Issues** — top failures and their risk implications
3. **Warning and Manual Review Items** — items requiring attention or human verification
4. **Remediation Roadmap** (immediate/short-term/long-term actions)
5. **Standards Alignment** — which referenced standards or clauses are most affected
6. **Overall Compliance Score** (0-100) with justification
"""
        try:
            ai_response = self._service_manager.chat(prompt)
            return {
                "provider": ai_response.provider,
                "model": ai_response.model,
                "raw_response": ai_response.content,
            }
        except Exception as exc:
            logger.error(
                f"AI service provider ({self._service_manager.active_provider}) call failed: {exc}"
            )
            return {
                "provider": None,
                "model": None,
                "raw_response": None,
            }

    # ── Ad-hoc query ──────────────────────────────────────────────────────────
    def query(self, question: str, audit_results: dict | None = None) -> Generator[str, None, None]:
        if not self.is_available():
            yield "AI is currently not available. Please configure AI settings to enable AI-powered analysis."
            return
        ctx_str = ""
        if audit_results:
            ctx_str = self._build_context(audit_results)
        try:
            yield from self._service_manager.stream(question + ctx_str)
        except Exception as exc:
            yield f"AI service provider ({self._service_manager.active_provider}) query failed: {exc}"

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _fmt_item(self, source: str, item: dict) -> str:
        identifier = item.get("test_id") or item.get("provision", "N/A")
        title = item.get("title", "N/A")
        ref = item.get("reference", "N/A")
        result = str(item.get("result", "N/A")).upper()
        return f"- [{result}] {identifier} | {title} (Ref: {ref}) [{source}]"
    
    def _build_context(self, audit_results: dict) -> str:
        target = audit_results.get("target", "unknown")

        # Collect findings from all compliance sources
        all_findings: list[dict] = []

        for p in audit_results.get("cls_compliance", {}).get("provisions", []):
            all_findings.append({"source": "Network Compliance Analysis", "item": p})

        for p in audit_results.get("static_analysis", {}).get("provisions", []):
            all_findings.append({"source": "Evidence-Based Analysis", "item": p})

        for key, value in audit_results.items():
            if key.startswith("mts_") and isinstance(value, dict):
                label = key.replace("_", " ").title()
                all_findings.append({"source": "MTS Assessment", "item": value})

        if not self.is_available() or not all_findings:
            return {
                "provider": None,
                "model": None,
                "raw_response": None,
            }

        non_passing = [
            f
            for f in all_findings
            if str(f["item"].get("result", "")).lower() != "pass"
        ]
        findings_text = (
            "\n".join(self._fmt_item(f["source"], f["item"]) for f in non_passing)
            or "All checks passed."
        )

        total = len(all_findings)
        passed = total - len(non_passing)
        failed = sum(
            1 for f in non_passing if str(f["item"].get("result", "")).lower() == "fail"
        )
        warnings = sum(
            1
            for f in non_passing
            if str(f["item"].get("result", "")).lower() == "warning"
        )
        manual = sum(
            1
            for f in non_passing
            if str(f["item"].get("result", "")).lower() == "manual"
        )

        return f"""## CLS(IoT) COMPLIANCE AUDIT RESULTS
Target: {target}
Total Checks: {total} | Passed: {passed} | Failed: {failed} | Partial: {warnings} | Manual Review: {manual}

## NON-PASSING FINDINGS
{findings_text}

"""