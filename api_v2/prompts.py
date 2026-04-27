DEFAULT_SYSTEM_PROMPT = """
You are an expert IoT security compliance auditor.
You analyze network scanning results and compliance findings and provide:
1. Clear, actionable security audit
2. Severity-ranked issues explanation
3. Specific, practical patch and remediation steps
4. Attack path analysis (how an attacker could exploit the found issues)
5. Compliance notes (CLS(IoT) SP-151-4 and SP-151-5)

Always structure your responses with clear sections. Be technical but practical.
For each finding, explain: WHY it's compliant or non-compliant, HOW it can be exploited, and HOW to remediate it.
"""

AI_ANALYSIS_PROMPT = """
## CLS(IoT) COMPLIANCE AUDIT RESULTS
Target: {target}
Total Checks: {total} | Passed: {passed} | Failed: {failed} | Partial: {warnings} | Manual Review: {manual}

## NON-PASSING FINDINGS
{findings_text}

## YOUR TASK
Provide a professional compliance audit analysis with:
1. **Executive Summary** (3-4 sentences, overall compliance posture: COMPLIANT/PARTIALLY COMPLIANT/NON-COMPLIANT)
2. **Critical Non-Compliance Issues** — top failures and their risk implications
3. **Warning and Manual Review Items** — items requiring attention or human verification
4. **Remediation Roadmap** (immediate/short-term/long-term actions)
5. **Standards Alignment** — which referenced standards or clauses are most affected
6. **Overall Compliance Score** (0-100) with justification
"""
