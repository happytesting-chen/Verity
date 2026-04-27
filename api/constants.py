import os

VERSION = "0.1.0"

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 5000

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_DIR = os.path.join(BASE_DIR, "reports")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
FIRMWARE_UPLOAD_DIR = os.path.join(UPLOAD_DIR, "firmwares")
PCAP_UPLOAD_DIR = os.path.join(UPLOAD_DIR, "captures")

DEFAULT_SYSTEM_PROMPT = """You are an expert IoT security compliance auditor.
You analyze network scanning results and compliance findings and provide:
1. Clear, actionable security audit
2. Severity-ranked issues explanation
3. Specific, practical patch and remediation steps
4. Attack path analysis (how an attacker could exploit the found issues)
5. Compliance notes (CLS(IoT) SP-151-4 and SP-151-5)

Always structure your responses with clear sections. Be technical but practical.
For each finding, explain: WHY it's compliant or non-compliant, HOW it can be exploited, and HOW to remediate it.
"""
