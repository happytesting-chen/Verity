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

    # ── AI Exploit Generator ──────────────────────────────────────────────────
    def generate_exploit(self, finding: dict) -> str:
        """
        Generate a safe proof-of-concept verification script using AI for a finding.
        Output is verification/PoC only — not weaponised exploits.
        """
        cve_id = finding.get("cve_id", "UNKNOWN")
        severity = finding.get("severity", "UNKNOWN")
        description = finding.get("description", "")
        ip = finding.get("ip", "<target_ip>")
        ports = finding.get("matched_ports", [])
        evidence = "\n".join(finding.get("raw_evidence", []))
        affected = finding.get("affected_products", "")
        patch = finding.get("patch", "")
        provision = finding.get("cls_provision", "")

        if not self.is_available():
            return self._template_exploit(finding)

        port_str = ", ".join(str(p) for p in ports) if ports else "unknown"
        prompt = f"""You are an expert IoT penetration tester. Generate SAFE, NON-DESTRUCTIVE
verification scripts and commands to confirm the following CLS(IoT) security finding.

## FINDING DETAILS
Finding ID:    {cve_id}
CLS Provision: {provision}
Severity:      {severity}
Target IP:     {ip}
Open Ports:    {port_str}
Description:   {description}
Affected:      {affected}

## RAW EVIDENCE FROM SCAN
{evidence}

## YOUR TASK
Generate a complete verification toolkit with ALL of the following sections:

### 1. KALI LINUX COMMANDS
Provide exact Kali Linux terminal commands to verify this finding.
Replace <ip> with the actual target IP {ip}.
Include nmap, netcat, curl, and any specialist tools (mosquitto, adb, etc.).

### 2. WINDOWS COMMAND PROMPT / POWERSHELL
Provide equivalent commands for Windows 11 users.
Include PowerShell one-liners where applicable.

### 3. PYTHON VERIFICATION SCRIPT
Write a complete, runnable Python 3 script that:
- Connects to the target and confirms the vulnerability
- Prints CONFIRMED or NOT CONFIRMED with evidence
- Is safe and non-destructive (no data modification, no denial of service)
- Includes error handling and a timeout
- Can be run as: python3 verify_{cve_id.replace('-','_').lower()}.py

### 4. EXPECTED OUTPUT
Show what the terminal output looks like when the finding IS confirmed.
Show what it looks like when the finding is NOT present (patched).

### 5. PATCH VERIFICATION
Provide commands to confirm the patch from CLS §{provision} has been applied:
{patch}

### IMPORTANT RULES
- All scripts must be SAFE — no destructive actions, no data exfiltration, no DoS
- This is for AUTHORISED penetration testing of devices the tester owns or has permission to test
- Include a comment at the top of each script: # CLS(IoT) Level 4 — {cve_id} Verification
- Replace placeholder <ip> with {ip} in all output
"""
        try:
            ai_response = self._service_manager.chat(
                prompt,
                system=(
                    "You are an expert IoT penetration tester generating safe, authorised "
                    "verification scripts for CLS(IoT) Level 4 assessments. "
                    "Generate complete, working code. Use proper Python syntax. "
                    "Always include comments and error handling. "
                    "Scripts must be NON-DESTRUCTIVE and for authorised testing only."
                ),
                max_tokens=3000,
            )
            return ai_response.content
        except Exception as exc:
            logger.error("Exploit generation failed: %s", exc)
            return (
                self._template_exploit(finding) + f"\n\n[AI generation failed: {exc}]"
            )

    def _template_exploit(self, finding: dict) -> str:
        """Rule-based fallback exploit template when Ollama is unavailable."""
        cve_id = finding.get("cve_id", "UNKNOWN")
        ip = finding.get("ip", "<target_ip>")
        ports = finding.get("matched_ports", [])
        port = ports[0] if ports else 0
        desc = finding.get("description", "")
        prov = finding.get("cls_provision", "")

        templates = {
            "MISC-001": f"""# CLS(IoT) Level 4 — Telnet Verification (CLS §5.1-3)
# Finding: {desc}

## KALI LINUX
telnet {ip} 23
telnet {ip} 2323
nmap -p 23,2323 -sV {ip}

## WINDOWS COMMAND PROMPT
# Enable Telnet client first:
dism /online /Enable-Feature /FeatureName:TelnetClient
telnet {ip} 23

## PYTHON VERIFICATION SCRIPT
import socket, sys

def verify_telnet(ip, port=23, timeout=5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        banner = s.recv(512).decode(errors='ignore')
        s.close()
        if banner:
            print(f"[CONFIRMED] Telnet on {ip}:{port}")
            print(f"Banner: {{banner[:200]}}")
            return True
        else:
            print(f"[NOT CONFIRMED] Connected but no banner received")
            return False
    except Exception as e:
        print(f"[NOT CONFIRMED] {ip}:{port} - {{e}}")
        return False

if __name__ == "__main__":
    verify_telnet("{ip}", 23)
    verify_telnet("{ip}", 2323)

## EXPECTED OUTPUT (CONFIRMED)
# Trying {ip}...
# Connected to {ip}.
# [Username/Password prompt or device banner]

## PATCH VERIFICATION
# After disabling Telnet:
nmap -p 23,2323 {ip}
# Expected: PORT STATE — closed or filtered""",
            "MISC-002": f"""# CLS(IoT) Level 4 — MQTT Anon Auth Verification (CLS §5.5-1)
# Finding: {desc}

## KALI LINUX
# Install: sudo apt install mosquitto-clients
mosquitto_sub -h {ip} -p 1883 -t '#' -v --id cls-audit-probe
mosquitto_pub -h {ip} -p 1883 -t 'cls/test' -m 'CLS_AUDIT_PROBE'
nmap -p 1883,8883 -sV {ip}

## WINDOWS POWERSHELL
# Download MQTT Explorer from https://mqtt-explorer.com
# Connect to {ip}:1883 with no credentials

## PYTHON VERIFICATION SCRIPT
import socket, struct, sys

def verify_mqtt_anon(ip, port=1883, timeout=5):
    client_id = b'cls_audit_probe'
    # MQTT CONNECT packet (anonymous, no username/password)
    connect = bytes([
        0x10, 0x12 + len(client_id),      # CONNECT, remaining length
        0x00, 0x04, 0x4D, 0x51, 0x54, 0x54,  # Protocol "MQTT"
        0x04,                               # Protocol level 4
        0x00,                               # Connect flags (no auth)
        0x00, 0x3C,                         # Keep-alive 60s
        0x00, len(client_id)
    ]) + client_id
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        s.send(connect)
        resp = s.recv(4)
        s.close()
        if len(resp) >= 4 and resp[3] == 0x00:
            print(f"[CONFIRMED] MQTT anonymous connect ACCEPTED on {{ip}}:{{port}}")
            print(f"CONNACK return code: 0x00 (Connection Accepted)")
            return True
        else:
            rc = resp[3] if len(resp) >= 4 else 'N/A'
            print(f"[NOT CONFIRMED] MQTT auth required. Return code: {{rc}}")
            return False
    except Exception as e:
        print(f"[NOT CONFIRMED] {{e}}")
        return False

if __name__ == "__main__":
    verify_mqtt_anon("{ip}", 1883)

## EXPECTED OUTPUT (CONFIRMED)
# [CONFIRMED] MQTT anonymous connect ACCEPTED on {ip}:1883
# CONNACK return code: 0x00 (Connection Accepted)

## PATCH VERIFICATION
# After enabling MQTT authentication:
python3 verify_mqtt.py  # Should show: NOT CONFIRMED / auth required""",
            "DEFAULT-CRED": f"""# CLS(IoT) Level 4 — Default Credential Verification (CLS §5.1-1)
# Finding: {desc}

## KALI LINUX
curl -v -u admin:admin http://{ip}:{port}/
curl -v -u admin:password http://{ip}:{port}/
curl -v -u root:root http://{ip}:{port}/
hydra -l admin -P /usr/share/wordlists/rockyou.txt {ip} http-get /

## WINDOWS COMMAND PROMPT
curl -v -u admin:admin http://{ip}:{port}/

## PYTHON VERIFICATION SCRIPT
import urllib.request, urllib.error, base64

CREDS = [("admin","admin"),("admin","password"),("admin","1234"),
         ("root","root"),("admin",""),("root","")]

def verify_default_creds(ip, port={port}):
    for user, pwd in CREDS:
        try:
            token = base64.b64encode(f"{{user}}:{{pwd}}".encode()).decode()
            req = urllib.request.Request(f"http://{{ip}}:{{port}}/",
                headers={{"Authorization": f"Basic {{token}}", "User-Agent": "CLSAudit/1.0"}})
            resp = urllib.request.urlopen(req, timeout=3)
            if resp.status == 200:
                print(f"[CONFIRMED] Default creds accepted: {{user}}:{{pwd or '(blank)'}}")
                print(f"HTTP {{resp.status}} — admin panel accessible")
                return True
        except urllib.error.HTTPError as e:
            if e.code == 200:
                print(f"[CONFIRMED] {{user}}:{{pwd or '(blank)'}} accepted")
                return True
        except Exception:
            pass
    print("[NOT CONFIRMED] No default credentials accepted")
    return False

if __name__ == "__main__":
    verify_default_creds("{ip}", {port})

## EXPECTED OUTPUT (CONFIRMED)
# [CONFIRMED] Default creds accepted: admin:admin
# HTTP 200 — admin panel accessible

## PATCH VERIFICATION
# After changing default password:
# All credential attempts should return HTTP 401 Unauthorized""",
            "MISC-005": f"""# CLS(IoT) Level 4 — ADB over TCP Verification (CLS §5.6-4)
# Finding: {desc}

## KALI LINUX
# Install: sudo apt install adb
adb connect {ip}:5555
adb -s {ip}:5555 shell whoami
adb -s {ip}:5555 shell getprop ro.product.model
nmap -p 5555 -sV {ip}

## WINDOWS COMMAND PROMPT
# Download ADB from https://developer.android.com/tools/releases/platform-tools
adb connect {ip}:5555
adb -s {ip}:5555 shell whoami

## PYTHON VERIFICATION SCRIPT
import socket, sys

def verify_adb(ip, port=5555, timeout=5):
    ADB_CONNECT = b'CNXN\\x00\\x00\\x00\\x01\\x00\\x10\\x00\\x00\\x07\\x00\\x00\\x00\\x32\\x02\\x00\\x00\\xbc\\xb1\\xa7\\xb1host::features=cmd,shell_v2'
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        s.send(ADB_CONNECT)
        banner = s.recv(256)
        s.close()
        if b'CNXN' in banner or len(banner) > 0:
            print(f"[CONFIRMED] ADB port {ip}:{port} responds to ADB protocol")
            print(f"Response bytes: {{banner[:32].hex()}}")
            print("Run: adb connect {ip}:5555 && adb shell whoami")
            return True
        else:
            print(f"[POSSIBLE] Port open but no ADB response — check manually")
            return False
    except Exception as e:
        print(f"[NOT CONFIRMED] {{e}}")
        return False

if __name__ == "__main__":
    verify_adb("{ip}", 5555)

## EXPECTED OUTPUT (CONFIRMED)
# adb connect {ip}:5555 → connected to {ip}:5555
# adb shell whoami → root

## PATCH VERIFICATION
# After disabling ADB over network:
adb connect {ip}:5555  # Should fail: Connection refused""",
        }

        # Return specific template if available, else generic
        for key in templates:
            if key in cve_id:
                return templates[key]

        # Generic template for any other finding
        port_str = str(port) if port else "see open ports"
        return f"""# CLS(IoT) Level 4 — {cve_id} Verification (CLS §{prov})
# Finding: {desc}
# Target:  {ip}

## KALI LINUX COMMANDS
nmap -p {port_str} -sV --script banner {ip}
curl -v http://{ip}:{port_str}/
openssl s_client -connect {ip}:{port_str}    # if TLS port

## WINDOWS COMMAND PROMPT / POWERSHELL
nmap -p {port_str} -sV {ip}
Invoke-WebRequest -Uri "http://{ip}:{port_str}/" -Verbose

## PYTHON VERIFICATION SCRIPT
import socket

def verify(ip="{ip}", port={port_str if port_str.isdigit() else 80}, timeout=5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        if result == 0:
            banner = b""
            try: banner = s.recv(512)
            except: pass
            s.close()
            print(f"[CONFIRMED] Port {{port}} open on {{ip}}")
            if banner:
                print(f"Banner: {{banner.decode(errors='ignore')[:200]}}")
        else:
            print(f"[NOT CONFIRMED] Port {{port}} closed on {{ip}}")
    except Exception as e:
        print(f"Error: {{e}}")

if __name__ == "__main__":
    verify()

## NOTE
# Install Ollama (https://ollama.ai) and run: ollama pull llama3
# This will enable detailed AI-generated exploit scripts using your RTX 4060 GPU."""
