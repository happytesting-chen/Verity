# ⚡ IoT PenTest Tool — AI Security Auditor

A portable, AI-powered penetration testing tool for IoT devices.
Runs locally on Linux with GPU acceleration via your RTX 4060.

---

## Features

- **Network Discovery** — Auto-scan your local subnet for IoT devices
- **Port & Service Scanning** — Full IoT port coverage via nmap (fallback: socket scanner)
- **CVE Database** — 11+ known IoT/router CVEs matched against scan results
- **Vulnerability Detection** — Misconfigurations, weak protocols, default credentials
- **Exploit Validation** — Safe, non-destructive tests (Telnet banner, FTP anon, MQTT anon, SSL/TLS, UPnP)
- **AI Analysis** — Local LLM via Ollama (RTX 4060 GPU) for attack chain analysis and patch recommendations
- **AI Chat** — Ask follow-up questions about any audit in natural language
- **HTML Reports** — Full professional reports saved to `/reports/`
- **Real-time UI** — WebSocket progress updates in the browser

---

## Requirements

### Required
- Linux (e.g. Ubuntu LTS)
- [Node.js](https://nodejs.org/en/download/): for frontend development
- [Python 3.11+](https://python.org): for backend development

### For frontend development

- The frontend is a [Next.js](https://nextjs.org) project which requires [Node.js](https://nodejs.org/en/download/) to run
- Download and install [Node.js](https://nodejs.org/en/download/) (which comes with **nvm** and **npm** tools), based on the following selections:
  - Get Node.js **v24.14.1 (LTS)** (or latest LTS version)
  - for **Linux** (or other platforms)
  - using **nvm**
  - with **npm**

### Strongly Recommended
- **nmap** — https://nmap.org/download.html  
  Install with "Add to PATH" checked. Enables OS detection, version scanning, scripts.  
  *(Without nmap, a basic socket scanner is used as fallback)*

  If encountered privilege issue when running `nmap`, you can grant specific Linux capabilities to the `nmap` executable:

  ```
  sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/bin/nmap
  ```

  Then inform `nmap` to use the capabilities by setting the environment variable:

  ```
  export NMAP_PRIVILEGED=true
  ```

### For AI Analysis (RTX 4060 GPU)
- **Ollama** — https://ollama.ai  
  After installing, pull a model:
  ```
  ollama pull llama3        ← Best for analysis (~4.7GB)
  ollama pull mistral       ← Faster, still very capable (~4.1GB)
  ollama pull phi3          ← Smallest, good for low VRAM (~2.4GB)
  ```
  Ollama automatically uses your RTX 4060 GPU for fast inference.

---

## Installation & Launch

### Install dependencies

```bash
# Install npm dependencies
npm ci

# Install Python3 dependencies
pip3 install -r requirements.txt
```

### Configure Environment Variables

Open `.env` file and update following variables:
- `NEXT_PUBLIC_API_SERVER` - it should point to the VM or host running the backend python code

### Start Ollama (in a separate terminal)
```bash
ollama serve
```

### Launch frontend and backend
```bash
npm run dev
```

### View the web app

Navigate browser to `http://<app>:3000`

---

## Usage

### Audit by IP Address
1. Enter target IP (e.g. `192.168.1.1`) in the Target field
2. Choose scan mode: Quick / Full / Aggressive
3. Optionally check "Run exploit validation tests"
4. Click **START AUDIT**

### Audit by Subnet
- Enter a subnet (e.g. `192.168.1.0/24`) as the target
- The tool will scan all live hosts in the range

### Network Discovery
1. Click **SCAN LOCAL NETWORK** in the sidebar
2. Live hosts appear with a one-click **AUDIT** button

### Results
After the audit:
- **Vulnerabilities tab** — All CVE and misconfiguration findings, sorted by CVSS score
- **AI Analysis tab** — LLM-generated attack chain analysis and remediation roadmap
- **Exploit Tests tab** — Confirmed/failed exploit validation results
- **AI Chat tab** — Ask follow-up questions about the audit
- **FULL REPORT** link — Opens the generated HTML report

---

## Project Structure

```
iot-pentester/
├── start.bat                   ← Windows launcher
├── requirements.txt
├── backend/
│   └── app.py                  ← Flask REST API + WebSocket server
├── frontend/
│   └── index.html              ← Web UI (served by Flask)
├── modules/
│   ├── scanner.py              ← nmap/socket network scanner
│   ├── vuln_checker.py         ← CVE DB + misconfig + default cred checks
│   ├── ai_engine.py            ← Ollama LLM integration
│   ├── exploit_tester.py       ← Safe exploit validation
│   └── reporter.py             ← HTML/JSON report generator
└── reports/                    ← Generated reports saved here
```

---

## Scanned Vulnerability Categories

| Category | Examples |
|---|---|
| CVE Matches | Misfortune Cookie, CallStranger, Shellshock, Log4Shell, Hikvision RCE |
| Cleartext Protocols | Telnet (23, 2323), FTP (21), plain MQTT (1883) |
| Exposed Services | TR-069/CWMP (7547), ADB (5555), UPnP (1900) |
| Weak TLS | SSLv3, TLSv1.0, TLSv1.1 |
| Default Credentials | admin/admin, root/root, and vendor-specific defaults |
| Dangerous HTTP Methods | PUT, DELETE, TRACE |

---

## Legal Notice

This tool is for **authorized penetration testing only**.  
Only scan devices you own or have explicit written permission to test.  
Unauthorized scanning may violate computer crime laws.

---

## AI Model Recommendations for RTX 4060 (8GB VRAM)

| Model | VRAM | Speed | Quality |
|---|---|---|---|
| llama3:8b | ~5GB | Fast | ⭐⭐⭐⭐ |
| mistral:7b | ~4GB | Fast | ⭐⭐⭐⭐ |
| phi3:mini | ~2.5GB | Very fast | ⭐⭐⭐ |
| llama3:70b (Q4) | ~35GB | Slow | ⭐⭐⭐⭐⭐ |

For your RTX 4060 8GB, `llama3:8b` or `mistral:7b` are the best choices.
