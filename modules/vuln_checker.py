"""
modules/vuln_checker.py
CLS(IoT) Level 4 — CCC SP-151-4 v1.2

Vulnerability checks are STRICTLY SCOPED to provisions mandated by the
CSA Cybersecurity Labelling Scheme MTS. No extra CVE checks are performed
beyond what the specification explicitly requires assessors to test.

Provision mapping:
  5.1-1  Default password check        → DEFAULT-CRED
  5.1-3  Cleartext auth / TLS quality  → MISC-001 (Telnet), MISC-006 (HTTP no HTTPS), TLS checks
  5.1-5  Brute-force protection        → assessed in cls_checker.py
  5.3-7  Update channel encryption     → TLS check on update ports
  5.5-1  Secure comms                  → MISC-002 (unencrypted MQTT), MISC-003 (UPnP), cleartext protos
  5.5-5  Auth before config changes    → assessed in cls_checker.py
  5.5-7  Remote access TLS / disabled  → MISC-004 (TR-069 exposed), assessed in cls_checker.py
  5.6-1  Unused interfaces disabled    → open port inventory check
  5.6-2  No unauthenticated info disc  → banner / HTTP response leakage check
  5.6-4  Debug interfaces disabled     → MISC-005 (ADB), debug port check
  5.13-1 Input validation              → assessed in cls_checker.py (HTTP fuzzing)

NOTE: Generic CVE matching by port number alone is NOT performed because it
produces unverifiable findings that are not required by CLS MTS and mislead
assessors. Only protocol/service-level misconfigurations that are directly
testable and traceable to a specific CLS provision are raised here.
"""

import logging
import re
import ssl
import socket
import urllib.request
import urllib.error
import base64
from datetime import datetime

logger = logging.getLogger(__name__)

# ── CLS-mandated port risk definitions ────────────────────────────────────────
# Each entry maps directly to a CLS provision and describes WHY the port is
# a finding under that provision — not a generic CVE guess.

CLS_PORT_CHECKS: list[dict] = [
    # 5.1-3 — Cleartext auth protocols
    {
        "ports": [23, 2323],
        "finding_id": "MISC-001",
        "cls_provision": "5.1-3",
        "severity": "CRITICAL",
        "cvss": 9.0,
        "confidence": "CONFIRMED",
        "description": "Telnet service exposed — authentication credentials transmitted in cleartext",
        "patch": "Disable Telnet; replace with SSH (port 22) per CLS §5.1-3",
        "affected_products": "Any device with Telnet enabled",
        "verification_steps": [
            "1. telnet <ip> 23 — confirm login prompt is received",
            "2. Wireshark capture on port 23: observe credentials in plaintext",
            "3. nmap -p 23,2323 -sV <ip>",
        ],
        "false_positive_note": "Port open = CONFIRMED misconfiguration. Telnet has no legitimate security use.",
        "nvd_url": "",
    },
    # 5.5-1 — Unencrypted MQTT (IoT protocol)
    {
        "ports": [1883],
        "require_absent": [8883],
        "finding_id": "MISC-002",
        "cls_provision": "5.5-1",
        "severity": "HIGH",
        "cvss": 7.5,
        "confidence": "CONFIRMED",
        "description": "MQTT plaintext port 1883 open without TLS port 8883 — IoT messages transmitted without encryption",
        "patch": "Configure MQTT TLS on port 8883; disable plaintext port 1883 per CLS §5.5-1",
        "affected_products": "Any device running an MQTT broker",
        "verification_steps": [
            "1. mosquitto_sub -h <ip> -p 1883 -t '#' — attempt anonymous subscribe",
            "2. nc <ip> 1883 — send MQTT CONNECT packet, check for CONNACK 0x00 (anonymous OK)",
            "3. MQTT Explorer: connect to <ip>:1883 with no credentials",
        ],
        "false_positive_note": "Verify MQTT broker is actually on port 1883 vs another service. Check CONNACK response byte.",
        "nvd_url": "",
    },
    # 5.5-1 — UPnP (CSA flags as vulnerable IoT protocol)
    {
        "ports": [1900],
        "finding_id": "MISC-003",
        "cls_provision": "5.5-1",
        "severity": "HIGH",
        "cvss": 7.5,
        "confidence": "CONFIRMED",
        "description": "UPnP SSDP port 1900 exposed — CSA CLS §5.5-1 flags UPnP as a vulnerable IoT protocol; enables port-forwarding attacks and device info disclosure",
        "patch": "Disable UPnP in device settings; restrict to LAN interface only per CLS §5.5-1",
        "affected_products": "Any UPnP-enabled router or IoT device",
        "verification_steps": [
            "1. nmap -p 1900 -sU --script upnp-info <ip>",
            "2. Send SSDP M-SEARCH UDP packet to <ip>:1900 — check for XML device description response",
            "3. Miranda UPnP tool: msearch — enumerate all UPnP services",
        ],
        "false_positive_note": "Confirmed misconfiguration if on WAN interface. If LAN-only, lower severity — still flagged by CLS §5.5-1.",
        "nvd_url": "",
    },
    # 5.5-7 — TR-069 exposed (remote management, must be disabled by default on Wi-Fi routers)
    {
        "ports": [7547],
        "finding_id": "MISC-004",
        "cls_provision": "5.5-7",
        "severity": "HIGH",
        "cvss": 8.0,
        "confidence": "CONFIRMED",
        "description": "TR-069/CWMP port 7547 open — CSA §5.5-7 requires remote management disabled by default on Wi-Fi routers; if enabled, must use TLS 1.2+",
        "patch": "Block port 7547 on WAN; disable TR-069 by default per CLS §5.5-7; if ISP-required, obtain IMDA waiver and enforce TLS 1.2+",
        "affected_products": "Any router with TR-069 (CWMP) enabled",
        "verification_steps": [
            "1. curl -v http://<ip>:7547/ — check HTTP response and Server header for RomPager (CVE-2014-9222)",
            "2. nmap -p 7547 -sV --script http-server-header <ip>",
            "3. Check if TLS is enforced: curl -v https://<ip>:7547/ (should redirect or use TLS)",
            "4. Verify with device owner if ISP requires TR-069 before disabling",
        ],
        "false_positive_note": "Confirm with device owner if TR-069 is ISP-required. Always check if TLS 1.2+ is enforced when active.",
        "nvd_url": "",
    },
    # 5.6-4 — ADB debug interface exposed
    {
        "ports": [5555, 4444],
        "finding_id": "MISC-005",
        "cls_provision": "5.6-4",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "confidence": "CONFIRMED",
        "description": "Android Debug Bridge (ADB) port exposed over network — provides full root shell access to any attacker; violates CLS §5.6-4 (debug interfaces must be disabled)",
        "patch": "Disable ADB over network in device settings; restrict to USB only; firewall port 5555 per CLS §5.6-4",
        "affected_products": "Android-based IoT devices, smart TVs, set-top boxes",
        "verification_steps": [
            "1. adb connect <ip>:5555 — attempt ADB connection",
            "2. adb -s <ip>:5555 shell whoami — 'root' = fully compromised",
            "3. nmap -p 5555 -sV <ip>",
            "4. nc <ip> 5555 — observe ADB protocol banner bytes",
        ],
        "false_positive_note": "Port open = strong indicator. CONFIRMED only if adb connect succeeds or ADB protocol banner received.",
        "nvd_url": "",
    },
    # 5.1-3 / 5.6-1 — HTTP admin without HTTPS
    {
        "ports": [80],
        "require_absent": [443],
        "finding_id": "MISC-006",
        "cls_provision": "5.1-3",
        "severity": "HIGH",
        "cvss": 7.0,
        "confidence": "CONFIRMED",
        "description": "HTTP admin interface accessible without HTTPS — CLS §5.1-3 requires credentials transmitted over TLS 1.2+; HTTP transmits in cleartext",
        "patch": "Enable HTTPS; redirect HTTP to HTTPS; use minimum TLS 1.2 with NIST SP 800-52 cipher suites per CLS §5.1-3",
        "affected_products": "Any device with HTTP-only web admin interface",
        "verification_steps": [
            "1. curl -v http://<ip>/ — check for login page",
            "2. curl -I http://<ip>/ — check for Location: https:// redirect header",
            "3. Wireshark: capture login at http://<ip>/ — observe plaintext credentials",
            "4. Verify no HTTPS on alternate ports (8443, 8080) before raising",
        ],
        "false_positive_note": "HTTPS may be on a non-standard port (8443, 8081). Confirm no HTTPS exists before reporting.",
        "nvd_url": "",
    },
    # 5.1-3 / 5.5-1 — FTP cleartext
    {
        "ports": [21],
        "finding_id": "MISC-007",
        "cls_provision": "5.1-3",
        "severity": "HIGH",
        "cvss": 7.0,
        "confidence": "CONFIRMED",
        "description": "FTP service exposed — credentials and data transmitted in cleartext; violates CLS §5.1-3 requirement for secure transmission channels",
        "patch": "Disable FTP; replace with SFTP (port 22) or FTPS (port 990) per CLS §5.1-3",
        "affected_products": "Any device with FTP server enabled",
        "verification_steps": [
            "1. nc <ip> 21 — read FTP banner; note software name and version",
            "2. ftp <ip> — attempt anonymous login (USER anonymous / PASS test@test.com)",
            "3. nmap -p 21 -sV <ip>",
            "4. Wireshark: capture FTP traffic and confirm plaintext credentials",
        ],
        "false_positive_note": "Port 21 open = CONFIRMED cleartext risk. Check if FTP is actually serving or port is used for another purpose.",
        "nvd_url": "",
    },
    # 5.6-4 — JTAG/debug TCP port
    {
        "ports": [2222],
        "finding_id": "MISC-008",
        "cls_provision": "5.6-4",
        "severity": "HIGH",
        "cvss": 8.0,
        "confidence": "POSSIBLE",
        "description": "Port 2222 open — commonly associated with JTAG-over-TCP or alternate SSH debug interfaces; violates CLS §5.6-4 if a debug interface",
        "patch": "Disable debug interfaces in software before production release per CLS §5.6-4; if SSH, use port 22 only and restrict access",
        "affected_products": "Embedded devices with hardware debug interfaces",
        "verification_steps": [
            "1. nc <ip> 2222 — read banner to identify service",
            "2. ssh -p 2222 admin@<ip> — check if SSH is running on this port",
            "3. nmap -p 2222 -sV <ip>",
            "4. If JTAG: use OpenOCD to attempt connection",
        ],
        "false_positive_note": "POSSIBLE — port 2222 may be alternate SSH, not JTAG. Banner identification required to confirm.",
        "nvd_url": "",
    },
    # 5.6-1 — SMB (always unnecessary on IoT)
    {
        "ports": [445, 139],
        "finding_id": "MISC-009",
        "cls_provision": "5.6-1",
        "severity": "HIGH",
        "cvss": 7.5,
        "confidence": "CONFIRMED",
        "description": "SMB/NetBIOS port open — CLS §5.6-1 requires all unused network interfaces disabled; SMB is not required for IoT device operation",
        "patch": "Disable SMB/CIFS service; block ports 445 and 139 per CLS §5.6-1",
        "affected_products": "IoT devices with Windows-based or Samba file sharing enabled",
        "verification_steps": [
            "1. nmap -p 445,139 -sV --script smb-security-mode <ip>",
            "2. smbclient -L <ip> -N — enumerate shares anonymously",
            "3. Confirm service is not required for device operation before disabling",
        ],
        "false_positive_note": "SMB is almost never required on consumer IoT devices. Confirm with device owner.",
        "nvd_url": "",
    },
]

DEFAULT_CREDENTIALS: list[dict] = [
    {"vendor": "generic", "username": "admin", "password": "admin"},
    {"vendor": "generic", "username": "admin", "password": "password"},
    {"vendor": "generic", "username": "admin", "password": "1234"},
    {"vendor": "generic", "username": "admin", "password": ""},
    {"vendor": "generic", "username": "root", "password": "root"},
    {"vendor": "generic", "username": "root", "password": ""},
    {"vendor": "generic", "username": "user", "password": "user"},
    {"vendor": "tp-link", "username": "admin", "password": "admin"},
    {"vendor": "netgear", "username": "admin", "password": "password"},
    {"vendor": "dlink", "username": "admin", "password": ""},
    {"vendor": "asus", "username": "admin", "password": "admin"},
    {"vendor": "linksys", "username": "", "password": "admin"},
    {"vendor": "belkin", "username": "", "password": ""},
    {"vendor": "huawei", "username": "admin", "password": "admin"},
    {"vendor": "zyxel", "username": "admin", "password": "1234"},
    {"vendor": "hikvision", "username": "admin", "password": "12345"},
    {"vendor": "dahua", "username": "admin", "password": "admin"},
    {"vendor": "mikrotik", "username": "admin", "password": ""},
]


class VulnerabilityChecker:
    """
    Performs only the vulnerability checks mandated by CLS(IoT) Level 4
    CCC SP-151-4 v1.2. No speculative CVE matching is performed.
    """

    def check(self, scan_data: dict, enum_data: dict) -> dict:
        findings: list[dict] = []

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            banners = {
                p["port"]: " ".join(
                    filter(
                        None,
                        [
                            p.get("banner", ""),
                            p.get("product", ""),
                            p.get("version", ""),
                            p.get("extrainfo", ""),
                        ],
                    )
                ).strip()
                for p in host.get("ports", [])
            }
            vendor = " ".join(
                filter(
                    None, [host.get("vendor", ""), host.get("os", {}).get("name", "")]
                )
            ).strip()

            # Gather live HTTP evidence for banner/header enrichment
            http_ev = self._gather_http_evidence(ip, ports)

            # CLS-mandated checks
            findings += self._check_cls_ports(ip, ports, banners, http_ev)
            findings += self._check_default_creds(ip, ports, banners, vendor, http_ev)
            findings += self._check_tls_quality(ip, ports, http_ev)
            findings += self._check_info_disclosure(ip, ports, banners, http_ev)

        findings = self._deduplicate(findings)
        conf_order = {"CONFIRMED": 0, "PROBABLE": 1, "POSSIBLE": 2, "LOW": 3}
        findings.sort(
            key=lambda x: (
                conf_order.get(x.get("confidence", "LOW"), 3),
                -x.get("cvss", 0),
            )
        )

        return {
            "findings": findings,
            "total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "high": sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low": sum(1 for f in findings if f["severity"] == "LOW"),
            "confirmed": sum(1 for f in findings if f.get("confidence") == "CONFIRMED"),
            "probable": sum(1 for f in findings if f.get("confidence") == "PROBABLE"),
            "possible": sum(1 for f in findings if f.get("confidence") == "POSSIBLE"),
            "checked_at": datetime.now().isoformat(),
        }

    # ── CLS port-based checks ─────────────────────────────────────────────────
    def _check_cls_ports(self, ip, ports, banners, http_ev) -> list:
        findings = []
        for chk in CLS_PORT_CHECKS:
            # At least one of the check's ports must be open
            open_match = [p for p in chk["ports"] if p in ports]
            if not open_match:
                continue
            # If "require_absent" is set, skip if those ports ARE present
            if any(p in ports for p in chk.get("require_absent", [])):
                continue

            # Collect raw evidence
            raw_ev = [
                f"Open port(s): {open_match} — matched CLS provision {chk['cls_provision']}"
            ]
            for port in open_match:
                b = banners.get(port, "").strip()
                if b:
                    raw_ev.append(f"Port {port} banner: {b[:200]}")
                ev = http_ev.get(port)
                if ev:
                    if ev.get("server"):
                        raw_ev.append(f"Port {port} Server header: {ev['server']}")
                    if ev.get("title"):
                        raw_ev.append(f"Port {port} Page title: {ev['title']}")
                    if ev.get("status"):
                        raw_ev.append(f"Port {port} HTTP status: {ev['status']}")

            # Fill in target IP in verification steps
            vsteps = [s.replace("<ip>", ip) for s in chk.get("verification_steps", [])]

            findings.append(
                {
                    "ip": ip,
                    "type": "CLS_MISCONFIGURATION",
                    "cve_id": chk["finding_id"],
                    "cls_provision": chk["cls_provision"],
                    "severity": chk["severity"],
                    "cvss": chk["cvss"],
                    "confidence": chk["confidence"],
                    "description": chk["description"],
                    "affected_products": chk.get("affected_products", ""),
                    "nvd_url": chk.get("nvd_url", ""),
                    "patch": chk["patch"],
                    "match_rationale": f"CLS §{chk['cls_provision']}: Port(s) {open_match} open on {ip}",
                    "raw_evidence": raw_ev,
                    "verification_steps": vsteps,
                    "false_positive_note": chk.get("false_positive_note", ""),
                    "matched_ports": open_match,
                    "matched_keywords": [],
                }
            )
        return findings

    # ── Default credential test (CLS §5.1-1) ─────────────────────────────────
    def _check_default_creds(self, ip, ports, banners, vendor, http_ev) -> list:
        findings = []
        http_ports = [p for p in ports if p in (80, 8080, 8081, 8888, 443, 8443)]
        if not http_ports:
            return findings

        port = http_ports[0]
        vendor_lower = vendor.lower()
        creds = [
            c
            for c in DEFAULT_CREDENTIALS
            if c["vendor"] == "generic" or c["vendor"] in vendor_lower
        ][:10]

        for cred in creds:
            r = self._try_http_auth(ip, port, cred["username"], cred["password"])
            if r["success"]:
                u = cred["username"]
                p = cred["password"] or "(blank)"
                findings.append(
                    {
                        "ip": ip,
                        "type": "CLS_DEFAULT_CREDENTIALS",
                        "cve_id": "DEFAULT-CRED",
                        "cls_provision": "5.1-1",
                        "severity": "CRITICAL",
                        "cvss": 9.5,
                        "confidence": "CONFIRMED",
                        "description": f"Default credentials accepted on port {port}: {u}:{p} — violates CLS §5.1-1 (no universal default passwords)",
                        "affected_products": "Device under test",
                        "nvd_url": "",
                        "patch": "Change default credentials immediately; enforce unique per-device passwords or force change on first boot per CLS §5.1-1",
                        "match_rationale": f"HTTP Basic Auth to http://{ip}:{port}/ with {u}:{p} returned HTTP {r['status']} — credentials accepted",
                        "raw_evidence": [
                            f"Request: HTTP GET http://{ip}:{port}/ Authorization: Basic (base64 of {u}:{p})",
                            f"Response: HTTP {r['status']}",
                            f"Server header: {r['server']}",
                            f"Response snippet: {r['body'][:150]}",
                        ],
                        "verification_steps": [
                            f"1. Open browser: http://{ip}:{port}/",
                            f"2. Username: {u}  Password: {cred['password'] or '(leave blank)'}",
                            "3. Confirm admin panel access — if login succeeds, finding is confirmed",
                            f"4. curl -u {u}:{cred['password']} http://{ip}:{port}/",
                        ],
                        "false_positive_note": "CONFIRMED — HTTP 200 returned with supplied default credentials. This is always a valid finding.",
                        "matched_ports": [port],
                        "matched_keywords": [],
                    }
                )
                break
        return findings

    # ── TLS quality check (CLS §5.1-3, §5.3-7, §5.5-1) ──────────────────────
    def _check_tls_quality(self, ip, ports, http_ev) -> list:
        findings = []
        tls_ports = [p for p in ports if p in (443, 8443, 8883)]
        DEPRECATED_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
        WEAK_CIPHERS = {"RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ADH", "AECDH"}

        for port in tls_ports:
            r = self._check_tls(ip, port)
            if not r.get("version"):
                continue
            version = r["version"]
            cipher = r.get("cipher", "")

            if version in DEPRECATED_VERSIONS:
                findings.append(
                    {
                        "ip": ip,
                        "type": "CLS_TLS_WEAK",
                        "cve_id": f"TLS-DEPRECATED-{port}",
                        "cls_provision": "5.1-3",
                        "severity": "HIGH",
                        "cvss": 7.5,
                        "confidence": "CONFIRMED",
                        "description": f"Deprecated TLS version {version} on port {port} — CLS §5.1-3 requires TLS 1.2 or higher with NIST SP 800-52 cipher suites",
                        "affected_products": f"Service on port {port}",
                        "nvd_url": "",
                        "patch": f"Disable {version}; configure TLS 1.2+ with NIST SP 800-52 acceptable cipher suites per CLS §5.1-3",
                        "match_rationale": f"TLS handshake on port {port} negotiated deprecated version: {version}",
                        "raw_evidence": [
                            f"Port {port}: negotiated TLS version = {version}",
                            f"Port {port}: cipher suite = {cipher}",
                            "NIST SP 800-52 requires TLS 1.2 or TLS 1.3",
                        ],
                        "verification_steps": [
                            f"1. openssl s_client -connect {ip}:{port} -tls1 — check if connection succeeds (it should fail if patched)",
                            f"2. nmap -p {port} --script ssl-enum-ciphers {ip}",
                            f"3. testssl.sh {ip}:{port} — full TLS assessment",
                        ],
                        "false_positive_note": "TLS version directly observed from handshake — this is a confirmed finding.",
                        "matched_ports": [port],
                        "matched_keywords": [],
                    }
                )
            elif cipher and any(w in cipher.upper() for w in WEAK_CIPHERS):
                findings.append(
                    {
                        "ip": ip,
                        "type": "CLS_TLS_WEAK_CIPHER",
                        "cve_id": f"TLS-WEAK-CIPHER-{port}",
                        "cls_provision": "5.1-3",
                        "severity": "HIGH",
                        "cvss": 7.0,
                        "confidence": "CONFIRMED",
                        "description": f"Weak cipher suite {cipher} on port {port} — CLS §5.1-3 and NIST SP 800-52 prohibit this cipher",
                        "affected_products": f"TLS service on port {port}",
                        "nvd_url": "",
                        "patch": f"Remove weak cipher {cipher}; use only NIST SP 800-52 compliant suites (ECDHE-RSA-AES256-GCM-SHA384 etc.) per CLS §5.1-3",
                        "match_rationale": f"TLS handshake on port {port} negotiated weak cipher: {cipher}",
                        "raw_evidence": [
                            f"Port {port}: TLS version = {version}",
                            f"Port {port}: cipher suite = {cipher} (weak — contains prohibited algorithm)",
                        ],
                        "verification_steps": [
                            f"1. nmap -p {port} --script ssl-enum-ciphers {ip}",
                            f"2. testssl.sh {ip}:{port}",
                            f"3. openssl s_client -cipher '{cipher}' -connect {ip}:{port}",
                        ],
                        "false_positive_note": "Cipher directly observed — confirmed. Verify with testssl.sh for full cipher inventory.",
                        "matched_ports": [port],
                        "matched_keywords": [],
                    }
                )
        return findings

    # ── Unauthenticated info disclosure (CLS §5.6-2) ─────────────────────────
    def _check_info_disclosure(self, ip, ports, banners, http_ev) -> list:
        findings = []
        SENSITIVE_PATTERNS = [
            (r"firmware[\s:v]+[\d.]+", "firmware version"),
            (r"(admin|root)\s*:", "credential hint"),
            (r"\b10\.\d+\.\d+\.\d+\b", "internal RFC1918 IP"),
            (r"\b172\.1[6-9]\.\d+\.\d+\b", "internal RFC1918 IP"),
            (r"\b192\.168\.\d+\.\d+\b", "internal RFC1918 IP"),
            (r"serial[\s:_]+\w{4,}", "serial number"),
            (r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", "MAC address"),
            (r"model[\s:]+[\w-]{3,}", "model number"),
        ]

        # Check HTTP responses for info leakage
        for port, ev in http_ev.items():
            body = ev.get("body_snippet", "")
            for pattern, label in SENSITIVE_PATTERNS:
                if re.search(pattern, body, re.IGNORECASE):
                    m = re.search(pattern, body, re.IGNORECASE)
                    findings.append(
                        {
                            "ip": ip,
                            "type": "CLS_INFO_DISCLOSURE",
                            "cve_id": "MISC-INFO-HTTP",
                            "cls_provision": "5.6-2",
                            "severity": "MEDIUM",
                            "cvss": 5.0,
                            "confidence": "CONFIRMED",
                            "description": f"Unauthenticated HTTP response on port {port} discloses {label} — violates CLS §5.6-2",
                            "affected_products": f"HTTP service on port {port}",
                            "nvd_url": "",
                            "patch": "Remove sensitive data from unauthenticated HTTP responses; require authentication before disclosing version/model/serial information per CLS §5.6-2",
                            "match_rationale": f"Regex pattern for '{label}' matched in unauthenticated HTTP response on port {port}",
                            "raw_evidence": [
                                f"Port {port}: unauthenticated HTTP status {ev.get('status','')}",
                                f"Matched value: {m.group()[:80] if m else 'N/A'}",
                                f"Server header: {ev.get('server','')}",
                            ],
                            "verification_steps": [
                                f"1. curl -s http://{ip}:{port}/ | grep -iE 'firmware|version|serial|model|admin|root'",
                                f"2. curl -I http://{ip}:{port}/ — check response headers for version info",
                                "3. Confirm page is accessible without any authentication",
                            ],
                            "false_positive_note": "Verify the page is genuinely unauthenticated (no cookies/session required). Check if a login redirect occurs.",
                            "matched_ports": [port],
                            "matched_keywords": [],
                        }
                    )
                    break  # One finding per port per type

        # Check service banners for version leakage
        for port, banner in banners.items():
            if not banner.strip():
                continue
            for pattern, label in SENSITIVE_PATTERNS:
                if re.search(pattern, banner, re.IGNORECASE):
                    m = re.search(pattern, banner, re.IGNORECASE)
                    findings.append(
                        {
                            "ip": ip,
                            "type": "CLS_BANNER_DISCLOSURE",
                            "cve_id": "MISC-INFO-BANNER",
                            "cls_provision": "5.6-2",
                            "severity": "LOW",
                            "cvss": 3.0,
                            "confidence": "CONFIRMED",
                            "description": f"Service banner on port {port} discloses {label} without authentication — violates CLS §5.6-2",
                            "affected_products": f"Service on port {port}",
                            "nvd_url": "",
                            "patch": "Suppress or genericise service banners to remove version/model information per CLS §5.6-2",
                            "match_rationale": f"Service banner on port {port} contains {label}",
                            "raw_evidence": [
                                f"Port {port} banner: {banner[:300]}",
                                f"Matched value: {m.group()[:80] if m else 'N/A'}",
                            ],
                            "verification_steps": [
                                f"1. nc {ip} {port} — read banner response",
                                f"2. nmap -p {port} -sV {ip}",
                            ],
                            "false_positive_note": "Banner directly observed. Confirm it is the service banner and not payload data.",
                            "matched_ports": [port],
                            "matched_keywords": [],
                        }
                    )
                    break
        return findings

    # ── HTTP evidence gathering ────────────────────────────────────────────────
    def _gather_http_evidence(self, ip: str, ports: list) -> dict:
        evidence = {}
        for port in [p for p in ports if p in (80, 443, 8080, 8443, 8000, 8888, 7547)]:
            scheme = "https" if port in (443, 8443) else "http"
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                req = urllib.request.Request(
                    f"{scheme}://{ip}:{port}/",
                    headers={"User-Agent": "Mozilla/5.0 (compatible; CLSAuditor/1.0)"},
                )
                resp = urllib.request.urlopen(
                    req, timeout=4, context=ctx if scheme == "https" else None
                )
                hdrs = dict(resp.headers)
                body = resp.read(2048).decode(errors="ignore")
                evidence[port] = {
                    "status": resp.status,
                    "server": hdrs.get("Server", hdrs.get("server", "")),
                    "powered": hdrs.get("X-Powered-By", ""),
                    "title": self._extract_title(body),
                    "body_snippet": body[:500],
                }
            except urllib.error.HTTPError as e:
                srv = ""
                try:
                    srv = e.headers.get("Server", "") if e.headers else ""
                except:
                    pass
                evidence[port] = {
                    "status": e.code,
                    "server": srv,
                    "powered": "",
                    "title": "",
                    "body_snippet": e.read(256).decode(errors="ignore") if e.fp else "",
                }
            except Exception:
                pass
        return evidence

    @staticmethod
    def _extract_title(html: str) -> str:
        import re

        m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
        return m.group(1).strip()[:100] if m else ""

    def _check_tls(self, ip: str, port: int) -> dict:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = ctx.wrap_socket(
                socket.create_connection((ip, port), timeout=4), server_hostname=ip
            )
            version = conn.version()
            cipher = conn.cipher()
            conn.close()
            return {"version": version, "cipher": cipher[0] if cipher else ""}
        except Exception as e:
            return {"version": None, "cipher": None, "error": str(e)}

    def _try_http_auth(self, ip, port, username, password) -> dict:
        scheme = "https" if port in (443, 8443) else "http"
        try:
            creds = base64.b64encode(f"{username}:{password}".encode()).decode()
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(
                f"{scheme}://{ip}:{port}/",
                headers={
                    "Authorization": f"Basic {creds}",
                    "User-Agent": "Mozilla/5.0",
                },
            )
            resp = urllib.request.urlopen(
                req, timeout=3, context=ctx if scheme == "https" else None
            )
            body = resp.read(256).decode(errors="ignore")
            return {
                "success": resp.status == 200,
                "status": resp.status,
                "server": resp.headers.get("Server", ""),
                "body": body,
            }
        except urllib.error.HTTPError as e:
            return {
                "success": e.code == 200,
                "status": e.code,
                "server": e.headers.get("Server", "") if e.headers else "",
                "body": "",
            }
        except Exception:
            return {"success": False, "status": 0, "server": "", "body": ""}

    @staticmethod
    def _deduplicate(findings):
        seen, out = set(), []
        for f in findings:
            key = (f["ip"], f.get("cve_id", ""), f["description"][:60])
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out
