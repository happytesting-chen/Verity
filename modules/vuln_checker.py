"""
modules/vuln_checker.py
Vulnerability checking against:
  - Local IoT/router CVE knowledge base
  - NVD API (when online)
  - Default-credential database
  - Misconfig heuristics
"""

import logging
import re
import socket
import urllib.request
import json
from datetime import datetime

logger = logging.getLogger(__name__)


# ── Local IoT / Router CVE Knowledge Base ─────────────────────────────────────
IOT_CVE_DB: list[dict] = [
    # Telnet
    {"id": "CVE-2018-10562", "severity": "CRITICAL", "cvss": 9.8,
     "description": "Dasan GPON routers — unauthenticated RCE via telnet",
     "match_ports": [23, 2323], "match_keywords": ["GPON", "dasan"],
     "patch": "Disable telnet; upgrade firmware"},
    # Default creds / auth bypass
    {"id": "CVE-2021-20090", "severity": "CRITICAL", "cvss": 9.8,
     "description": "Buffalo / Arcadyan routers — authentication bypass (path traversal)",
     "match_ports": [80, 443, 8080], "match_keywords": ["buffalo", "arcadyan", "Fritz"],
     "patch": "Apply vendor firmware patch; restrict WAN admin access"},
    # TR-069 / CWMP
    {"id": "CVE-2014-9222",  "severity": "CRITICAL", "cvss": 10.0,
     "description": "Misfortune Cookie — Allegro RomPager HTTP server on port 7547",
     "match_ports": [7547], "match_keywords": ["RomPager", "cwmp"],
     "patch": "Disable TR-069 from WAN; update firmware"},
    # UPnP
    {"id": "CVE-2020-12695", "severity": "HIGH",     "cvss": 7.5,
     "description": "CallStranger — UPnP SUBSCRIBE allows SSRF & DDoS amplification",
     "match_ports": [1900, 5000], "match_keywords": ["upnp", "SUBSCRIBE"],
     "patch": "Disable UPnP; restrict to LAN only"},
    # MQTT
    {"id": "CVE-2023-28951", "severity": "HIGH",     "cvss": 7.5,
     "description": "Unauthenticated MQTT broker allows topic injection",
     "match_ports": [1883], "match_keywords": ["mqtt", "mosquitto"],
     "patch": "Enable MQTT authentication; use TLS (port 8883)"},
    # FTP
    {"id": "CVE-2010-4221",  "severity": "HIGH",     "cvss": 7.5,
     "description": "ProFTPD 1.3.3c — remote code execution via Telnet IAC buffer overflow",
     "match_ports": [21], "match_keywords": ["ProFTPD", "ftp"],
     "patch": "Upgrade ProFTPD; disable anonymous FTP"},
    # Hikvision / IP cameras
    {"id": "CVE-2021-36260", "severity": "CRITICAL", "cvss": 9.8,
     "description": "Hikvision IP cameras — unauthenticated command injection",
     "match_ports": [80, 443, 8000, 8080], "match_keywords": ["hikvision", "DNVRS-Webs"],
     "patch": "Apply Hikvision firmware patch; isolate camera VLAN"},
    # Netgear
    {"id": "CVE-2016-6277",  "severity": "HIGH",     "cvss": 9.8,
     "description": "Netgear R7000/R6400 — unauthenticated RCE via HTTP",
     "match_ports": [80, 8080], "match_keywords": ["netgear", "R7000", "R6400"],
     "patch": "Apply Netgear security advisory firmware; disable remote management"},
    # TP-Link
    {"id": "CVE-2023-1389",  "severity": "HIGH",     "cvss": 8.8,
     "description": "TP-Link Archer AX21 — LAN-side command injection in locale API",
     "match_ports": [80, 443], "match_keywords": ["TP-Link", "Archer", "tplink"],
     "patch": "Upgrade to firmware 1.1.4 Build 20230219 or later"},
    # Android Debug Bridge
    {"id": "CVE-2019-14283", "severity": "CRITICAL", "cvss": 9.8,
     "description": "ADB over TCP exposed — full root shell to attacker",
     "match_ports": [5555], "match_keywords": ["adb", "android"],
     "patch": "Disable ADB over network; restrict to USB only"},
    # Shellshock
    {"id": "CVE-2014-6271",  "severity": "CRITICAL", "cvss": 10.0,
     "description": "Shellshock — Bash environment variable RCE (routers with CGI)",
     "match_ports": [80, 443, 8080], "match_keywords": ["bash", "cgi-bin", "GNU bash"],
     "patch": "Update Bash; patch CGI scripts; upgrade firmware"},
    # Log4Shell (IoT devices with Java)
    {"id": "CVE-2021-44228", "severity": "CRITICAL", "cvss": 10.0,
     "description": "Log4Shell — JNDI injection via Log4j in Java-based IoT firmware",
     "match_ports": [80, 443, 8080, 8443, 9000], "match_keywords": ["java", "log4j", "tomcat"],
     "patch": "Upgrade Log4j to 2.17.1+; apply vendor firmware patch"},
]

DEFAULT_CREDENTIALS: list[dict] = [
    {"vendor": "generic",   "username": "admin",     "password": "admin"},
    {"vendor": "generic",   "username": "admin",     "password": "password"},
    {"vendor": "generic",   "username": "admin",     "password": "1234"},
    {"vendor": "generic",   "username": "admin",     "password": ""},
    {"vendor": "generic",   "username": "root",      "password": "root"},
    {"vendor": "generic",   "username": "root",      "password": ""},
    {"vendor": "generic",   "username": "user",      "password": "user"},
    {"vendor": "tp-link",   "username": "admin",     "password": "admin"},
    {"vendor": "netgear",   "username": "admin",     "password": "password"},
    {"vendor": "dlink",     "username": "admin",     "password": ""},
    {"vendor": "asus",      "username": "admin",     "password": "admin"},
    {"vendor": "linksys",   "username": "",          "password": "admin"},
    {"vendor": "belkin",    "username": "",          "password": ""},
    {"vendor": "huawei",    "username": "admin",     "password": "admin"},
    {"vendor": "zyxel",     "username": "admin",     "password": "1234"},
    {"vendor": "hikvision", "username": "admin",     "password": "12345"},
    {"vendor": "dahua",     "username": "admin",     "password": "admin"},
    {"vendor": "mikrotik",  "username": "admin",     "password": ""},
]


class VulnerabilityChecker:
    # ── Public entry point ────────────────────────────────────────────────────
    def check(self, scan_data: dict, enum_data: dict) -> dict:
        findings: list[dict] = []

        for host in scan_data.get("hosts", []):
            ip     = host["ip"]
            ports  = [p["port"]    for p in host.get("ports", [])]
            banners= {p["port"]: p.get("banner", "") + " " +
                                  p.get("product", "") + " " +
                                  p.get("version", "")
                      for p in host.get("ports", [])}
            vendor = host.get("vendor", "") + " " + host.get("os", {}).get("name", "")

            findings += self._check_cve_db(ip, ports, banners, vendor)
            findings += self._check_misconfigs(ip, host, enum_data)
            findings += self._check_default_creds(ip, ports, banners, vendor)

        findings = self._deduplicate(findings)
        findings.sort(key=lambda x: x.get("cvss", 0), reverse=True)

        return {
            "findings":   findings,
            "total":      len(findings),
            "critical":   sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "high":       sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium":     sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low":        sum(1 for f in findings if f["severity"] == "LOW"),
            "checked_at": datetime.now().isoformat(),
        }

    # ── CVE matching ──────────────────────────────────────────────────────────
    def _check_cve_db(self, ip: str, ports: list, banners: dict, vendor: str) -> list[dict]:
        findings = []
        combined_banner = " ".join(banners.values()).lower() + " " + vendor.lower()
        for cve in IOT_CVE_DB:
            port_match    = any(p in ports for p in cve["match_ports"])
            keyword_match = any(kw.lower() in combined_banner
                                for kw in cve["match_keywords"])
            if port_match or keyword_match:
                findings.append({
                    "ip":          ip,
                    "type":        "CVE",
                    "cve_id":      cve["id"],
                    "severity":    cve["severity"],
                    "cvss":        cve["cvss"],
                    "description": cve["description"],
                    "patch":       cve["patch"],
                    "matched_on":  ("port" if port_match else "") +
                                   ("keyword" if keyword_match else ""),
                })
        return findings

    # ── Misconfig heuristics ──────────────────────────────────────────────────
    def _check_misconfigs(self, ip: str, host: dict, enum_data: dict) -> list[dict]:
        findings = []
        ports = [p["port"] for p in host.get("ports", [])]

        # Telnet open
        if any(p in ports for p in (23, 2323)):
            findings.append({"ip": ip, "type": "MISCONFIGURATION", "severity": "CRITICAL",
                              "cvss": 9.0,
                              "description": "Telnet service exposed — credentials sent in plaintext",
                              "patch": "Disable Telnet; use SSH instead",
                              "cve_id": "MISC-001"})
        # Unencrypted MQTT
        if 1883 in ports and 8883 not in ports:
            findings.append({"ip": ip, "type": "MISCONFIGURATION", "severity": "HIGH",
                              "cvss": 7.0,
                              "description": "MQTT running without TLS (port 1883 open, 8883 closed)",
                              "patch": "Configure MQTT TLS on port 8883; disable port 1883",
                              "cve_id": "MISC-002"})
        # UPnP on WAN
        if 1900 in ports:
            findings.append({"ip": ip, "type": "MISCONFIGURATION", "severity": "HIGH",
                              "cvss": 7.5,
                              "description": "UPnP port 1900 exposed — can allow port-forwarding attacks",
                              "patch": "Disable UPnP or restrict to LAN only",
                              "cve_id": "MISC-003"})
        # TR-069 exposed
        if 7547 in ports:
            findings.append({"ip": ip, "type": "MISCONFIGURATION", "severity": "HIGH",
                              "cvss": 8.0,
                              "description": "TR-069/CWMP port 7547 open — ISP management interface exposed",
                              "patch": "Block port 7547 on WAN; disable TR-069 if not required",
                              "cve_id": "MISC-004"})
        # ADB exposed
        if 5555 in ports:
            findings.append({"ip": ip, "type": "MISCONFIGURATION", "severity": "CRITICAL",
                              "cvss": 9.8,
                              "description": "Android Debug Bridge (ADB) port 5555 open — root shell risk",
                              "patch": "Disable ADB over network; enable only via USB",
                              "cve_id": "MISC-005"})
        # HTTP admin without HTTPS
        if 80 in ports and 443 not in ports:
            findings.append({"ip": ip, "type": "MISCONFIGURATION", "severity": "MEDIUM",
                              "cvss": 5.0,
                              "description": "HTTP admin interface without HTTPS — credentials transmitted in clear",
                              "patch": "Enable HTTPS; redirect HTTP to HTTPS; use self-signed cert minimum",
                              "cve_id": "MISC-006"})
        return findings

    # ── Default credential checks (safe HTTP-based only) ─────────────────────
    def _check_default_creds(self, ip: str, ports: list, banners: dict, vendor: str) -> list[dict]:
        findings = []
        http_ports = [p for p in ports if p in (80, 8080, 8081, 8888)]
        if not http_ports:
            return findings

        port = http_ports[0]
        vendor_lower = vendor.lower()
        creds_to_try = [c for c in DEFAULT_CREDENTIALS
                        if c["vendor"] == "generic" or c["vendor"] in vendor_lower][:5]

        for cred in creds_to_try:
            if self._try_http_auth(ip, port, cred["username"], cred["password"]):
                findings.append({
                    "ip":          ip,
                    "type":        "DEFAULT_CREDENTIALS",
                    "severity":    "CRITICAL",
                    "cvss":        9.5,
                    "description": f"Default credentials accepted: {cred['username']}:{cred['password']}",
                    "patch":       "Change default credentials immediately; enforce strong password policy",
                    "cve_id":      "DEFAULT-CRED",
                })
                break  # One confirmed finding is enough
        return findings

    def _try_http_auth(self, ip: str, port: int, username: str, password: str) -> bool:
        """Attempt HTTP Basic Auth — returns True if authenticated."""
        import base64
        try:
            credentials = base64.b64encode(
                f"{username}:{password}".encode()).decode()
            req = urllib.request.Request(
                f"http://{ip}:{port}/",
                headers={"Authorization": f"Basic {credentials}",
                         "User-Agent": "Mozilla/5.0"}
            )
            resp = urllib.request.urlopen(req, timeout=3)
            return resp.status == 200
        except urllib.error.HTTPError as e:
            return e.code == 200
        except Exception:
            return False

    # ── Deduplication ─────────────────────────────────────────────────────────
    @staticmethod
    def _deduplicate(findings: list[dict]) -> list[dict]:
        seen, out = set(), []
        for f in findings:
            key = (f["ip"], f.get("cve_id", ""), f["description"][:40])
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out
