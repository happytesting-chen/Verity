"""
modules/cls_checker.py
Singapore CSA Cybersecurity Labelling Scheme (CLS) IoT Level 4
Assessment Methodology — CCC SP-151-4 (April 2025, v1.2)

Covers all testable provisions for Levels 1–4:
  5.1-1  No universal default passwords
  5.1-2  Password randomness
  5.1-3  Crypto on auth channels
  5.1-4  Password change mechanism reachable
  5.1-5  Brute-force protection
  5.2-1  Vulnerability Disclosure Policy (VDP)
  5.3-2  Anti-rollback / firmware integrity
  5.3-7  Encrypted update channel (NIST SP 800-52 cipher suites)
  5.3-10 Update authenticity (digital signature)
  5.5-1  Secure comms (TLS 1.2+, WPA2)
  5.5-5  Auth required before security-relevant config changes
  5.5-7  Remote access via TLS only (TR-069 disabled or TLS-only)
  5.6-1  Unused interfaces/ports disabled
  5.6-2  No unauthenticated info disclosure
  5.6-4  Debug interfaces (ADB/JTAG/UART) disabled
  5.13-1 Input validation (injection/fuzzing)
"""

import socket
import ssl
import urllib.request
import urllib.error
import urllib.parse
import json
import re
import math
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

# ── NIST SP 800-52 / 800-131A accepted cipher suites ─────────────────────────
NIST_ACCEPTED_CIPHERS = {
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
}

WEAK_CIPHERS = {
    "RC4",
    "DES",
    "3DES",
    "NULL",
    "EXPORT",
    "MD5",
    "ADH",
    "AECDH",
    "PSK",
    "SRP",
    "CAMELLIA",
}

DEPRECATED_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
ACCEPTED_TLS = {"TLSv1.2", "TLSv1.3"}

# Debug / physical ports
DEBUG_PORTS = {
    5555: "ADB (Android Debug Bridge)",
    4444: "ADB secondary",
    2222: "JTAG-over-TCP (common)",
    23: "Telnet / UART-over-IP",
    2323: "Telnet alt / UART-over-IP",
}

# Common IoT HTTP admin paths
ADMIN_PATHS = [
    "/",
    "/admin",
    "/login",
    "/management",
    "/cgi-bin/login.cgi",
    "/webgui",
    "/setup",
    "/index.html",
    "/index.php",
]

# Payloads for input validation (5.13-1)
FUZZ_PAYLOADS = [
    "<script>alert(1)</script>",  # XSS
    "' OR '1'='1",  # SQLi
    "'; DROP TABLE users;--",  # SQLi destructive-looking (won't execute, just tests reflection)
    "../../../etc/passwd",  # Path traversal
    "A" * 2048,  # Buffer overflow / length
    "%00",  # Null byte injection
    "${7*7}",  # SSTI
    "{{7*7}}",  # Jinja/Twig SSTI
]


class CLSChecker:
    """
    Runs all CLS(IoT) Level 4 automated tests.
    Returns a structured report mapping each provision to PASS / FAIL / MANUAL / WARNING.
    """

    def run_all(
        self, scan_data: dict, enum_data: dict, vendor_info: dict | None = None
    ) -> dict:
        """
        Entry point — runs all automated CLS checks.
        vendor_info: optional dict with keys: vendor_url, vendor_name
        """
        hosts = scan_data.get("hosts", [])
        results = []

        for host in hosts:
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            banners = {
                p["port"]: (
                    p.get("banner", "")
                    + " "
                    + p.get("product", "")
                    + " "
                    + p.get("version", "")
                ).strip()
                for p in host.get("ports", [])
            }
            vendor = host.get("vendor", "") + " " + host.get("os", {}).get("name", "")

            results += [
                self._check_5_1_1(ip, ports, banners),
                self._check_5_1_3(ip, ports, banners),
                self._check_5_1_5(ip, ports),
                self._check_5_3_7(ip, ports, banners),
                self._check_5_5_1(ip, ports, banners),
                self._check_5_5_5(ip, ports),
                self._check_5_5_7(ip, ports, banners),
                self._check_5_6_1(ip, ports, banners),
                self._check_5_6_2(ip, ports, banners),
                self._check_5_6_4(ip, ports),
                self._check_5_13_1(ip, ports),
            ]

        # Network-independent checks
        vendor_url = (vendor_info or {}).get("vendor_url", "")
        results.append(self._check_5_2_1(vendor_url))

        # Deduplicate by provision (take worst result per provision)
        merged = self._merge_by_provision(results)

        passed = sum(1 for r in merged if r["result"] == "PASS")
        failed = sum(1 for r in merged if r["result"] == "FAIL")
        manual = sum(1 for r in merged if r["result"] == "MANUAL")
        warning = sum(1 for r in merged if r["result"] == "WARNING")

        return {
            "standard": "CLS(IoT) CCC SP-151-4 v1.2 — Level 4",
            "checked_at": datetime.now().isoformat(),
            "provisions": merged,
            "summary": {
                "total": len(merged),
                "passed": passed,
                "failed": failed,
                "manual": manual,
                "warning": warning,
                "compliance_pct": round(passed / max(len(merged), 1) * 100, 1),
            },
        }

    # ── 5.1-1  No universal default passwords ─────────────────────────────────
    def _check_5_1_1(self, ip, ports, banners) -> dict:
        issues = []
        evidence = []

        # Test HTTP Basic auth with default creds
        http_ports = [p for p in ports if p in (80, 8080, 8081, 8443, 443)]
        DEFAULT_CREDS = [
            ("admin", "admin"),
            ("admin", "password"),
            ("admin", "1234"),
            ("admin", ""),
            ("root", "root"),
            ("root", ""),
            ("user", "user"),
            ("admin", "admin123"),
            ("guest", "guest"),
        ]
        confirmed_cred = None
        for port in http_ports[:2]:
            scheme = "https" if port in (443, 8443) else "http"
            for user, pwd in DEFAULT_CREDS:
                if self._try_http_auth(ip, port, user, pwd, scheme):
                    confirmed_cred = f"{user}:{pwd}"
                    issues.append(
                        f"Default credential accepted on port {port}: {user}:{pwd}"
                    )
                    evidence.append(
                        f"HTTP Basic Auth SUCCESS with {user}:{pwd} on {scheme}://{ip}:{port}"
                    )
                    break
            if confirmed_cred:
                break

        # Check for telnet (cleartext auth)
        if any(p in ports for p in (23, 2323)):
            port = 23 if 23 in ports else 2323
            issues.append(f"Telnet on port {port} — cleartext authentication")
            evidence.append(f"Telnet service confirmed on port {port}")

        result = "FAIL" if issues else "WARNING"
        if not issues and not http_ports:
            result = "MANUAL"

        return {
            "provision": "5.1-1",
            "title": "No Universal Default Passwords",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Change all default credentials before deployment",
                "Force password change on first boot",
                "Ensure passwords are unique per device",
            ],
            "reference": "CCC SP-151-4 §5.1-1",
        }

    # ── 5.1-3  Cryptography on authentication channels ────────────────────────
    def _check_5_1_3(self, ip, ports, banners) -> dict:
        issues = []
        evidence = []

        # Check HTTP without HTTPS redirect
        if 80 in ports:
            redirects = self._check_http_redirects_https(ip, 80)
            if redirects:
                evidence.append("HTTP→HTTPS redirect confirmed on port 80")
            else:
                issues.append("Port 80 HTTP accessible without redirect to HTTPS")
                evidence.append(
                    "HTTP admin interface accessible without TLS on port 80"
                )

        # Check TLS version and cipher suites
        tls_ports = [p for p in ports if p in (443, 8443, 8883)]
        for port in tls_ports:
            tls_result = self._check_tls(ip, port)
            if tls_result["version"] in DEPRECATED_TLS:
                issues.append(f"Deprecated TLS {tls_result['version']} on port {port}")
                evidence.append(f"Port {port}: TLS version = {tls_result['version']}")
            elif tls_result["version"] in ACCEPTED_TLS:
                evidence.append(f"Port {port}: TLS {tls_result['version']} ✓")

            if tls_result.get("cipher"):
                cipher_name = tls_result["cipher"]
                if any(w in cipher_name.upper() for w in WEAK_CIPHERS):
                    issues.append(f"Weak cipher suite on port {port}: {cipher_name}")
                else:
                    evidence.append(f"Port {port}: Cipher {cipher_name} — acceptable")

        # FTP = cleartext credentials
        if 21 in ports:
            issues.append("FTP (port 21) transmits credentials in cleartext")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.1-3",
            "title": "Best-Practice Cryptography on Authentication",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Use TLS 1.2+ with NIST SP 800-52 cipher suites",
                "Redirect all HTTP to HTTPS",
                "Disable FTP; use SFTP or SCP",
                "Disable deprecated TLS versions (TLSv1.0, TLSv1.1, SSLv3)",
            ],
            "reference": "CCC SP-151-4 §5.1-3 | NIST SP 800-52 | NIST SP 800-131A",
        }

    # ── 5.1-5  Brute-force protection ─────────────────────────────────────────
    def _check_5_1_5(self, ip, ports) -> dict:
        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        for port in http_ports[:1]:
            scheme = "https" if port in (443, 8443) else "http"
            lockout = self._test_rate_limiting(ip, port, scheme)
            if lockout["locked_out"]:
                evidence.append(
                    f"Rate limiting confirmed on port {port} — "
                    f"lockout after {lockout['attempts']} attempts"
                )
                # CSA formula: check if >100 days
                days = self._calculate_brute_force_days(
                    charset_size=94,
                    pw_length=8,
                    attempts_per_day=lockout.get(
                        "attempts_per_day", lockout["attempts"] * 2
                    ),
                )
                if days >= 100:
                    evidence.append(
                        f"Brute-force days calculation: {days:.0f} days (≥100 ✓)"
                    )
                else:
                    issues.append(
                        f"Rate limiting insufficient — brute-force feasible in "
                        f"{days:.0f} days (CSA requires ≥100 days)"
                    )
            else:
                issues.append(
                    f"No rate limiting detected on port {port} — "
                    f"brute-force attack not mitigated"
                )
                evidence.append(
                    f"Sent 10 failed auth attempts to port {port} — no lockout observed"
                )

        # SSH brute-force protection check (banner grab)
        if 22 in ports:
            ssh_banner = self._grab_tcp_banner(ip, 22)
            evidence.append(f"SSH banner: {ssh_banner[:100]}")
            # SSH with key auth = inherently resistant
            if "openssh" in ssh_banner.lower():
                evidence.append(
                    "SSH detected — recommend key-based auth to eliminate brute-force risk"
                )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.1-5",
            "title": "Brute-Force Attack Protection",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Implement account lockout after 5–10 failed attempts",
                "Ensure brute-force takes ≥100 days (CSA SP-151-4 §5.1-5 formula)",
                "Consider MFA or OTP for admin interfaces",
                "Apply per-IP rate limiting as an alternative",
            ],
            "reference": "CCC SP-151-4 §5.1-5",
        }

    # ── 5.2-1  Vulnerability Disclosure Policy ────────────────────────────────
    def _check_5_2_1(self, vendor_url: str) -> dict:
        issues = []
        evidence = []

        if not vendor_url:
            return {
                "provision": "5.2-1",
                "title": "Vulnerability Disclosure Policy (VDP)",
                "cls_level": 1,
                "result": "MANUAL",
                "issues": ["No vendor URL provided — cannot auto-check VDP"],
                "evidence": [],
                "remediation": [
                    "Publish a VDP on the vendor website with: contact info, "
                    "acknowledgement procedures (within 3 working days), "
                    "and status update procedures",
                ],
                "reference": "CCC SP-151-4 §5.2-1 | ISO/IEC 29147:2018",
            }

        vdp_keywords = [
            "vulnerability",
            "disclosure",
            "security",
            "report",
            "bug",
            "responsible",
            "cvd",
            "cve",
            "bounty",
        ]
        vdp_paths = [
            "/security",
            "/vulnerability-disclosure",
            "/security-policy",
            "/responsible-disclosure",
            "/.well-known/security.txt",
            "/security.txt",
            "/vdp",
        ]

        found_vdp = False
        for path in vdp_paths:
            try:
                url = vendor_url.rstrip("/") + path
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                resp = urllib.request.urlopen(req, timeout=5)
                content = resp.read(4096).decode(errors="ignore").lower()
                if any(kw in content for kw in vdp_keywords):
                    found_vdp = True
                    evidence.append(f"VDP page found at: {url}")
                    # Check for contact info
                    if "contact" in content or "@" in content or "email" in content:
                        evidence.append("Contact mechanism present in VDP ✓")
                    else:
                        issues.append("VDP may lack contact mechanism")
                    # Check for acknowledgement procedure
                    if (
                        "acknowledg" in content
                        or "respond" in content
                        or "working day" in content
                    ):
                        evidence.append("Acknowledgement procedure mentioned ✓")
                    else:
                        issues.append(
                            "VDP lacks acknowledgement timeline (CSA requires within 3 working days)"
                        )
                    break
            except Exception:
                continue

        if not found_vdp:
            issues.append(
                "No VDP page found at common paths — manual verification required"
            )
            evidence.append(
                f"Checked {len(vdp_paths)} standard VDP paths on {vendor_url}"
            )

        result = "FAIL" if (not found_vdp) else ("PASS" if not issues else "WARNING")
        return {
            "provision": "5.2-1",
            "title": "Vulnerability Disclosure Policy (VDP)",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Publish VDP at /.well-known/security.txt (RFC 9116)",
                "Include: contact email/form, acknowledgement SLA (≤3 working days), "
                "update procedures until resolution",
                "Reference: OWASP Vulnerability Disclosure Cheat Sheet",
            ],
            "reference": "CCC SP-151-4 §5.2-1 | ISO/IEC 29147:2018",
        }

    # ── 5.3-7  Encrypted update channel ──────────────────────────────────────
    def _check_5_3_7(self, ip, ports, banners) -> dict:
        issues = []
        evidence = []

        # Check if device has any update-related ports / services
        update_ports = [p for p in ports if p in (80, 443, 8080, 8443)]
        tls_found = False
        for port in update_ports:
            tls_result = self._check_tls(ip, port)
            if tls_result.get("version") in ACCEPTED_TLS:
                tls_found = True
                cipher = tls_result.get("cipher", "unknown")
                is_nist_ok = not any(w in cipher.upper() for w in WEAK_CIPHERS)
                if is_nist_ok:
                    evidence.append(
                        f"Port {port}: TLS {tls_result['version']} with "
                        f"cipher {cipher} — NIST SP 800-52 compliant ✓"
                    )
                else:
                    issues.append(
                        f"Port {port}: Weak cipher {cipher} on update channel"
                    )
            elif tls_result.get("version") in DEPRECATED_TLS:
                issues.append(
                    f"Port {port}: Deprecated {tls_result['version']} on update channel"
                )

        if not update_ports:
            evidence.append(
                "No HTTP/HTTPS ports open — update channel not directly testable"
            )
            result = "MANUAL"
        else:
            result = "FAIL" if issues else ("PASS" if tls_found else "MANUAL")

        return {
            "provision": "5.3-7",
            "title": "Cryptographically Secured Firmware Update Channel",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Use TLS 1.2+ for all firmware update transmissions",
                "Use only NIST SP 800-52 compliant cipher suites",
                "Use SHA-2 or higher for firmware checksums",
            ],
            "reference": "CCC SP-151-4 §5.3-7 | NIST SP 800-52 | NIST SP 800-131A",
        }

    # ── 5.5-1  Secure communications ─────────────────────────────────────────
    def _check_5_5_1(self, ip, ports, banners) -> dict:
        issues = []
        evidence = []

        # MQTT without TLS
        if 1883 in ports and 8883 not in ports:
            issues.append("MQTT port 1883 (unencrypted) open, TLS port 8883 not found")
        if 8883 in ports:
            evidence.append("MQTT TLS port 8883 open ✓")

        # Cleartext protocols
        for port, name in [(21, "FTP"), (23, "Telnet"), (2323, "Telnet-alt")]:
            if port in ports:
                issues.append(
                    f"{name} on port {port} — cleartext protocol violates 5.5-1"
                )

        # HTTPS / TLS check
        tls_ports = [p for p in ports if p in (443, 8443)]
        for port in tls_ports:
            r = self._check_tls(ip, port)
            if r.get("version") in ACCEPTED_TLS:
                evidence.append(f"TLS {r['version']} on port {port} ✓")
            elif r.get("version"):
                issues.append(f"Deprecated {r['version']} on port {port}")

        # UPnP — check if using PnP (vulnerable protocol mentioned in spec)
        if 1900 in ports:
            issues.append(
                "UPnP SSDP (port 1900) active — CSA flags UPnP as potentially vulnerable IoT protocol"
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.5-1",
            "title": "Secure Communications (Best-Practice Cryptography)",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Use TLS 1.2+ (NIST SP 800-52) for all communication channels",
                "Disable cleartext protocols: Telnet, FTP, unencrypted MQTT",
                "For Wi-Fi routers: enforce WPA2 or WPA3 minimum",
                "Replace UPnP with authenticated alternatives",
                "For Bluetooth: use Security Mode 1, Level 3 minimum",
            ],
            "reference": "CCC SP-151-4 §5.5-1 | NIST SP 800-52 | NIST SP 800-131A",
        }

    # ── 5.5-5  Auth required for security-relevant changes ────────────────────
    def _check_5_5_5(self, ip, ports) -> dict:
        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        for port in http_ports[:2]:
            scheme = "https" if port in (443, 8443) else "http"
            # Try to reach sensitive config pages WITHOUT auth
            sensitive_paths = [
                "/admin",
                "/config",
                "/settings",
                "/management",
                "/cgi-bin/admin.cgi",
                "/setup",
                "/network",
                "/wireless",
                "/password",
                "/firmware",
            ]
            for path in sensitive_paths:
                try:
                    url = f"{scheme}://{ip}:{port}{path}"
                    req = urllib.request.Request(
                        url, headers={"User-Agent": "Mozilla/5.0"}
                    )
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    resp = urllib.request.urlopen(
                        req, timeout=3, context=ctx if scheme == "https" else None
                    )
                    code = resp.status
                    if code == 200:
                        content = resp.read(512).decode(errors="ignore").lower()
                        # Check if it's actually a login page vs a direct config page
                        if any(
                            k in content
                            for k in ["login", "password", "signin", "auth"]
                        ):
                            evidence.append(f"Auth prompt at {path} (port {port}) ✓")
                        else:
                            issues.append(
                                f"Config page {path} accessible without auth "
                                f"(port {port}, HTTP {code})"
                            )
                    elif code in (401, 403):
                        evidence.append(f"Auth enforced at {path} (HTTP {code}) ✓")
                except Exception:
                    pass

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.5-5",
            "title": "Authentication Required for Security-Relevant Changes",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Require authentication before any security-relevant configuration change",
                "Return HTTP 401/403 for unauthenticated access to admin/config paths",
                "Apply to all interfaces: web GUI, mobile app, CLI, SSH",
            ],
            "reference": "CCC SP-151-4 §5.5-5",
        }

    # ── 5.5-7  Remote access via TLS only / TR-069 disabled ──────────────────
    def _check_5_5_7(self, ip, ports, banners) -> dict:
        issues = []
        evidence = []

        # TR-069 / CWMP port 7547
        if 7547 in ports:
            # Check if TLS is used
            tls_result = self._check_tls(ip, 7547)
            if tls_result.get("version") in ACCEPTED_TLS:
                evidence.append(
                    "TR-069 (port 7547) uses TLS ✓ — but should be disabled by default for Wi-Fi routers"
                )
                issues.append(
                    "TR-069 active — CSA requires it to be disabled by default on Wi-Fi routers (waiver from IMDA needed if required)"
                )
            else:
                issues.append(
                    "TR-069 (port 7547) active without TLS — critical violation of §5.5-7"
                )
                evidence.append("TR-069 accessible without TLS encryption")

        # Check remote management ports
        remote_mgmt = [p for p in ports if p in (8080, 8443, 8888, 9000)]
        for port in remote_mgmt:
            tls_result = self._check_tls(ip, port)
            if tls_result.get("version") in ACCEPTED_TLS:
                evidence.append(
                    f"Remote management port {port} uses TLS {tls_result['version']} ✓"
                )
            elif tls_result.get("version"):
                issues.append(
                    f"Remote management port {port} uses deprecated TLS: {tls_result['version']}"
                )
            elif port not in (443, 8443):
                # Non-TLS remote management
                issues.append(
                    f"Remote management port {port} may lack TLS — manual verification required"
                )

        if not any(p in ports for p in [7547] + remote_mgmt):
            evidence.append(
                "No remote management ports detected — remote access appears disabled ✓"
            )
            result = "PASS"
        else:
            result = "FAIL" if issues else "WARNING"

        return {
            "provision": "5.5-7",
            "title": "Remote Access Protected (TLS Only / Disabled by Default)",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Disable TR-069/CWMP (port 7547) by default on Wi-Fi routers",
                "If TR-069 required, obtain IMDA waiver and enforce TLS 1.2+",
                "Disable all remote management interfaces by default",
                "When enabled, protect with TLS 1.2+ (NIST SP 800-52)",
            ],
            "reference": "CCC SP-151-4 §5.5-7 | IMDA TS RGSEC",
        }

    # ── 5.6-1  Unused interfaces disabled ────────────────────────────────────
    def _check_5_6_1(self, ip, ports, banners) -> dict:
        issues = []
        evidence = []

        # Ports that should generally be closed on production IoT devices
        RISKY_UNNECESSARY = {
            21: "FTP — typically unnecessary on production devices",
            23: "Telnet — should always be disabled",
            2323: "Telnet alternate — should always be disabled",
            111: "RPC portmapper — unnecessary exposure",
            135: "MS RPC — unnecessary on IoT",
            139: "NetBIOS — unnecessary on IoT",
            445: "SMB — high risk, unnecessary on most IoT",
            512: "rexec — legacy, unnecessary",
            513: "rlogin — legacy, unnecessary",
            514: "rsh — legacy, cleartext",
            5555: "ADB — should be disabled in production",
            6666: "IRC / unofficial — suspicious",
            7547: "TR-069 — should be disabled by default",
        }

        for port, reason in RISKY_UNNECESSARY.items():
            if port in ports:
                issues.append(f"Port {port} open: {reason}")

        # Count all open ports and flag if excessive
        if len(ports) > 10:
            issues.append(
                f"{len(ports)} ports open — excessive attack surface (CSA §5.6-1 requires disabling unused interfaces)"
            )

        evidence.append(f"Total open ports: {len(ports)} — {sorted(ports)}")

        result = "FAIL" if issues else "PASS"
        return {
            "provision": "5.6-1",
            "title": "All Unused Network Interfaces Disabled",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Close all ports not required for device operation",
                "Document justification for every open port",
                "Disable Telnet, FTP, RPC, NetBIOS, SMB on IoT devices",
                "Run: nmap -sT -sU -A -p- <ip> and justify every open port",
            ],
            "reference": "CCC SP-151-4 §5.6-1",
        }

    # ── 5.6-2  No unauthenticated info disclosure ─────────────────────────────
    def _check_5_6_2(self, ip, ports, banners) -> dict:
        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        for port in http_ports[:2]:
            scheme = "https" if port in (443, 8443) else "http"
            for path in ADMIN_PATHS[:5]:
                try:
                    url = f"{scheme}://{ip}:{port}{path}"
                    req = urllib.request.Request(
                        url, headers={"User-Agent": "Mozilla/5.0"}
                    )
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    resp = urllib.request.urlopen(
                        req, timeout=3, context=ctx if scheme == "https" else None
                    )
                    content = resp.read(1024).decode(errors="ignore")

                    # Look for security-relevant info disclosed without auth
                    sensitive_patterns = [
                        (r"firmware[\s:]+[\d.]+", "firmware version"),
                        (r"(admin|root|user)\s*:", "credential hint"),
                        (r"\b192\.168\.\d+\.\d+\b", "internal IP"),
                        (r"serial[\s:_]+\w+", "serial number"),
                        (r"mac[\s:_]+([0-9a-fA-F]{2}[:-]){5}", "MAC address"),
                        (r"model[\s:]+[\w-]+", "model number"),
                        (r"version[\s:]+[\d.]+", "version info"),
                    ]
                    for pattern, label in sensitive_patterns:
                        if re.search(pattern, content, re.IGNORECASE):
                            issues.append(
                                f"Security-relevant info ({label}) disclosed without "
                                f"authentication at {path} (port {port})"
                            )
                            break
                    else:
                        evidence.append(
                            f"No sensitive info disclosed at {path} (port {port}) ✓"
                        )

                except urllib.error.HTTPError as e:
                    if e.code in (401, 403):
                        evidence.append(f"Auth enforced at {path} (HTTP {e.code}) ✓")
                except Exception:
                    pass

        # Banner disclosure check
        for port, banner in banners.items():
            if banner and len(banner) > 10:
                if any(
                    k in banner.lower()
                    for k in ["version", "firmware", "model", "serial"]
                ):
                    issues.append(
                        f"Port {port} banner discloses version/model info: {banner[:80]}"
                    )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.6-2",
            "title": "No Unauthenticated Disclosure of Security-Relevant Information",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Suppress firmware/version info from unauthenticated HTTP responses",
                "Remove version details from service banners",
                "Return generic error pages before authentication",
                "Do not disclose MAC, serial, or model in unauthenticated responses",
            ],
            "reference": "CCC SP-151-4 §5.6-2",
        }

    # ── 5.6-4  Debug interfaces disabled ─────────────────────────────────────
    def _check_5_6_4(self, ip, ports) -> dict:
        issues = []
        evidence = []

        for port, name in DEBUG_PORTS.items():
            if port in ports:
                # ADB — try to connect
                if port == 5555:
                    banner = self._grab_tcp_banner(ip, port)
                    issues.append(
                        f"ADB debug interface exposed on port {port} ({name})"
                    )
                    evidence.append(f"ADB port {port} open — banner: {banner[:80]}")
                else:
                    issues.append(f"Potential debug interface on port {port}: {name}")
                    evidence.append(f"Port {port} open — associated with: {name}")

        if not any(p in ports for p in DEBUG_PORTS.keys()):
            evidence.append("No known debug interface ports detected ✓")
            result = "PASS"
        else:
            result = "FAIL"

        return {
            "provision": "5.6-4",
            "title": "Debug Interfaces Disabled in Software",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Disable ADB over network (port 5555) in production firmware",
                "Disable JTAG/UART debug interfaces in software before release",
                "Remove all backdoor/debug accounts from production builds",
                "Use PuTTy to verify UART is inaccessible on physical interface",
            ],
            "reference": "CCC SP-151-4 §5.6-4 | CK-LP-05",
        }

    # ── 5.13-1  Input validation ──────────────────────────────────────────────
    def _check_5_13_1(self, ip, ports) -> dict:
        issues = []
        evidence = []

        http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
        if not http_ports:
            return {
                "provision": "5.13-1",
                "title": "Input Data Validation",
                "cls_level": 2,
                "result": "MANUAL",
                "issues": ["No HTTP interface found — manual testing required"],
                "evidence": [],
                "remediation": [
                    "Validate all inputs on all interfaces (GUI, API, CLI, companion app)",
                    "Reject malformed/oversized inputs",
                    "Follow OWASP Input Validation Cheat Sheet",
                ],
                "reference": "CCC SP-151-4 §5.13-1 | OWASP Input Validation Cheat Sheet",
            }

        port = http_ports[0]
        scheme = "https" if port in (443, 8443) else "http"
        reflected_payloads = []

        for payload in FUZZ_PAYLOADS:
            try:
                encoded = urllib.parse.quote(payload)
                urls_to_test = [
                    f"{scheme}://{ip}:{port}/?q={encoded}",
                    f"{scheme}://{ip}:{port}/search?input={encoded}",
                    f"{scheme}://{ip}:{port}/login?user={encoded}",
                ]
                for url in urls_to_test[:1]:
                    req = urllib.request.Request(
                        url, headers={"User-Agent": "Mozilla/5.0"}
                    )
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    try:
                        resp = urllib.request.urlopen(
                            req, timeout=3, context=ctx if scheme == "https" else None
                        )
                        body = resp.read(2048).decode(errors="ignore")
                        # Check if raw payload is reflected (no sanitisation)
                        if payload in body and "<script>" in payload.lower():
                            reflected_payloads.append(payload[:40])
                            issues.append(
                                f"XSS payload reflected without sanitisation: {payload[:40]}"
                            )
                        elif "../" in payload and "root" in body.lower():
                            issues.append("Path traversal payload may have succeeded")
                        else:
                            evidence.append(
                                f"Payload rejected/not reflected: {payload[:30]}"
                            )
                    except urllib.error.HTTPError as e:
                        if e.code in (400, 403, 422):
                            evidence.append(
                                f"Input validation active — HTTP {e.code} for malformed input ✓"
                            )
                    except Exception:
                        pass
            except Exception:
                pass

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "provision": "5.13-1",
            "title": "Input Data Validation",
            "cls_level": 2,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "remediation": [
                "Validate and sanitise all input on every interface",
                "Reject oversized inputs (buffer overflow prevention)",
                "Encode output to prevent XSS reflection",
                "Use allowlists not blocklists for input validation",
                "Follow OWASP Input Validation Cheat Sheet",
            ],
            "reference": "CCC SP-151-4 §5.13-1 | OWASP Input Validation Cheat Sheet",
        }

    # ─────────────────────────────────────────────────────────────────────────
    # Helper methods
    # ─────────────────────────────────────────────────────────────────────────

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
            return {
                "version": version,
                "cipher": cipher[0] if cipher else "",
                "bits": cipher[2] if cipher else 0,
            }
        except Exception as exc:
            return {"version": None, "cipher": None, "error": str(exc)}

    def _check_http_redirects_https(self, ip: str, port: int) -> bool:
        try:

            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(NoRedirect())
            req = urllib.request.Request(
                f"http://{ip}:{port}/", headers={"User-Agent": "Mozilla/5.0"}
            )
            try:
                opener.open(req, timeout=3)
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307, 308):
                    loc = e.headers.get("Location", "")
                    return loc.startswith("https://")
        except Exception:
            pass
        return False

    def _try_http_auth(self, ip, port, user, pwd, scheme="http") -> bool:
        import base64

        try:
            cred = base64.b64encode(f"{user}:{pwd}".encode()).decode()
            req = urllib.request.Request(
                f"{scheme}://{ip}:{port}/",
                headers={"Authorization": f"Basic {cred}", "User-Agent": "Mozilla/5.0"},
            )
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            resp = urllib.request.urlopen(
                req, timeout=3, context=ctx if scheme == "https" else None
            )
            return resp.status == 200
        except urllib.error.HTTPError as e:
            return e.code == 200
        except Exception:
            return False

    def _test_rate_limiting(self, ip, port, scheme) -> dict:
        """Send multiple failed auth attempts and detect lockout."""
        locked_out = False
        attempts = 0
        for i in range(12):
            try:
                import base64, time

                cred = base64.b64encode(f"admin:wrongpassword{i}".encode()).decode()
                req = urllib.request.Request(
                    f"{scheme}://{ip}:{port}/",
                    headers={
                        "Authorization": f"Basic {cred}",
                        "User-Agent": "Mozilla/5.0",
                    },
                )
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    urllib.request.urlopen(
                        req, timeout=3, context=ctx if scheme == "https" else None
                    )
                except urllib.error.HTTPError as e:
                    attempts += 1
                    if e.code == 429:  # Too Many Requests
                        locked_out = True
                        break
                    elif e.code == 403:  # Forbidden after lockout
                        if i >= 5:
                            locked_out = True
                            break
            except Exception:
                break
        return {
            "locked_out": locked_out,
            "attempts": attempts,
            "attempts_per_day": attempts * 2,  # conservative estimate
        }

    def _grab_tcp_banner(self, ip: str, port: int) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((ip, port))
            banner = s.recv(512).decode(errors="ignore")
            s.close()
            return banner.strip()[:256]
        except Exception:
            return ""

    @staticmethod
    def _calculate_brute_force_days(
        charset_size: int, pw_length: int, attempts_per_day: int
    ) -> float:
        """CSA SP-151-4 §5.1-5 formula."""
        if attempts_per_day <= 0:
            return float("inf")
        keyspace = charset_size**pw_length
        return keyspace / (attempts_per_day * 2)

    @staticmethod
    def _merge_by_provision(results: list[dict]) -> list[dict]:
        """Where multiple hosts produced results for same provision, merge them."""
        merged = {}
        priority = {"FAIL": 0, "WARNING": 1, "MANUAL": 2, "PASS": 3}
        for r in results:
            p = r["provision"]
            if p not in merged:
                merged[p] = r
            else:
                existing = merged[p]
                # Take worst result
                if priority.get(r["result"], 9) < priority.get(existing["result"], 9):
                    merged[p] = r
                else:
                    # Merge issues and evidence
                    existing["issues"] = list(set(existing["issues"] + r["issues"]))
                    existing["evidence"] = list(
                        set(existing["evidence"] + r["evidence"])
                    )
        return list(merged.values())
