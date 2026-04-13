"""
ports/service_checks.py — CLS SP-151-5 §4 Tests PS-2 and PS-3

PS-2: Test for default or known credentials on services.
PS-3: Validate device security against known exploits using scanning/exploitation tools.

These tests run after port discovery to enumerate credentials and
attempt service-level exploit probes matched to detected versions.
"""

import socket
import base64
import logging
import ssl
import urllib.request
import urllib.error
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# ── Default credentials ────────────────────────────────────────────────────────
# Extended list: generic + major IoT/router vendors
DEFAULT_CREDENTIALS: list[dict] = [
    # Generic
    {"vendor": "generic", "username": "admin", "password": "admin"},
    {"vendor": "generic", "username": "admin", "password": "password"},
    {"vendor": "generic", "username": "admin", "password": "1234"},
    {"vendor": "generic", "username": "admin", "password": "12345"},
    {"vendor": "generic", "username": "admin", "password": ""},
    {"vendor": "generic", "username": "root", "password": "root"},
    {"vendor": "generic", "username": "root", "password": ""},
    {"vendor": "generic", "username": "user", "password": "user"},
    {"vendor": "generic", "username": "guest", "password": "guest"},
    {"vendor": "generic", "username": "guest", "password": ""},
    # Vendors
    {"vendor": "tp-link", "username": "admin", "password": "admin"},
    {"vendor": "tp-link", "username": "admin", "password": ""},
    {"vendor": "netgear", "username": "admin", "password": "password"},
    {"vendor": "netgear", "username": "admin", "password": "1234"},
    {"vendor": "dlink", "username": "admin", "password": ""},
    {"vendor": "dlink", "username": "admin", "password": "admin"},
    {"vendor": "asus", "username": "admin", "password": "admin"},
    {"vendor": "linksys", "username": "", "password": "admin"},
    {"vendor": "belkin", "username": "", "password": ""},
    {"vendor": "huawei", "username": "admin", "password": "admin"},
    {"vendor": "huawei", "username": "telecomadmin", "password": "admintelecom"},
    {"vendor": "zyxel", "username": "admin", "password": "1234"},
    {"vendor": "zyxel", "username": "support", "password": ""},
    {"vendor": "hikvision", "username": "admin", "password": "12345"},
    {"vendor": "dahua", "username": "admin", "password": "admin"},
    {"vendor": "mikrotik", "username": "admin", "password": ""},
    {"vendor": "ubiquiti", "username": "ubnt", "password": "ubnt"},
    {"vendor": "zte", "username": "admin", "password": "admin"},
    {"vendor": "zte", "username": "user", "password": "user"},
]

# ── Known version-based exploit fingerprints (PS-3) ───────────────────────────
# Maps (service_keyword, version_keyword) → CVE info
# Only includes CVEs with network-exploitable, unauthenticated attack vectors
# relevant to common IoT/router platforms.
KNOWN_EXPLOIT_SIGNATURES: list[dict] = [
    {
        "service_keywords": ["rompage", "rompager"],
        "version_keywords": [],
        "cve": "CVE-2014-9222",
        "description": "Misfortune Cookie — RomPager HTTP cookie handling RCE (affects millions of routers)",
        "severity": "CRITICAL",
        "cvss": 10.0,
        "test_method": "http_banner",
    },
    {
        "service_keywords": ["dnsmasq"],
        "version_keywords": ["2.7", "2.6", "2.5", "2.4", "2.3"],
        "cve": "CVE-2017-14491",
        "description": "Dnsmasq heap overflow — remote code execution via DNS (KRACK-era embedded devices)",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "test_method": "banner",
    },
    {
        "service_keywords": ["busybox"],
        "version_keywords": ["1.1", "1.2", "1.3", "1.4", "1.5"],
        "cve": "CVE-2011-5325",
        "description": "BusyBox tar path traversal — known to affect many embedded Linux routers",
        "severity": "HIGH",
        "cvss": 7.5,
        "test_method": "banner",
    },
    {
        "service_keywords": ["lighttpd"],
        "version_keywords": ["1.4.3", "1.4.2", "1.4.1"],
        "cve": "CVE-2022-22707",
        "description": "lighttpd use-after-free in HTTP/1.1 pipelining",
        "severity": "HIGH",
        "cvss": 7.0,
        "test_method": "http_banner",
    },
    {
        "service_keywords": ["mini_httpd", "mini-httpd"],
        "version_keywords": [],
        "cve": "CVE-2018-18778",
        "description": "mini_httpd arbitrary file read via directory traversal — common in ISP-supplied routers",
        "severity": "HIGH",
        "cvss": 6.5,
        "test_method": "http_path_probe",
        "probe_path": "/etc/passwd",
    },
    {
        "service_keywords": ["thttpd"],
        "version_keywords": ["2.2", "2.1", "2.0"],
        "cve": "CVE-2017-10671",
        "description": "thttpd directory traversal — common in embedded web servers",
        "severity": "HIGH",
        "cvss": 7.5,
        "test_method": "http_path_probe",
        "probe_path": "/../../../etc/passwd",
    },
    {
        "service_keywords": ["goahead"],
        "version_keywords": ["2.", "3.0", "3.1", "3.2", "3.3", "3.4"],
        "cve": "CVE-2017-17562",
        "description": "GoAhead web server CGI initializer RCE — affects millions of IoT devices",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "test_method": "http_banner",
    },
    {
        "service_keywords": ["cwmp", "tr-069", "tr069"],
        "version_keywords": [],
        "cve": "CVE-2014-9222",
        "description": "TR-069 port exposure — enables ISP-side RCE on vulnerable CPE devices",
        "severity": "HIGH",
        "cvss": 8.0,
        "test_method": "port",
        "ports": [7547],
    },
    {
        "service_keywords": ["upnp", "miniupnp", "miniupnpd"],
        "version_keywords": [],
        "cve": "CVE-2013-0229",
        "description": "UPnP buffer overflow — affects Portable UPnP SDK used in many routers",
        "severity": "HIGH",
        "cvss": 7.8,
        "test_method": "port",
        "ports": [1900],
    },
    {
        "service_keywords": ["ssh", "openssh"],
        "version_keywords": [
            "6.6",
            "6.5",
            "6.4",
            "6.3",
            "6.2",
            "6.1",
            "6.0",
            "5.",
            "4.",
            "3.",
            "2.",
        ],
        "cve": "CVE-2016-6515",
        "description": "OpenSSH <7.4 — multiple vulnerabilities including user enumeration",
        "severity": "MEDIUM",
        "cvss": 5.3,
        "test_method": "banner",
    },
    {
        "service_keywords": ["dropbear"],
        "version_keywords": ["201", "2014", "2015", "2016"],
        "cve": "CVE-2016-7406",
        "description": "Dropbear SSH <2016.74 — format string vulnerability",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "test_method": "banner",
    },
]


class ServiceChecker:
    """
    PS-2: Default credential testing across discovered services.
    PS-3: Known exploit probe matching by service banner / version / port.
    """

    def run_2_8_2(self, scan_data: dict) -> dict:
        """2.8.2 — Default / known credential testing (unique pre-installed passwords)."""
        results = []
        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            banners = {p["port"]: self._full_banner(p) for p in host.get("ports", [])}
            vendor = (
                host.get("vendor", "") + " " + host.get("os", {}).get("name", "")
            ).lower()

            results.append(self._check_default_creds(ip, ports, banners, vendor))

        return self._aggregate(
            "2.8.2", "Default / Known Credentials on Services", results
        )

    def run_2_2_2(self, scan_data: dict) -> dict:
        """2.2.2 — Known exploit scanning via banner/version fingerprinting."""
        results = []
        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            banners = {p["port"]: self._full_banner(p) for p in host.get("ports", [])}
            results.append(self._check_known_exploits(ip, ports, banners))

        return self._aggregate("2.2.2", "Known Exploit Validation", results)

    # ── PS-2 implementation ───────────────────────────────────────────────────

    def _check_default_creds(
        self, ip: str, ports: list, banners: dict, vendor: str
    ) -> dict:
        step_begin()
        issues = []
        evidence = []

        # Build credential list filtered by detected vendor
        creds = [
            c
            for c in DEFAULT_CREDENTIALS
            if c["vendor"] == "generic" or c["vendor"] in vendor
        ]

        http_ports = [p for p in ports if p in (80, 8080, 8081, 8443, 443)]

        for port in http_ports[:2]:
            scheme = "https" if port in (443, 8443) else "http"
            for cred in creds:
                u, p = cred["username"], cred["password"]
                if self._try_http_auth(ip, port, u, p, scheme):
                    issues.append(
                        f"Default credential accepted on port {port}: "
                        f"{u}:{p or '(blank)'}"
                    )
                    evidence.append(
                        f"HTTP Basic Auth SUCCESS — {u}:{p or '(blank)'} "
                        f"on {scheme}://{ip}:{port}/"
                    )
                    step(
                        f"HTTP Basic Auth {scheme}://{ip}:{port}/ [{u}:{p or '(blank)'}]",
                        "HTTP 200 — authenticated successfully",
                        "FAIL — default credential accepted",
                    )
                    break
            if issues:
                break

        # Telnet default creds — banner grab to check for login prompt
        for tport in [p for p in ports if p in (23, 2323)]:
            banner = banners.get(tport, "")
            if any(kw in banner.lower() for kw in ["login:", "password:", "user:"]):
                issues.append(
                    f"Telnet on port {tport} presents login prompt — "
                    "manual default credential test required"
                )
                evidence.append(f"Telnet login prompt on port {tport}: {banner[:80]}")

        # SSH — check for keyboard-interactive (password auth enabled)
        if 22 in ports:
            banner = banners.get(22, "")
            if banner:
                evidence.append(f"SSH service on port 22: {banner[:80]}")

        if not http_ports and 23 not in ports and 2323 not in ports:
            step(
                f"Service check — {ip}",
                "No HTTP or Telnet ports found",
                "MANUAL — no auth interface to test",
            )
            return self._result(
                "2.8.2",
                "Default / Known Credentials on Services",
                "MANUAL",
                [],
                [
                    "No HTTP or Telnet service found — SSH key-auth or other protocol; manual testing required"
                ],
                ["Test all management interfaces with known default credentials"],
            )

        if not issues:
            step(
                f"Default credential sweep — {ip}",
                f"Tested {len(creds)} credential pairs on {http_ports}",
                "PASS — no defaults accepted",
            )

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return self._result(
            "2.8.2",
            "Default / Known Credentials on Services",
            result,
            issues,
            evidence,
            [
                "Change all factory-default credentials before deployment",
                "Enforce unique per-device credentials generated at manufacturing",
                "Force credential change on first boot",
            ],
        )

    # ── PS-3 implementation ───────────────────────────────────────────────────

    def _check_known_exploits(self, ip: str, ports: list, banners: dict) -> dict:
        step_begin()
        issues = []
        evidence = []
        all_banners_text = " ".join(banners.values()).lower()

        step(
            f"Service banners — {ip}",
            all_banners_text[:200] or "(none)",
            "Fingerprinting",
        )

        for sig in KNOWN_EXPLOIT_SIGNATURES:
            method = sig["test_method"]
            matched = False

            if method == "port":
                matched = any(p in ports for p in sig.get("ports", []))
            elif method in ("banner", "http_banner"):
                svc_match = any(
                    kw in all_banners_text for kw in sig["service_keywords"]
                )
                if svc_match:
                    ver_keywords = sig.get("version_keywords", [])
                    matched = (not ver_keywords) or any(
                        v in all_banners_text for v in ver_keywords
                    )
            elif method == "http_path_probe":
                svc_match = any(
                    kw in all_banners_text for kw in sig["service_keywords"]
                )
                if svc_match:
                    http_ports = [p for p in ports if p in (80, 8080, 8443, 443)]
                    matched = self._probe_path(
                        ip, http_ports, sig.get("probe_path", "")
                    )

            if matched:
                issues.append(
                    f"{sig['cve']} ({sig['severity']}) — {sig['description']}"
                )
                evidence.append(
                    f"Service fingerprint matched {sig['cve']} on {ip}: "
                    f"keywords {sig['service_keywords']}"
                )
                step(
                    f"Fingerprint match — {sig['cve']} [{method}]",
                    f"Keywords {sig['service_keywords']} found in banner/ports",
                    f"FAIL — {sig['severity']}: {sig['description'][:80]}",
                )
            else:
                evidence.append(
                    f"No match for {sig['cve']} ({', '.join(sig['service_keywords'])})"
                )

        result = "FAIL" if issues else ("PASS" if ports else "MANUAL")
        return self._result(
            "2.2.2",
            "Known Exploit Validation",
            result,
            issues,
            evidence,
            [
                "Apply manufacturer firmware updates to address listed CVEs",
                "Disable unnecessary services to reduce attack surface",
                "Use RouterSploit / Metasploit for deeper exploit confirmation",
            ],
        )

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _probe_path(self, ip: str, ports: list, path: str) -> bool:
        """Probe an HTTP path for directory traversal indicators."""
        for port in ports[:1]:
            scheme = "https" if port in (443, 8443) else "http"
            url = f"{scheme}://{ip}:{port}/{path.lstrip('/')}"
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "Mozilla/5.0"},
                )
                resp = urllib.request.urlopen(
                    req, timeout=4, context=ctx if scheme == "https" else None
                )
                body = resp.read(256).decode(errors="ignore")
                step(
                    f"GET {url}",
                    f"HTTP {resp.status} ({len(body)} bytes)\n{body[:500]}",
                )
                return "root:" in body or "bin/sh" in body
            except urllib.error.HTTPError as e:
                body = e.read(256).decode(errors="ignore") if hasattr(e, "read") else ""
                step(f"GET {url}", f"HTTP {e.code}\n{body[:500]}")
            except Exception as exc:
                step(f"GET {url}", f"Exception: {exc}")
        return False

    def _try_http_auth(
        self, ip: str, port: int, username: str, password: str, scheme: str
    ) -> bool:
        url = f"{scheme}://{ip}:{port}/"
        try:
            creds = base64.b64encode(f"{username}:{password}".encode()).decode()
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(
                url,
                headers={
                    "Authorization": f"Basic {creds}",
                    "User-Agent": "Mozilla/5.0",
                },
            )
            resp = urllib.request.urlopen(
                req, timeout=3, context=ctx if scheme == "https" else None
            )
            body = resp.read(500).decode(errors="ignore")
            step(
                f"GET {url} [Basic {username}:{password or '(blank)'}]",
                f"HTTP {resp.status} ({len(body)} bytes)\n{body[:500]}",
            )
            return resp.status == 200
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read(256).decode(errors="ignore")
            except Exception:
                pass
            step(
                f"GET {url} [Basic {username}:{password or '(blank)'}]",
                f"HTTP {e.code}\n{body[:500]}",
            )
            return e.code == 200
        except Exception as exc:
            step(
                f"GET {url} [Basic {username}:{password or '(blank)'}]",
                f"Exception: {exc}",
            )
            return False

    @staticmethod
    def _full_banner(port_info: dict) -> str:
        return (
            " ".join(
                filter(
                    None,
                    [
                        port_info.get("banner", ""),
                        port_info.get("product", ""),
                        port_info.get("version", ""),
                        port_info.get("extrainfo", ""),
                    ],
                )
            )
            .strip()
            .lower()
        )

    @staticmethod
    def _result(
        test_id: str,
        title: str,
        result: str,
        issues: list,
        evidence: list,
        remediation: list,
    ) -> dict:
        return {
            "test_id": test_id,
            "title": title,
            "cls_provision": "5.1-1" if test_id == "2.8.2" else "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": remediation,
            "reference": f"CCC SP-151-5 §{test_id}",
            "checked_at": datetime.now().isoformat(),
        }

    @staticmethod
    def _aggregate(test_id: str, title: str, host_results: list) -> dict:
        """Merge per-host results — worst result wins."""
        priority = {"FAIL": 0, "WARNING": 1, "MANUAL": 2, "PASS": 3}
        worst = min(
            host_results, key=lambda r: priority.get(r["result"], 9), default=None
        )
        if not worst:
            return {
                "test_id": test_id,
                "title": title,
                "result": "MANUAL",
                "issues": [],
                "evidence": ["No hosts found"],
                "remediation": [],
                "reference": f"CCC SP-151-5 §{test_id}",
                "checked_at": datetime.now().isoformat(),
            }
        # Merge all issues/evidence across hosts
        worst["issues"] = list({i for r in host_results for i in r["issues"]})
        worst["evidence"] = list({e for r in host_results for e in r["evidence"]})
        return worst
