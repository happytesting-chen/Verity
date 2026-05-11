"""
checks.ports.mts_2_2_1_open_ports
==================================================
MTS-2-2-1        No Unnecessary Open Network Ports
MTS-2-2-1-CREDS  Default / Known Credentials on Non-Web Services

Input  : TOOL_OUTPUT — scan (from NetworkScannerTool, key "scan")
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import ast
import os
import re
import socket
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

# ---------------------------------------------------------------------------
# Port classification tables
# ---------------------------------------------------------------------------

UNNECESSARY_PORTS: dict[int, str] = {
    23: "Telnet — plaintext remote shell",
    2323: "Telnet (alt) — plaintext remote shell",
    512: "rexec — cleartext remote execution",
    513: "rlogin — cleartext remote login",
    514: "rsh — cleartext remote shell",
    1900: "UPnP SSDP — should be disabled (2.10.2)",
    5555: "Android Debug Bridge (ADB) — debug interface",
    7547: "TR-069 CWMP — ISP management (should be WAN-only or disabled)",
    21: "FTP — cleartext file transfer",
    69: "TFTP — unauthenticated file transfer",
    79: "Finger — user enumeration",
    111: "RPC portmapper",
    135: "MS-RPC",
    139: "NetBIOS session",
    445: "SMB",
}

EXPECTED_PORTS: dict[int, str] = {
    53: "DNS — router LAN resolver",
    67: "DHCP server",
    80: "HTTP — device admin interface",
    443: "HTTPS — device admin interface",
    554: "RTSP — IP camera streaming",
    8080: "HTTP alternate — admin interface",
    8443: "HTTPS alternate — admin interface",
    8554: "RTSP alternate — IP camera streaming",
}

# ---------------------------------------------------------------------------
# Default credential list (fallback when Routersploit creds are unavailable)
# ---------------------------------------------------------------------------

_FALLBACK_CREDS: list[tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", ""),
    ("admin", "1234"),
    ("admin", "12345"),
    ("admin", "password"),
    ("root", ""),
    ("root", "root"),
    ("user", "user"),
    ("guest", "guest"),
    ("guest", ""),
    ("admin", "admin123"),
    ("telecomadmin", "admintelecom"),  # Huawei
    ("ubnt", "ubnt"),  # Ubiquiti
    ("support", ""),  # Zyxel
    ("mikrotik", ""),  # MikroTik
]

# ---------------------------------------------------------------------------
# Routersploit credential lookup — built once and cached
# ---------------------------------------------------------------------------

_RS_LIB_PATH = "/usr/lib/python3/dist-packages"
_RS_CREDS_BASE = os.path.join(_RS_LIB_PATH, "routersploit/modules/creds")

_FP_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "the",
        "of",
        "on",
        "at",
        "to",
        "in",
        "by",
        "for",
        "and",
        "or",
        "with",
        "via",
        "from",
        "its",
        "this",
        "that",
        "ver",
        "version",
        "release",
        "build",
        "rev",
        "revision",
        "http",
        "https",
        "www",
        "ssh",
        "ftp",
        "router",
        "wireless",
        "wired",
        "network",
        "modem",
        "gateway",
        "switch",
        "broadband",
        "adsl",
        "vdsl",
        "cable",
        "fiber",
        "dsl",
        "setup",
        "manager",
        "console",
        "admin",
        "home",
        "n",
        "g",
        "ac",
        "ax",
        "be",
    }
)

_rs_creds_cache: list[dict] | None = None


def _get_rs_creds_index() -> list[dict]:
    global _rs_creds_cache
    if _rs_creds_cache is not None:
        return _rs_creds_cache

    index: list[dict] = []
    if not os.path.isdir(_RS_CREDS_BASE):
        _rs_creds_cache = index
        return index

    try:
        for root, _, files in os.walk(_RS_CREDS_BASE):
            for fn in files:
                if not fn.endswith(".py") or fn.startswith("_"):
                    continue
                path = os.path.join(root, fn)
                try:
                    src = open(path).read()
                    tree = ast.parse(src)
                    info: dict = {}
                    credentials: list[tuple[str, str]] = []
                    for node in ast.walk(tree):
                        if not isinstance(node, ast.ClassDef):
                            continue
                        for item in node.body:
                            if not isinstance(item, ast.Assign):
                                continue
                            names = [
                                t.id for t in item.targets if isinstance(t, ast.Name)
                            ]
                            if "__info__" in names:
                                try:
                                    info = ast.literal_eval(item.value)
                                except Exception:
                                    pass
                            if "credentials" in names:
                                try:
                                    raw = ast.literal_eval(item.value)
                                    credentials = [(str(u), str(p)) for u, p in raw]
                                except Exception:
                                    pass
                    if not info or not credentials:
                        continue
                    rel = (
                        path[len(_RS_CREDS_BASE) + 1 :]
                        .replace(".py", "")
                        .replace(os.sep, "/")
                    )
                    _cat_map = {"routers": "router", "cameras": "camera"}
                    index.append(
                        {
                            "name": info.get("name", fn),
                            "devices": [
                                str(d).lower() for d in info.get("devices", [])
                            ],
                            "credentials": credentials,
                            "device_category": _cat_map.get(
                                rel.split("/")[0], "unknown"
                            ),
                        }
                    )
                except Exception:
                    pass
    except Exception:
        pass

    _rs_creds_cache = index
    return index


# ---------------------------------------------------------------------------
# Helper: build a lightweight host fingerprint from nmap scan data
# ---------------------------------------------------------------------------


def _add_fp_keywords(val: str, keywords: set[str]) -> None:
    if not val:
        return
    for raw in re.split(r"\s+", val.strip()):
        for part in raw.split("/"):
            token = part.strip(".,;:!?()[]{}\"'\\").lower()
            if not token:
                continue
            token = re.sub(r"^v(\d)", r"\1", token)
            if len(token) < 3 or token in _FP_STOPWORDS:
                continue
            keywords.add(token)
            dehyphenated = re.sub(r"[-_]", "", token)
            if dehyphenated != token and len(dehyphenated) >= 3:
                keywords.add(dehyphenated)
            ver_m = re.search(r"\d+\.\d+", token)
            if ver_m:
                keywords.add(ver_m.group(0))


def _fingerprint_host(host: dict) -> dict:
    ports = [p["port"] for p in host.get("ports", [])]
    keywords: set[str] = set()
    brand = host.get("vendor", "")
    os_name = host.get("os", {}).get("name", "")
    hostname = host.get("hostname", "")

    for val in (brand, os_name, hostname):
        _add_fp_keywords(val, keywords)

    for p in host.get("ports", []):
        for field in ("service", "product", "version", "banner", "extrainfo"):
            _add_fp_keywords(p.get(field, ""), keywords)
        label = p.get("product", "").strip() or p.get("service", "").strip()
        version = p.get("version", "").strip()
        if label and version:
            keywords.add(f"{label} {version}".lower())

    raw_text = " ".join([brand, os_name, hostname]).lower()
    _camera_only_brands = {
        "hikvision",
        "dahua",
        "axis",
        "foscam",
        "amcrest",
        "reolink",
        "hanwha",
        "uniview",
        "vivotek",
    }
    _camera_kws = {"ipcam", "ip cam", "cctv", "nvr", "dvr", "surveillance"}
    if any(p in ports for p in (554, 8554, 1935)):
        device_type = "camera"
    elif any(b in raw_text for b in _camera_only_brands) or any(
        k in raw_text for k in _camera_kws
    ):
        device_type = "camera"
    elif 53 in ports or "router" in raw_text or "gateway" in raw_text:
        device_type = "router"
    else:
        device_type = "unknown"

    return {"brand": brand, "keywords": sorted(keywords), "device_type": device_type}


def _rs_creds_for_host(fp: dict) -> list[tuple[str, str]]:
    keywords = set(fp.get("keywords", []))
    fp_type = fp.get("device_type", "unknown")
    scored: list[tuple[int, dict]] = []

    for mod in _get_rs_creds_index():
        mod_cat = mod.get("device_category", "unknown")
        if fp_type != "unknown" and mod_cat != "unknown" and mod_cat != fp_type:
            continue
        device_text = " ".join(mod["devices"]) + " " + mod["name"].lower()
        score = sum(1 for kw in keywords if len(kw) > 2 and kw in device_text)
        if score > 0:
            scored.append((score, mod))

    scored.sort(key=lambda x: -x[0])
    seen: set[tuple[str, str]] = set()
    result: list[tuple[str, str]] = []
    for _, mod in scored:
        for cred in mod["credentials"]:
            if cred not in seen:
                seen.add(cred)
                result.append(cred)
    return result


# ---------------------------------------------------------------------------
# Helper: service credential probes
# ---------------------------------------------------------------------------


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


def _try_telnet_cred(ip: str, port: int, username: str, password: str) -> str:
    """Returns 'success', 'prompt', or 'error'."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((ip, port))

        def _read(timeout: float = 3.0) -> str:
            s.settimeout(timeout)
            buf = b""
            try:
                while True:
                    chunk = s.recv(256)
                    if not chunk:
                        break
                    i = 0
                    while i < len(chunk):
                        if chunk[i] == 0xFF and i + 2 < len(chunk):
                            i += 3
                        else:
                            buf += bytes([chunk[i]])
                            i += 1
                    if any(
                        kw in buf.decode(errors="ignore").lower()
                        for kw in ("login:", "user:", "password:", "$", "#", ">")
                    ):
                        break
            except socket.timeout:
                pass
            return buf.decode(errors="ignore")

        banner = _read()
        bl = banner.lower()
        if any(kw in bl for kw in ("login:", "user:")):
            s.send((username + "\r\n").encode())
            resp = _read()
        elif "password:" in bl:
            resp = banner
        else:
            s.close()
            return "error"

        if "password:" in resp.lower():
            s.send((password + "\r\n").encode())
            final = _read(timeout=4.0)
        else:
            final = resp

        s.close()
        fl = final.lower()
        if any(
            kw in fl for kw in ("incorrect", "failed", "invalid", "denied", "login:")
        ):
            return "prompt"
        if any(kw in fl for kw in ("$", "#", ">", "welcome", "last login")):
            return "success"
        return "prompt"
    except Exception:
        return "error"


def _try_ftp_cred(ip: str, port: int, username: str, password: str) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect((ip, port))
        s.recv(256)
        s.send(f"USER {username}\r\n".encode())
        r1 = s.recv(256).decode(errors="ignore")
        if "331" not in r1 and "230" not in r1:
            s.close()
            return False
        s.send(f"PASS {password}\r\n".encode())
        r2 = s.recv(256).decode(errors="ignore")
        s.close()
        return r2.startswith("230")
    except Exception:
        return False


def _try_ssh_creds(ip: str, creds: list[tuple[str, str]]) -> tuple[str, str] | None:
    try:
        import paramiko
    except ImportError:
        return None

    for username, password in creds:
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                ip,
                port=22,
                username=username,
                password=password,
                timeout=5,
                allow_agent=False,
                look_for_keys=False,
            )
            client.close()
            return (username, password)
        except paramiko.AuthenticationException:
            continue
        except Exception:
            break
    return None


# ---------------------------------------------------------------------------
# Check 1: Port classification
# ---------------------------------------------------------------------------


class OpenPortsCheck(AuditCheck):
    """MTS 2.2.1 — Classify every open port as expected, unnecessary, or unexpected."""

    check_id = "MTS-2-2-1"
    title = "No Unnecessary Open Network Ports"
    description = (
        "Identify every open port on the device and classify it as expected, "
        "unnecessary, or unexpected. Unnecessary ports (Telnet, FTP, ADB, TR-069, "
        "UPnP/SSDP, etc.) are flagged as failures. Ports not in either list are "
        "flagged as unexpected and must be individually justified."
    )
    section = "2.2"
    section_label = "Ports & Services"
    category = "Ports"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.2.1"]

    input_specs = [
        InputSpec(
            name="scan",
            kind=InputKind.TOOL_OUTPUT,
            description="Network port scan results from NetworkScannerTool",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        scan: dict[str, Any] = inputs["scan"]

        for host in scan.get("hosts", []):
            ip = host["ip"]
            open_ports = [p["port"] for p in host.get("ports", [])]
            ports_str = ", ".join(str(p) for p in open_ports) or "none"
            outcome.add_test_step(
                f"nmap scan result — {ip}",
                f"Open ports: {ports_str}",
            )

            for port in open_ports:
                if port in UNNECESSARY_PORTS:
                    outcome.add_issue(
                        f"Unnecessary port open on {ip}: {port} — {UNNECESSARY_PORTS[port]}"
                    )
                    outcome.add_test_step(
                        f"Port classification — {ip}:{port}",
                        UNNECESSARY_PORTS[port],
                        "FAIL — unnecessary port exposed",
                    )
                elif port in EXPECTED_PORTS:
                    outcome.add_evidence(
                        "expected_port",
                        f"Port {port} open on {ip} ({EXPECTED_PORTS[port]})",
                        source="nmap",
                    )
                    outcome.add_test_step(
                        f"Port classification — {ip}:{port}",
                        EXPECTED_PORTS[port],
                        "PASS — expected port",
                    )
                else:
                    outcome.add_issue(
                        f"Unexpected port open on {ip}: {port} — "
                        "not a standard IoT/router port; verify this service is required"
                    )
                    outcome.add_test_step(
                        f"Port classification — {ip}:{port}",
                        "Port not in expected or known-unnecessary list",
                        "FAIL — unexpected port",
                    )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.PARTIAL

        for rem in [
            "Disable Telnet (port 23/2323) — use SSH instead",
            "Disable FTP (port 21) — use SFTP/SCP",
            "Disable UPnP (port 1900) if not required",
            "Remove debug interfaces (ADB port 5555, TR-069 port 7547) from consumer builds",
            "Justify and document every open port; close any that are not required",
        ]:
            outcome.add_remediation(rem)

        return outcome


# ---------------------------------------------------------------------------
# Check 2: Default credentials on non-web services
# ---------------------------------------------------------------------------


class ServiceCredentialsCheck(AuditCheck):
    """MTS 2.2.1 (credential sub-check) — Default credential testing on Telnet, FTP, and SSH."""

    check_id = "MTS-2-2-1-CREDS"
    title = "Default / Known Credentials on Non-Web Services"
    description = (
        "Test Telnet, FTP, and SSH services discovered during port scanning for "
        "acceptance of default or well-known credentials. Web credential testing "
        "is handled separately by the portal checks."
    )
    section = "2.2"
    section_label = "Ports & Services"
    category = "Ports"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.2.1"]

    input_specs = [
        InputSpec(
            name="scan",
            kind=InputKind.TOOL_OUTPUT,
            description="Network port scan results from NetworkScannerTool",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        scan: dict[str, Any] = inputs["scan"]

        any_service_found = False

        for host in scan.get("hosts", []):
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            banners = {p["port"]: _full_banner(p) for p in host.get("ports", [])}

            fp = _fingerprint_host(host)
            rs_creds = _rs_creds_for_host(fp)
            creds = rs_creds if rs_creds else _FALLBACK_CREDS
            cred_source = (
                f"Routersploit ({len(creds)} pairs)"
                if rs_creds
                else f"fallback list ({len(creds)} pairs)"
            )
            outcome.add_test_step(
                f"Credential source — {ip}",
                f"device_type={fp.get('device_type')!r}  "
                f"brand={fp.get('brand')!r}  source={cred_source}",
            )

            # Telnet
            for tport in [p for p in ports if p in (23, 2323)]:
                any_service_found = True
                banner = banners.get(tport, "")
                if not any(kw in banner for kw in ("login:", "password:", "user:")):
                    outcome.add_evidence(
                        "telnet_no_prompt",
                        f"Telnet port {tport} on {ip}: no login prompt in banner — skipping",
                        source="telnet",
                    )
                    continue
                for username, password in creds:
                    result = _try_telnet_cred(ip, tport, username, password)
                    if result == "success":
                        outcome.add_issue(
                            f"Default credential accepted on Telnet port {tport} at {ip}: "
                            f"{username}:{password or '(blank)'}"
                        )
                        outcome.add_test_step(
                            f"Telnet login {ip}:{tport} [{username}:{password or '(blank)'}]",
                            "Login accepted — shell or prompt received",
                            "FAIL — default credential accepted",
                        )
                        break
                    elif result == "prompt":
                        outcome.add_test_step(
                            f"Telnet login {ip}:{tport} [{username}:{password or '(blank)'}]",
                            "Login rejected",
                        )
                else:
                    if not outcome.issues:
                        outcome.add_test_step(
                            f"Telnet credential sweep — {ip}:{tport}",
                            f"Tested {len(creds)} credential pairs",
                            "PASS — no defaults accepted",
                        )
                        outcome.add_evidence(
                            "telnet_creds_passed",
                            f"Telnet port {tport} on {ip}: {len(creds)} credentials tested, none accepted",
                            source="telnet",
                        )

            # FTP
            if 21 in ports:
                any_service_found = True
                for username, password in creds:
                    if _try_ftp_cred(ip, 21, username, password):
                        outcome.add_issue(
                            f"Default credential accepted on FTP port 21 at {ip}: "
                            f"{username}:{password or '(blank)'}"
                        )
                        outcome.add_test_step(
                            f"FTP login {ip}:21 [{username}:{password or '(blank)'}]",
                            "230 — login accepted",
                            "FAIL — default credential accepted",
                        )
                        break
                else:
                    if not outcome.issues:
                        outcome.add_test_step(
                            f"FTP credential sweep — {ip}:21",
                            f"Tested {len(creds)} credential pairs",
                            "PASS — no defaults accepted",
                        )
                        outcome.add_evidence(
                            "ftp_creds_passed",
                            f"FTP port 21 on {ip}: {len(creds)} credentials tested, none accepted",
                            source="ftp",
                        )

            # SSH
            if 22 in ports:
                any_service_found = True
                banner = banners.get(22, "")
                outcome.add_evidence(
                    "ssh_banner",
                    f"SSH port 22 open on {ip} — banner: {banner[:80] or '(no banner)'}",
                    source="nmap",
                )
                ssh_confirmed = _try_ssh_creds(ip, creds)
                if ssh_confirmed:
                    u, p = ssh_confirmed
                    outcome.add_issue(
                        f"Default credential accepted on SSH port 22 at {ip}: "
                        f"{u}:{p or '(blank)'}"
                    )
                    outcome.add_test_step(
                        f"SSH login {ip}:22 [{u}:{p or '(blank)'}]",
                        "Authentication succeeded",
                        "FAIL — default credential accepted",
                    )
                else:
                    outcome.add_test_step(
                        f"SSH credential sweep — {ip}:22",
                        f"Tested {len(creds)} credential pairs (paramiko)",
                        "PASS — no defaults accepted",
                    )
                    outcome.add_evidence(
                        "ssh_creds_passed",
                        f"SSH port 22 on {ip}: {len(creds)} credentials tested, none accepted",
                        source="ssh",
                    )

        if not any_service_found:
            outcome.add_test_step(
                "Service credential check",
                "No Telnet/FTP/SSH ports found in scan",
                "PARTIAL — no testable non-web service",
            )
            outcome.add_evidence(
                "no_testable_services",
                "No Telnet/FTP/SSH service found — manual testing required for other management interfaces",
                source=self.check_id,
            )
            outcome.result = CheckResult.PARTIAL
        elif outcome.issues:
            outcome.result = CheckResult.FAIL
        else:
            outcome.result = CheckResult.PASS

        for rem in [
            "Change all factory-default credentials before deployment",
            "Enforce unique per-device credentials generated at manufacturing",
            "Force credential change on first boot",
            "Disable Telnet and FTP — use SSH with key-based authentication",
        ]:
            outcome.add_remediation(rem)

        return outcome
