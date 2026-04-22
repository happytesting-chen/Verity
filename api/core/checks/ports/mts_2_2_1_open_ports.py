"""
MTS 2.2.1 — No Unnecessary Open Network Ports

Test ID: 2.2.1
MTS Reference: CLS SP-151-5 §2.2.1
Description:
    Identify every open port on the device and classify it as expected,
    unnecessary, or unexpected. Unnecessary ports (Telnet, FTP, ADB, TR-069,
    UPnP/SSDP, etc.) are flagged as failures. Ports that are neither in the
    expected nor the unnecessary list are flagged as unexpected and must be
    individually justified.

Dependencies: None. Consumes nmap scan_data produced by the port scanner stage.
"""

from datetime import datetime

from api.core.evidence import step_begin, step, step_end

# Ports that should never be open on a consumer IoT device.
UNNECESSARY_PORTS = {
    23:   "Telnet — plaintext remote shell",
    2323: "Telnet (alt) — plaintext remote shell",
    512:  "rexec — cleartext remote execution",
    513:  "rlogin — cleartext remote login",
    514:  "rsh — cleartext remote shell",
    1900: "UPnP SSDP — should be disabled (2.10.2)",
    5555: "Android Debug Bridge (ADB) — debug interface",
    7547: "TR-069 CWMP — ISP management (should be WAN-only or disabled)",
    21:   "FTP — cleartext file transfer",
    69:   "TFTP — unauthenticated file transfer",
    79:   "Finger — user enumeration",
    111:  "RPC portmapper",
    135:  "MS-RPC",
    139:  "NetBIOS session",
    445:  "SMB",
}

# Ports that are normal for routers / IP cameras — not flagged as issues.
# SSH (22) is intentionally absent: consumer devices should not expose SSH by
# default; any open SSH port must be individually justified.
EXPECTED_PORTS = {
    53:   "DNS — router LAN resolver",
    67:   "DHCP server",
    80:   "HTTP — device admin interface",
    443:  "HTTPS — device admin interface",
    554:  "RTSP — IP camera streaming",
    8080: "HTTP alternate — admin interface",
    8443: "HTTPS alternate — admin interface",
    8554: "RTSP alternate — IP camera streaming",
}


class OpenPortsChecker:
    """
    MTS 2.2.1 — Classify every open port as expected, unnecessary, or unexpected.
    """

    def run_2_2_1(self, scan_data: dict) -> dict:
        step_begin()
        issues = []
        evidence = []

        for host in scan_data.get("hosts", []):
            ip = host["ip"]
            open_ports = [p["port"] for p in host.get("ports", [])]
            ports_str = ", ".join(str(p) for p in open_ports) or "none"
            step(f"nmap scan result — {ip}", f"Open ports: {ports_str}")

            for port in open_ports:
                if port in UNNECESSARY_PORTS:
                    issues.append(
                        f"Unnecessary port open on {ip}: {port} — "
                        f"{UNNECESSARY_PORTS[port]}"
                    )
                    step(
                        f"Port classification — {ip}:{port}",
                        UNNECESSARY_PORTS[port],
                        "FAIL — unnecessary port exposed",
                    )
                elif port in EXPECTED_PORTS:
                    evidence.append(
                        f"Port {port} open on {ip} ({EXPECTED_PORTS[port]}) ✓"
                    )
                    step(
                        f"Port classification — {ip}:{port}",
                        EXPECTED_PORTS[port],
                        "PASS — expected port",
                    )
                else:
                    issues.append(
                        f"Unexpected port open on {ip}: {port} — "
                        "not a standard IoT/router port; verify this service is required"
                    )
                    step(
                        f"Port classification — {ip}:{port}",
                        "Port not in expected or known-unnecessary list",
                        "FAIL — unexpected port",
                    )

        if not issues:
            evidence.append("No unnecessary or unexpected ports found ✓")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.2.1",
            "title": "No Unnecessary Open Network Ports",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Disable Telnet (port 23/2323) — use SSH instead",
                "Disable FTP (port 21) — use SFTP/SCP",
                "Disable UPnP (port 1900) if not required",
                "Remove debug interfaces (ADB port 5555, TR-069 port 7547) from consumer builds",
                "Justify and document every open port; close any that are not required",
            ],
            "reference": "CCC SP-151-5 §2.2.1",
            "checked_at": datetime.now().isoformat(),
        }
