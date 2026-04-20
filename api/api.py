"""
IoT/Router AI-Powered Penetration Testing Tool
Backend - Flask REST API
"""

import os
import re
import sys
import json
import time
import uuid
import logging
import pathlib
import threading
from datetime import datetime

# Ensure the project root (parent of backend/) is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO, emit

from api.core import *
from api.constants import (
    FIRMWARE_UPLOAD_DIR,
    LISTEN_HOST,
    LISTEN_PORT,
    PCAP_UPLOAD_DIR,
    REPORT_DIR,
    VERSION,
)
from api.settings import settings

LOGGING_LEVEL = getattr(logging, settings.LOGGING_LEVEL, logging.INFO)

logging.basicConfig(
    level=LOGGING_LEVEL,
    format="%(asctime)s [%(levelname)s] in %(module)s: %(message)s",
)
# Silence noisy third-party loggers even in debug mode
logging.getLogger("werkzeug").setLevel(logging.WARNING)
logging.getLogger("urllib3").setLevel(logging.WARNING)
logging.getLogger("charset_normalizer").setLevel(logging.WARNING)

logger = logging.getLogger(__name__)
if LOGGING_LEVEL == logging.DEBUG:
    logger.info("=== DEBUG MODE ENABLED — all commands and probes will be logged ===")

# ── App Setup ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config["SECRET_KEY"] = os.urandom(24).hex()
CORS(app, origins="*")
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ── Module Instances ──────────────────────────────────────────────────────────
scanner = NetworkScanner()
vuln_checker = VulnerabilityChecker()
ai_engine = AIEngine()
reporter = ReportGenerator(REPORT_DIR)
exploit = ExploitTester()
cls_checker = CLSChecker()
static_analyzer = StaticAnalyzer()

# SP-151-5 modular checkers
svc_checker = ServiceChecker()
disabled_svc_checker = DisabledServicesChecker()
account_auditor = AccountAuditor()
process_auditor = ProcessAuditor()
entropy_analyzer = EntropyAnalyzer()
channel_checker = ChannelSecurityChecker()
integrity_checker = IntegrityChecker()
fw_upload_tester = FirmwareUploadTester()
tls_checker = TLSChecker()
telemetry_monitor = TelemetryMonitor()
endpoint_discovery = EndpointDiscovery()
auth_bypass_checker = AuthBypassChecker()
injection_checker = InjectionChecker()
session_checker = SessionSecurityChecker()
xss_checker = XSSChecker()
wlan_checker = WLANIsolationChecker()
brute_force_tester = BruteForceTester()
password_checker = PasswordPolicyChecker()
auth_policy_tester = AuthPolicyTester()
wps_tester = WPSTester()

"""
In-memory job store

jobs = {
    <job_id>: {
        job_id,
        target,
        created_at,
        started_at,
        completed_at,
        status,
        results: {
            scan: { ... },
            enumeration: { ... },
            vulnerabilities: { ... },
            cls_compliance: { ... },
            static_analysis: { ... },
            ai_analysis: { ... },
        },
        error,
    },
    ...
}
"""
jobs = {}

# Registry mapping opaque file_id -> {"path": str}
# so the backend path is never exposed to the frontend.
uploaded_files: dict[str, dict] = {}

# Load existing reports (if any) from REPORT_DIR into jobs
reports_path = pathlib.Path(REPORT_DIR)
if reports_path.is_dir():
    for item in reports_path.iterdir():
        match = re.match("^report_([a-z0-9-]+)\\.json$", item.name)
        if not match:
            continue
        job_id = match.group(1)
        logger.debug(f"Found saved report for job ID: {job_id}")
        with open(item.absolute(), "r") as file:
            content = json.loads(file.read())
            job = {
                "job_id": job_id,
                "target": content.get("target", "Unknown"),
                "created_at": content.get("created_at", "Unknown"),
                "started_at": content.get("started_at", "Unknown"),
                "completed_at": content.get("completed_at", "Unknown"),
                "status": "completed",
            }
            job["results"] = content
            jobs[job_id] = job


# ─────────────────────────────────────────────────────────────────────────────
# Helper
# ─────────────────────────────────────────────────────────────────────────────
def emit_progress(job_id: str, stage: str, message: str, progress: int):
    time.sleep(0.2)  # Add some delay for observable sequential progress
    socketio.emit(
        "progress",
        {
            "job_id": job_id,
            "stage": stage,
            "message": message,
            "progress": progress,
            "timestamp": datetime.now().isoformat(),
        },
    )


def _resolve_file_id(file_id: str | None) -> str:
    """Return the filesystem path for an uploaded file ID, or empty string."""
    if not file_id:
        return ""
    entry = uploaded_files.get(file_id)
    return entry["path"] if entry else ""


def _manual_check(test_id: str, title: str, reference: str, reason: str) -> dict:
    """Return a MANUAL placeholder for a test that cannot run without user input."""
    return {
        "test_id": test_id,
        "title": title,
        "result": "MANUAL",
        "issues": [reason],
        "evidence": [],
        "remediation": [
            f"Provide the required input and re-run the audit to execute this test"
        ],
        "reference": reference,
        "checked_at": datetime.now().isoformat(),
    }


def run_audit(job_id: str, target: str, options: dict):
    """Full audit pipeline — runs in a background thread."""
    try:
        jobs[job_id]["status"] = "running"
        jobs[job_id]["started_at"] = datetime.now().isoformat()

        results = {}

        logger.debug(
            "[AUDIT] Starting job %s | target=%s | options=%s",
            job_id[:8],
            target,
            options,
        )

        # ── 1. Network Scan ───────────────────────────────────────────────
        emit_progress(job_id, "scan", "Starting network scan...", 5)
        logger.debug("[STAGE] Network scan → target=%s (all 65535 ports)", target)
        scan_data = scanner.scan(target)
        results["scan"] = scan_data
        emit_progress(
            job_id, "scan", f"Discovered {len(scan_data.get('hosts', []))} host(s)", 20
        )

        # ── 2. Service & Banner Grab ──────────────────────────────────────
        emit_progress(job_id, "enum", "Enumerating services & banners...", 25)
        logger.debug(
            "[STAGE] Service enumeration on %d host(s)", len(scan_data.get("hosts", []))
        )
        enum_data = scanner.enumerate_services(scan_data)
        results["enumeration"] = enum_data
        emit_progress(job_id, "enum", "Service enumeration complete", 40)

        # ── 3. Vulnerability Check ────────────────────────────────────────
        emit_progress(job_id, "vuln", "Checking vulnerability databases...", 42)
        logger.debug("[STAGE] Vulnerability check against local CVE database")
        vuln_data = vuln_checker.check(scan_data, enum_data)
        results["vulnerabilities"] = vuln_data
        emit_progress(
            job_id,
            "vuln",
            f"Found {vuln_data.get('total', 0)} potential vulnerability/ies",
            60,
        )

        # ── 4. Exploit Testing (safe / non-destructive) ───────────────────
        if options.get("test_exploits", False):
            emit_progress(job_id, "exploit", "Running safe exploit tests...", 62)
            exploit_data = exploit.test(scan_data, vuln_data)
            results["exploits"] = exploit_data
            emit_progress(job_id, "exploit", "Exploit testing complete", 68)

        # ── 5. SP-151-5 §2.2 / §2.8 Port / Service Checks ────────────────
        # PS-3 runs first so its device fingerprints can be reused by PS-2,
        # avoiding duplicate active-probe network round-trips per host.
        emit_progress(
            job_id, "ports", "Running §2.2.2 / §2.8.2 / §2.2.1 service checks...", 62
        )
        logger.debug("[STAGE] SP-151-5 §2.2 port/service checks")
        results["ps1"] = svc_checker.run_2_2_1(scan_data)
        results["ps3"] = svc_checker.run_2_2_2(scan_data)
        results["ps2"] = svc_checker.run_2_8_2(
            scan_data,
            fingerprints=results["ps3"].get("fingerprints"),
        )
        results["ps4"] = disabled_svc_checker.run_2_2_1(scan_data)
        emit_progress(job_id, "ports", "Port/service checks complete", 65)

        # ── 6. SP-151-5 §2.5 Communications / TLS Checks ─────────────────
        # Run before CLS so co2/co3 can be forwarded as prior_sp151, letting
        # CLS skip redundant per-host TLS probes for §5.1-3, §5.5-1, §5.5-7.
        emit_progress(
            job_id, "comms", "Running §2.5.1 / §2.5.2 / §2.5.3 comms checks...", 66
        )
        logger.debug("[STAGE] SP-151-5 §2.5 TLS/communications checks")
        results["co1"] = tls_checker.run_2_5_1(scan_data)
        results["co2"] = tls_checker.run_2_5_2(scan_data)
        results["co3"] = tls_checker.run_2_5_3(scan_data)
        emit_progress(job_id, "comms", "Communications checks complete", 68)

        # ── 7. CLS(IoT) Level 4 Compliance Assessment ─────────────────────
        # co2/co3 SP-151-5 results are passed in so CLS can short-circuit
        # redundant per-host TLS probes for provisions 5.1-3, 5.5-1, 5.5-7.
        emit_progress(
            job_id, "cls", "Running CSA CLS(IoT) Level 4 compliance checks...", 70
        )
        vendor_info = {"vendor_url": options.get("vendor_url", "")}
        logger.debug(
            "[STAGE] CLS compliance checks | vendor_url=%s",
            vendor_info.get("vendor_url") or "(none)",
        )
        cls_data = cls_checker.run_all(
            scan_data,
            enum_data,
            vendor_info,
            prior_sp151={
                "co2": results["co2"],
                "co3": results["co3"],
            },
        )
        results["cls_compliance"] = cls_data
        summary = cls_data.get("summary", {})
        emit_progress(
            job_id,
            "cls",
            f"CLS check: {summary.get('passed',0)} passed, "
            f"{summary.get('failed',0)} failed, "
            f"{summary.get('manual',0)} require manual review",
            75,
        )

        # ── 8. Static / Evidence-Based Analysis (8 non-network provisions) ─
        emit_progress(
            job_id, "static", "Running static analysis & evidence checks...", 76
        )
        firmware_path = options.get("firmware_path", "") or None
        questionnaire = options.get("questionnaire") or {}
        logger.debug(
            "[STAGE] Static analysis | firmware_path=%s questionnaire_keys=%s",
            firmware_path or "(none)",
            list(questionnaire.keys()) or "(none)",
        )
        static_data = static_analyzer.run_all(
            firmware_path=firmware_path,
            questionnaire=questionnaire,
        )
        results["static_analysis"] = static_data
        s_summary = static_data.get("summary", {})
        emit_progress(
            job_id,
            "static",
            f"Static analysis: {s_summary.get('passed',0)} passed, "
            f"{s_summary.get('failed',0)} failed, "
            f"{s_summary.get('manual',0)} require manual review",
            78,
        )

        # ── 9. SP-151-5 §2.3 / §2.4 Firmware Analysis ────────────────────
        firmware_dir = options.get("firmware_dir", "") or None
        fw_raw = options.get("firmware_path", "") or None
        update_url = options.get("update_url", "") or None
        emit_progress(job_id, "firmware", "Running §2.3 / §2.4 firmware checks...", 84)
        logger.debug(
            "[STAGE] SP-151-5 §2.3/§2.4 firmware | firmware_dir=%s fw_raw=%s update_url=%s",
            firmware_dir or "(none)",
            fw_raw or "(none)",
            update_url or "(none)",
        )
        if firmware_dir:
            results["fw2"] = account_auditor.run_2_3_2(firmware_dir)
            results["fw3"] = process_auditor.run_2_3_3(firmware_dir=firmware_dir)
            results["fu2"] = integrity_checker.run_2_4_3(firmware_dir)
            results["fu3"] = integrity_checker.run_2_4_4(firmware_dir)
        else:
            results["fw2"] = _manual_check(
                "FW-2.3.2",
                "Filesystem Account Audit",
                "SP-151-5 §2.3.2",
                "Provide firmware_dir to run this check",
            )
            results["fw3"] = _manual_check(
                "FW-2.3.3",
                "Running Process Audit",
                "SP-151-5 §2.3.3",
                "Provide firmware_dir to run this check",
            )
            results["fu2"] = _manual_check(
                "FU-2.4.3",
                "Firmware Integrity Verification",
                "SP-151-5 §2.4.3",
                "Provide firmware_dir to run this check",
            )
            results["fu3"] = _manual_check(
                "FU-2.4.4",
                "Firmware Signing Verification",
                "SP-151-5 §2.4.4",
                "Provide firmware_dir to run this check",
            )
        if fw_raw:
            results["fu5"] = entropy_analyzer.run_2_4_5(fw_raw)
        else:
            results["fu5"] = _manual_check(
                "FU-2.4.5",
                "Firmware Entropy Analysis",
                "SP-151-5 §2.4.5",
                "Provide firmware_path to run this check",
            )
        if update_url:
            results["fu1"] = channel_checker.run_2_4_1(update_url)
        else:
            results["fu1"] = _manual_check(
                "FU-2.4.1",
                "Update Channel Security",
                "SP-151-5 §2.4.1",
                "Provide update_url to run this check",
            )
        emit_progress(job_id, "firmware", "Firmware checks complete", 85)

        # ── 10. SP-151-5 §2.6 / §2.8 / §2.10 Portal & Auth Checks ──────────
        portal_url = options.get("portal_url", "") or None
        p_user = options.get("portal_username", "") or None
        p_pass = (
            ""
            if options.get("portal_password_empty")
            else (options.get("portal_password", "") or None)
        )
        if portal_url:
            emit_progress(
                job_id, "portal", "Running §2.6 portal security checks...", 86
            )

            # §2.6.1: Endpoint discovery — also does the Playwright crawl so
            # CP-3 can reuse the form map without a second browser session.
            cp1 = endpoint_discovery.run_2_6_1(portal_url, p_user, p_pass)
            # Extract the internal crawl data (form_map + login cookies) before
            # storing cp1 — it must not be written into the JSON report because
            # it contains live session cookies for the device admin portal.
            prior_crawl = cp1.pop("_playwright_crawl", None)
            results["cp1"] = cp1
            protected_paths = [
                e.replace(portal_url.rstrip("/"), "")
                for e in cp1.get("endpoints_discovered", [])
            ]

            results["cp2"] = auth_bypass_checker.run_2_6_2(
                portal_url, protected_paths or None
            )
            results["cp3_cp4"] = injection_checker.run_2_6_3(
                portal_url,
                p_user,
                p_pass,
                prior_crawl=prior_crawl,
            )
            results["cp5"] = session_checker.run_2_6_5(portal_url, p_user, p_pass)
            results["cp6"] = xss_checker.run_2_6_6(portal_url, p_user, p_pass)
            results["cp7"] = wlan_checker.run_2_10_4(portal_url)
            emit_progress(job_id, "portal", "Portal checks complete", 88)

            # §2.8.2 / §2.8.3 / §2.8.4 / §2.5.1 / §2.10.1 — run first while the
            # session is still clean (brute-force check runs last to avoid lockout)
            emit_progress(
                job_id, "auth", "Running §2.8 / §2.10 authentication checks...", 89
            )
            results["au2_au3_au4"] = password_checker.run_2_8_2(
                portal_url, p_user, p_pass
            )
            results["au5"] = auth_policy_tester.run_2_5_1(portal_url)
            # §2.10.1: WPS — use §2.2.1 result to inform WPS status
            wps_detected = any(
                "wps" in str(i).lower()
                for i in results.get("ps4", {}).get("issues", [])
            )
            results["au6"] = wps_tester.run_2_10_1(
                portal_url=portal_url,
                wps_detected=wps_detected,
                username=p_user,
                password=p_pass,
            )

            # §2.4.2: Firmware upload test (needs portal)
            results["fu4"] = fw_upload_tester.run_2_4_2(portal_url, p_user, p_pass)

            # §2.8.1: Brute-force lockout — intentionally last so that repeated
            # failed login attempts do not lock out the account before the checks
            # above (spidering, injection, XSS, password policy) have completed.
            results["au1"] = brute_force_tester.run_2_8_1(
                portal_url=portal_url, username=p_user
            )
            emit_progress(job_id, "auth", "Authentication checks complete", 90)
        else:
            emit_progress(
                job_id,
                "portal",
                "No portal_url — marking portal/auth checks as MANUAL...",
                86,
            )
            results["cp1"] = _manual_check(
                "CP-2.6.1",
                "Endpoint Discovery",
                "SP-151-5 §2.6.1",
                "Provide portal_url to run this check",
            )
            results["cp2"] = _manual_check(
                "CP-2.6.2",
                "Authentication Bypass Testing",
                "SP-151-5 §2.6.2",
                "Provide portal_url to run this check",
            )
            results["cp3_cp4"] = _manual_check(
                "CP-2.6.3/4",
                "Injection & Command Injection Testing",
                "SP-151-5 §2.6.3 / §2.6.4",
                "Provide portal_url to run this check",
            )
            results["cp5"] = _manual_check(
                "CP-2.6.5",
                "Session Security Testing",
                "SP-151-5 §2.6.5",
                "Provide portal_url to run this check",
            )
            results["cp6"] = _manual_check(
                "CP-2.6.6",
                "XSS Testing",
                "SP-151-5 §2.6.6",
                "Provide portal_url to run this check",
            )
            results["cp7"] = _manual_check(
                "CP-2.10.4",
                "WLAN Client Isolation",
                "SP-151-5 §2.10.4",
                "Provide portal_url to run this check",
            )
            results["au1"] = _manual_check(
                "AU-2.8.1",
                "Brute-Force Lockout Testing",
                "SP-151-5 §2.8.1",
                "Provide portal_url to run this check",
            )
            results["au2_au3_au4"] = _manual_check(
                "AU-2.8.2/3/4",
                "Password Policy & Default Credential Testing",
                "SP-151-5 §2.8.2 / §2.8.3 / §2.8.4",
                "Provide portal_url to run this check",
            )
            results["au5"] = _manual_check(
                "AU-2.5.1",
                "Authentication Policy Testing",
                "SP-151-5 §2.5.1",
                "Provide portal_url to run this check",
            )
            results["au6"] = _manual_check(
                "AU-2.10.1",
                "WPS Security Testing",
                "SP-151-5 §2.10.1",
                "Provide portal_url to run this check",
            )
            results["fu4"] = _manual_check(
                "FU-2.4.2",
                "Firmware Upload Validation",
                "SP-151-5 §2.4.2",
                "Provide portal_url to run this check",
            )
            emit_progress(job_id, "auth", "Portal/auth checks marked as MANUAL", 90)

        # ── 11. SP-151-5 §2.5.4 Telemetry / Traffic Analysis ─────────────
        pcap_path = options.get("pcap_path", "") or None
        if pcap_path:
            emit_progress(
                job_id, "telemetry", "Analysing §2.5.4 network telemetry...", 91
            )
            results["co4_co5"] = telemetry_monitor.run_2_5_4(pcap_path=pcap_path)
            emit_progress(job_id, "telemetry", "Telemetry analysis complete", 92)
        else:
            results["co4_co5"] = _manual_check(
                "CO-2.5.4/5",
                "Telemetry & Traffic Analysis",
                "SP-151-5 §2.5.4 / §2.5.5",
                "Provide pcap_path to run this check",
            )

        # ── 11b. SP-151-5 §2.7 Mobile Application Tests ─────────────────
        emit_progress(job_id, "mobile", "Marking §2.7 mobile application checks...", 91)
        results["ma1"] = _manual_check(
            "MA-2.7.1",
            "Mobile App Binary Analysis",
            "SP-151-5 §2.7.1",
            "Requires mobile application binary — manual test",
        )
        results["ma2"] = _manual_check(
            "MA-2.7.2",
            "Mobile App Data Storage Security",
            "SP-151-5 §2.7.2",
            "Requires mobile application binary — manual test",
        )
        results["ma3"] = _manual_check(
            "MA-2.7.3",
            "Mobile App Network Security",
            "SP-151-5 §2.7.3",
            "Requires mobile application binary — manual test",
        )
        results["ma4"] = _manual_check(
            "MA-2.7.4",
            "Mobile App Authentication",
            "SP-151-5 §2.7.4",
            "Requires mobile application binary — manual test",
        )
        results["ma5"] = _manual_check(
            "MA-2.7.5",
            "Mobile App Platform Interaction",
            "SP-151-5 §2.7.5",
            "Requires mobile application binary — manual test",
        )
        results["ma6"] = _manual_check(
            "MA-2.7.6",
            "Mobile App Code Quality",
            "SP-151-5 §2.7.6",
            "Requires mobile application binary — manual test",
        )

        # ── 11c. SP-151-5 §2.9 Other Attacks ────────────────────────────
        results["oa1"] = _manual_check(
            "OA-2.9.1",
            "Physical Tamper Resistance",
            "SP-151-5 §2.9.1",
            "Requires physical access — manual test",
        )
        results["oa2"] = _manual_check(
            "OA-2.9.2",
            "JTAG / Debug Port Testing",
            "SP-151-5 §2.9.2",
            "Requires physical access — manual test",
        )
        results["oa3"] = _manual_check(
            "OA-2.9.3",
            "UART / Serial Console Testing",
            "SP-151-5 §2.9.3",
            "Requires physical access — manual test",
        )
        results["oa4"] = _manual_check(
            "OA-2.9.4",
            "USB Attack Surface Testing",
            "SP-151-5 §2.9.4",
            "Requires physical access — manual test",
        )
        results["oa5"] = _manual_check(
            "OA-2.9.5",
            "SPI / I2C / Bus Sniffing",
            "SP-151-5 §2.9.5",
            "Requires physical access — manual test",
        )

        # ── 12. AI Analysis ───────────────────────────────────────────────
        emit_progress(job_id, "ai", "Running AI analysis & patch recommendations…", 92)
        ai_data = ai_engine.analyze(results)
        results["ai_analysis"] = ai_data
        emit_progress(job_id, "ai", "AI analysis complete", 97)

        # ── 13. Report Generation ─────────────────────────────────────────
        emit_progress(job_id, "report", "Generating report…", 97)
        jobs[job_id]["completed_at"] = datetime.now().isoformat()
        jobs[job_id].update({"status": "completed", "results": results})
        reporter.generate(job_id, jobs[job_id])

        emit_progress(job_id, "done", "Audit complete!", 100)
        socketio.emit("audit_complete", jobs[job_id])

    except Exception as exc:
        logger.exception("Audit %s failed", job_id)
        jobs[job_id]["status"] = "failed"
        jobs[job_id]["error"] = str(exc)
        socketio.emit("audit_error", {"job_id": job_id, "error": str(exc)})


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/api/")
def index():
    return "<p>Verity API</p>"


@app.route("/api/discover", methods=["POST"])
def discover():
    """Quick local-network discovery — returns live hosts."""
    data = request.json or {}
    subnet = data.get("subnet", scanner.detect_local_subnet())
    hosts = scanner.discover_hosts(subnet)
    return jsonify({"subnet": subnet, "hosts": hosts})


@app.route("/api/audit", methods=["POST"])
def start_audit():
    """Kick off a full audit job."""
    data = request.json or {}
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "target IP or range is required"}), 400

    job_id = str(uuid.uuid4())
    options = {
        "test_exploits": data.get("test_exploits", False),
        "vendor_url": data.get("vendor_url", ""),
        "firmware_path": _resolve_file_id(data.get("firmware_bin_file_id")),
        "firmware_dir": _resolve_file_id(data.get("firmware_zip_file_id")),
        "questionnaire": data.get("questionnaire", {}),
        # Portal / authenticated testing
        "portal_url": data.get("portal_url", ""),
        "portal_username": data.get("portal_username", ""),
        "portal_password": data.get("portal_password", ""),
        "portal_password_empty": bool(data.get("portal_password_empty", False)),
        # Firmware update channel
        "update_url": data.get("update_url", ""),
        # Traffic capture for telemetry analysis
        "pcap_path": _resolve_file_id(data.get("pcap_file_id")),
    }
    jobs[job_id] = {
        "job_id": job_id,
        "status": "queued",
        "target": target,
        "created_at": datetime.now().isoformat(),
    }

    thread = threading.Thread(
        target=run_audit, args=(job_id, target, options), daemon=True
    )
    thread.start()
    return jsonify(jobs[job_id])


@app.route("/api/cls/<job_id>", methods=["GET"])
def get_cls_report(job_id):
    """Return CLS compliance report for a completed job."""
    job = jobs.get(job_id)
    if not job or job["status"] != "completed":
        return jsonify({"error": "Job not complete or not found"}), 404
    cls_data = job.get("results", {}).get("cls_compliance", {})
    return jsonify(cls_data)


@app.route("/api/audit/<job_id>", methods=["GET"])
def get_audit(job_id):
    job = jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)


@app.route("/api/audit/<job_id>", methods=["DELETE"])
def delete_audit(job_id):
    if job_id not in jobs:
        logger.error("File deletion error. Job not found.")
        return jsonify({"error": "Job not found"}), 404
    del jobs[job_id]
    for ext in ("json", "html"):
        path = os.path.join(REPORT_DIR, f"report_{job_id}.{ext}")
        if os.path.exists(path):
            os.remove(path)
            logger.debug(f"File deleted: {path}")
    return jsonify({"deleted": job_id})


@app.route("/api/jobs", methods=["GET"])
def list_jobs():
    summary = [
        {
            "job_id": job_id,
            "target": job["target"],
            "status": job["status"],
            "created_at": job["created_at"],
        }
        for job_id, job in jobs.items()
    ]
    return jsonify(sorted(summary, key=lambda x: x["created_at"], reverse=True))


@app.route("/api/report/<job_id>", methods=["GET"])
def get_report(job_id):
    fmt = request.args.get("format", "json")
    job = jobs.get(job_id)
    if not job or job["status"] != "completed":
        return jsonify({"error": "Report not available"}), 404
    if fmt == "html":
        path = os.path.join(REPORT_DIR, f"report_{job_id}.html")
        if os.path.exists(path):
            return send_from_directory(os.path.dirname(path), os.path.basename(path))
    return jsonify(job.get("results", {}))


@app.route("/api/ai/query", methods=["POST"])
def ai_query():
    """Ad-hoc AI chat about a specific job or a free question."""
    data = request.json or {}
    question = data.get("question", "")
    job_id = data.get("job_id")
    context = jobs.get(job_id, {}).get("results") if job_id else None
    answer = ai_engine.query(question, context)
    return jsonify({"answer": answer})


@app.route("/api/ai/exploit", methods=["POST"])
def ai_exploit():
    """
    Generate a proof-of-concept exploit / verification script for a finding.
    Uses the local Ollama GPU model. Safe — generates verification scripts only,
    not weaponised payloads. Output is for authorised pen-testing use only.
    """
    data = request.json or {}
    finding = data.get("finding", {})
    job_id = data.get("job_id")

    if not finding:
        return jsonify({"error": "No finding data provided"}), 400

    exploit_code = ai_engine.generate_exploit(finding)
    return jsonify({"exploit": exploit_code})


@app.route("/api/status", methods=["GET"])
def status():
    return jsonify(
        {
            "online": True,
            "ai_available": ai_engine.is_available(),
            "ai_provider": ai_engine.active_provider(),
            "version": VERSION,
            "timestamp": datetime.now().isoformat(),
        }
    )


@app.route("/api/static/analyse", methods=["POST"])
def static_analyse():
    """
    Run static / evidence-based analysis independently of a network scan.
    Accepts a questionnaire dict and optional firmware_path.
    Returns structured CLS results for the 8 non-network provisions.
    """
    data = request.json or {}
    firmware_path = data.get("firmware_path", "") or None
    questionnaire = data.get("questionnaire", {})

    if firmware_path and not os.path.exists(firmware_path):
        return jsonify({"error": f"Firmware path not found: {firmware_path}"}), 400

    result = static_analyzer.run_all(
        firmware_path=firmware_path,
        questionnaire=questionnaire,
    )
    return jsonify(result)


@app.route("/api/static/<job_id>", methods=["GET"])
def get_static_report(job_id):
    """Return static analysis report for a completed job."""
    job = jobs.get(job_id)
    if not job or job["status"] != "completed":
        return jsonify({"error": "Job not complete or not found"}), 404
    static_data = job.get("results", {}).get("static_analysis", {})
    return jsonify(static_data)


@app.route("/api/static/questionnaire/schema", methods=["GET"])
def questionnaire_schema():
    """Return the full questionnaire schema with field descriptions."""
    schema = {
        "description": "CLS(IoT) SP-151-4 Static Analysis Questionnaire — covers 8 non-network provisions",
        "provisions_covered": [
            "5.1-2",
            "5.3-2",
            "5.3-10",
            "5.4-1",
            "5.4-2",
            "5.4-3",
            "5.4-4",
            "5.8-2",
        ],
        "fields": {
            "5.1-2 — Password Generation Randomness": {
                "force_password_change_on_init": "bool — True if device forces user to set password at first boot (provision N/A if True)",
                "password_generation_method": "str — e.g. 'CSPRNG using /dev/urandom', 'hardware RNG', 'PBKDF2'",
                "password_generation_location": "str — e.g. 'during factory provisioning', 'on first boot'",
                "sample_passwords": "list[str] — 10 sample pre-loaded passwords for randomness assessment",
                "public_info_references": "list[str] — public info available per device e.g. ['MAC', 'serial_number', 'SSID']",
            },
            "5.3-2 — Anti-rollback": {
                "has_anti_rollback": "bool — True if device has anti-rollback protection",
                "rollback_mechanism": "str — e.g. 'monotonic eFuse counter', 'secure boot version check'",
                "rejects_modified_firmware": "bool — True if device rejects tampered/unsigned firmware",
                "firmware_integrity_check": "str — e.g. 'RSA-4096-SHA512 digital signature', 'ECDSA P-384'",
                "manual_update_rejection_tested": "bool — True if rejection of old/modified firmware was tested",
            },
            "5.3-10 — Update Trust Relationship": {
                "update_trust_relationship_type": "str — e.g. 'digital signature', 'key-pair authentication', 'SSL pinning'",
                "update_crypto_algorithm": "str — e.g. 'RSA-4096-SHA512', 'ECDSA-P384-SHA384'",
                "hub_verifies_update": "bool — True if hub is responsible for verifying update integrity",
                "manual_update_uses_digital_signature": "bool — True if manual updates also use digital signatures",
            },
            "5.4-1 — Secure Storage of Sensitive Parameters": {
                "stores_admin_password": "bool — True if admin password is stored on device",
                "stores_device_private_key": "bool — True if device private key is stored",
                "stores_root_encryption_key": "bool — True if root encryption key is stored",
                "sensitive_storage_mechanism": "str — e.g. 'AES-256 encrypted with HSM-protected key', 'TPM', 'TEE', 'Android Keystore'",
                "password_hash_algorithm": "str — e.g. 'bcrypt cost=12', 'PBKDF2-SHA256 100000 iterations', 'Argon2id'",
                "other_sensitive_parameters": "list[str] — other sensitive params stored e.g. ['Wi-Fi PSK', 'OAuth token']",
            },
            "5.4-2 — Hard-coded IDs Resist Tampering": {
                "has_hardcoded_unique_per_device_ids": "bool — True if hard-coded unique per-device IDs are used",
                "hardcoded_id_types": "list[str] — e.g. ['device serial number', 'manufacturing ID']",
                "hardcoded_id_tamper_mechanism": "str — e.g. 'stored in OTP eFuse', 'burned into ROM at manufacturing'",
            },
            "5.4-3 — No Hard-coded Critical Params in Source": {
                "has_hardcoded_critical_security_params": "bool — True if hard-coded critical params exist in source",
                "hardcoded_params_not_in_operational_use": "bool — True if any hard-coded params are replaced before operational use",
            },
            "5.4-4 — Critical Params Unique Per Device": {
                "critical_params_unique_per_device": "bool — True if all critical security params are unique per device",
                "uses_shared_class_key": "bool — True if a single key is shared across all devices of the same model",
                "critical_params_generation_method": "str — e.g. 'PKI certificate issued per device', 'HSM-generated key pair at manufacturing'",
                "sample_key_hashes": "list[str] — SHA-256 hashes of public keys from 5+ different device units",
            },
            "5.8-2 — Personal Data Transmission Protected": {
                "device_transmits_no_personal_data": "bool — True if device does not transmit personal data (provision N/A)",
                "personal_data_transmitted": "list[str] — e.g. ['email', 'location', 'usage telemetry']",
                "personal_data_transmission_channels": "list[str] — e.g. ['device to cloud API', 'companion app to cloud']",
                "personal_data_uses_tls": "bool — True if TLS is used for all personal data transmission",
                "personal_data_tls_version": "str — e.g. 'TLS 1.2', 'TLS 1.3'",
                "personal_data_cipher_suite": "str — e.g. 'ECDHE-RSA-AES256-GCM-SHA384'",
                "personal_data_encryption_algorithm": "str — e.g. 'AES-256-GCM' (for data-at-rest encryption)",
            },
        },
    }
    return jsonify(schema)


# ── Firmware upload & analysis ────────────────────────────────────────────────
@app.route("/api/firmware/upload", methods=["POST"])
def firmware_upload():
    """
    Upload a firmware binary or extracted directory archive for analysis.

    Accepts:
      - firmware_bin: raw firmware binary (for FU-5 entropy analysis)
      - firmware_zip: ZIP of extracted firmware filesystem root (for FW-2/FW-3/FU-2/FU-3)
      - capture_pcap: PCAP of traffic capture

    Returns paths that can be passed as firmware_path / firmware_dir in /api/audit
    or to /api/firmware/analyse.
    """
    import zipfile

    result = {}

    if "capture_pcap" in request.files:
        f = request.files["capture_pcap"]
        if f.filename:
            file_id = str(uuid.uuid4())
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", f.filename)
            dest = os.path.join(PCAP_UPLOAD_DIR, f"{file_id}_{safe_name}")
            f.save(dest)
            uploaded_files[file_id] = {"path": dest}
            result["pcap_file_id"] = file_id
            result["pcap_filename"] = f.filename
            result["pcap_size"] = os.path.getsize(dest)

    if "firmware_bin" in request.files:
        f = request.files["firmware_bin"]
        if f.filename:
            file_id = str(uuid.uuid4())
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", f.filename)
            dest = os.path.join(FIRMWARE_UPLOAD_DIR, f"{file_id}_{safe_name}")
            f.save(dest)
            uploaded_files[file_id] = {"path": dest}
            result["bin_file_id"] = file_id
            result["bin_filename"] = f.filename
            result["bin_size"] = os.path.getsize(dest)

    if "firmware_zip" in request.files:
        f = request.files["firmware_zip"]
        if f.filename:
            file_id = str(uuid.uuid4())
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", f.filename)
            zip_dest = os.path.join(FIRMWARE_UPLOAD_DIR, f"{file_id}_{safe_name}")
            f.save(zip_dest)

            # Extract into folder
            safe_name_wo_ext = pathlib.Path(safe_name).stem
            extract_dir = os.path.join(
                FIRMWARE_UPLOAD_DIR, f"{file_id}_{safe_name_wo_ext}"
            )
            os.makedirs(extract_dir, exist_ok=True)
            try:
                zip_size = os.path.getsize(zip_dest)
                with zipfile.ZipFile(zip_dest, "r") as zf:
                    zf.extractall(extract_dir)

                uploaded_files[file_id] = {"path": extract_dir}
                result["zip_file_id"] = file_id
                result["zip_filename"] = f.filename
                result["zip_size"] = zip_size
            except zipfile.BadZipFile:
                return (
                    jsonify({"error": "Uploaded file is not a valid ZIP archive"}),
                    400,
                )

    if not result:
        return (
            jsonify(
                {
                    "error": "No firmware file uploaded. Use 'capture_pcap', 'firmware_bin', or 'firmware_zip' field."
                }
            ),
            400,
        )

    return jsonify(result)


@app.route("/api/firmware/analyse", methods=["POST"])
def firmware_analyse():
    """
    Run standalone firmware checks (FW-2, FW-3, FU-2, FU-3, FU-5) without
    a full network scan. Useful after uploading firmware via /api/firmware/upload.

    Body params:
      firmware_dir: path to extracted filesystem root (FW-2/FW-3/FU-2/FU-3)
      firmware_path: path to raw binary (FU-5 entropy analysis)
      declared_accounts: list of account names declared by the developer (FW-2)
      ps_aux_output: string output of `ps aux` from the live device (FW-3)
      update_url: firmware update channel URL (FU-1)
    """
    data = request.json or {}
    firmware_dir = data.get("firmware_dir", "") or None
    firmware_path = data.get("firmware_path", "") or None
    declared_accounts = data.get("declared_accounts") or None
    ps_aux_output = data.get("ps_aux_output") or None
    update_url = data.get("update_url") or None

    if firmware_dir and not os.path.isdir(firmware_dir):
        return jsonify({"error": f"firmware_dir not found: {firmware_dir}"}), 400
    if firmware_path and not os.path.isfile(firmware_path):
        return jsonify({"error": f"firmware_path not found: {firmware_path}"}), 400

    results = {}

    if firmware_dir:
        results["fw2"] = account_auditor.run_2_3_2(firmware_dir, declared_accounts)
        results["fw3"] = process_auditor.run_2_3_3(
            firmware_dir=firmware_dir, ps_aux_output=ps_aux_output
        )
        results["fu2"] = integrity_checker.run_2_4_3(firmware_dir)
        results["fu3"] = integrity_checker.run_2_4_4(firmware_dir)
    elif ps_aux_output:
        results["fw3"] = process_auditor.run_2_3_3(ps_aux_output=ps_aux_output)

    if firmware_path:
        results["fu5"] = entropy_analyzer.run_2_4_5(firmware_path)

    if update_url:
        results["fu1"] = channel_checker.run_2_4_1(update_url)

    if not results:
        return (
            jsonify(
                {
                    "error": "Provide at least one of: firmware_dir, firmware_path, "
                    "ps_aux_output, or update_url"
                }
            ),
            400,
        )

    return jsonify(results)


@app.route("/api/portal/check", methods=["POST"])
def portal_check():
    """
    Run standalone web portal security checks (CP-1 to CP-7, AU-1 to AU-6)
    without a full network scan.

    Body params:
      portal_url: base URL of the admin portal (required)
      username: admin username (optional — enables authenticated tests)
      password: admin password (optional — enables authenticated tests)
      password_empty: set true to use an empty string as the password
      checks: list of check IDs to run, e.g. ["cp1","cp2","au1"]
              (default: all checks)
    """
    data = request.json or {}
    portal_url = (data.get("portal_url", "") or "").strip()
    username = data.get("username") or None
    password = "" if data.get("password_empty") else (data.get("password") or None)
    requested = set(data.get("checks") or [])

    if not portal_url:
        return jsonify({"error": "portal_url is required"}), 400

    def want(check_id: str) -> bool:
        return not requested or check_id in requested

    results = {}

    if want("cp1"):
        cp1 = endpoint_discovery.run_2_6_1(portal_url, username, password)
        # Strip internal crawl data (contains live session cookies) before
        # returning — it is only used to share context between CP-1 and CP-3.
        prior_crawl = cp1.pop("_playwright_crawl", None)
        results["cp1"] = cp1
        protected = [
            e.replace(portal_url.rstrip("/"), "")
            for e in cp1.get("endpoints_discovered", [])
        ]
    else:
        protected = None
        prior_crawl = None

    if want("cp2"):
        results["cp2"] = auth_bypass_checker.run_2_6_2(portal_url, protected)
    if want("cp3_cp4"):
        results["cp3_cp4"] = injection_checker.run_2_6_3(
            portal_url, username, password, prior_crawl=prior_crawl
        )
    if want("cp5"):
        results["cp5"] = session_checker.run_2_6_5(portal_url, username, password)
    if want("cp6"):
        results["cp6"] = xss_checker.run_2_6_6(portal_url, username, password)
    if want("cp7"):
        results["cp7"] = wlan_checker.run_2_10_4(portal_url)
    if want("au2_au3_au4"):
        results["au2_au3_au4"] = password_checker.run_2_8_2(
            portal_url, username, password
        )
    if want("au5"):
        results["au5"] = auth_policy_tester.run_2_5_1(portal_url)
    if want("au6"):
        results["au6"] = wps_tester.run_2_10_1(
            portal_url=portal_url, username=username, password=password
        )
    if want("fu4"):
        results["fu4"] = fw_upload_tester.run_2_4_2(portal_url, username, password)
    # Brute-force last — repeated failed attempts may trigger lockout, which
    # would break all authenticated checks above if run earlier.
    if want("au1"):
        results["au1"] = brute_force_tester.run_2_8_1(
            portal_url=portal_url, username=username
        )

    return jsonify(results)


# ─────────────────────────────────────────────────────────────────────────────
# WebSocket
# ─────────────────────────────────────────────────────────────────────────────
@socketio.on("connect")
def on_connect():
    emit("connected", {"message": "Connected to IoT PenTest engine"})


@socketio.on("subscribe")
def on_subscribe(data):
    job_id = data.get("job_id")
    if job_id and job_id in jobs:
        emit("subscribed", {"job_id": job_id, "status": jobs[job_id]["status"]})


if __name__ == "__main__":
    os.makedirs(REPORT_DIR, exist_ok=True)
    os.makedirs(FIRMWARE_UPLOAD_DIR, exist_ok=True)
    os.makedirs(PCAP_UPLOAD_DIR, exist_ok=True)
    logger.info("Starting Verity on http://localhost:%d", LISTEN_PORT)
    socketio.run(
        app, host=LISTEN_HOST, port=LISTEN_PORT, debug=False, allow_unsafe_werkzeug=True
    )
