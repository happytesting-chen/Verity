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

from api.core import NetworkScanner
from api.core import VulnerabilityChecker
from api.core import AIEngine
from api.core import ReportGenerator
from api.core import ExploitTester
from api.core import CLSChecker
from api.core import StaticAnalyzer

from api.constants import LISTEN_HOST, LISTEN_PORT, REPORT_DIR, VERSION

# ── Logging ──────────────────────────────────────────────────────────────────
# Turn off the default Werkzeug logger
logging.getLogger("werkzeug").setLevel(logging.WARNING)

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] in %(module)s: %(message)s"
)
logger = logging.getLogger(__name__)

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


def run_audit(job_id: str, target: str, options: dict):
    """Full audit pipeline — runs in a background thread."""
    try:
        jobs[job_id]["status"] = "running"
        jobs[job_id]["started_at"] = datetime.now().isoformat()

        results = {}

        # ── 1. Network Scan ───────────────────────────────────────────────
        emit_progress(job_id, "scan", "Starting network scan...", 5)
        scan_data = scanner.scan(target, options.get("scan_type", "full"))
        results["scan"] = scan_data
        emit_progress(
            job_id, "scan", f"Discovered {len(scan_data.get('hosts', []))} host(s)", 20
        )

        # ── 2. Service & Banner Grab ──────────────────────────────────────
        emit_progress(job_id, "enum", "Enumerating services & banners...", 25)
        enum_data = scanner.enumerate_services(scan_data)
        results["enumeration"] = enum_data
        emit_progress(job_id, "enum", "Service enumeration complete", 40)

        # ── 3. Vulnerability Check ────────────────────────────────────────
        emit_progress(job_id, "vuln", "Checking vulnerability databases...", 42)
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

        # ── 5. CLS(IoT) Level 4 Compliance Assessment ─────────────────────
        emit_progress(
            job_id, "cls", "Running CSA CLS(IoT) Level 4 compliance checks...", 70
        )
        vendor_info = {"vendor_url": options.get("vendor_url", "")}
        cls_data = cls_checker.run_all(scan_data, enum_data, vendor_info)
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

        # ── 6. Static / Evidence-Based Analysis (8 non-network provisions) ─
        emit_progress(
            job_id, "static", "Running static analysis & evidence checks...", 76
        )
        firmware_path = options.get("firmware_path", "") or None
        questionnaire = options.get("questionnaire") or {}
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

        # ── 6. AI Analysis ────────────────────────────────────────────────
        emit_progress(job_id, "ai", "Running AI analysis & patch recommendations…", 80)
        ai_data = ai_engine.analyze(results)
        results["ai_analysis"] = ai_data
        emit_progress(job_id, "ai", "AI analysis complete", 92)

        # ── 6. Report Generation ──────────────────────────────────────────
        emit_progress(job_id, "report", "Generating report…", 92)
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
        "scan_type": data.get("scan_type", "full"),
        "test_exploits": data.get("test_exploits", False),
        "aggressive": data.get("aggressive", False),
        "vendor_url": data.get("vendor_url", ""),
        "firmware_path": data.get("firmware_path", ""),
        "questionnaire": data.get("questionnaire", {}),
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
            "nmap_available": scanner.nmap_available(),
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
    logger.info(f"Starting IoT PenTest Tool on http://localhost:{LISTEN_PORT}")
    socketio.run(
        app, host=LISTEN_HOST, port=LISTEN_PORT, debug=True, allow_unsafe_werkzeug=True
    )
