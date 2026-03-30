"""
IoT/Router AI-Powered Penetration Testing Tool
Backend - Flask REST API
"""

import os
import sys
import json
import uuid
import logging
import threading
from datetime import datetime

# Ensure the project root (parent of backend/) is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO, emit

from modules.scanner import NetworkScanner
from modules.vuln_checker import VulnerabilityChecker
from modules.ai_engine import AIEngine
from modules.reporter import ReportGenerator
from modules.exploit_tester import ExploitTester
from modules.cls_checker import CLSChecker

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger(__name__)

# ── App Setup ─────────────────────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "frontend")
REPORT_DIR = os.path.join(BASE_DIR, "reports")

app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="")
app.config["SECRET_KEY"] = os.urandom(24).hex()
CORS(app, origins="*")
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ── Module Instances ──────────────────────────────────────────────────────────
scanner      = NetworkScanner()
vuln_checker = VulnerabilityChecker()
ai_engine    = AIEngine()
reporter     = ReportGenerator(REPORT_DIR)
exploit      = ExploitTester()
cls_checker  = CLSChecker()

# In-memory job store  {job_id: {status, results, ...}}
jobs = {}


# ─────────────────────────────────────────────────────────────────────────────
# Helper
# ─────────────────────────────────────────────────────────────────────────────
def emit_progress(job_id: str, stage: str, message: str, progress: int):
    socketio.emit("progress", {
        "job_id": job_id,
        "stage": stage,
        "message": message,
        "progress": progress,
        "timestamp": datetime.now().isoformat()
    })


def run_audit(job_id: str, target: str, options: dict):
    """Full audit pipeline — runs in a background thread."""
    try:
        jobs[job_id]["status"] = "running"
        results = {"target": target, "job_id": job_id,
                   "started_at": datetime.now().isoformat()}

        # ── 1. Network Scan ───────────────────────────────────────────────
        emit_progress(job_id, "scan", "Starting network scan…", 5)
        scan_data = scanner.scan(target, options.get("scan_type", "full"))
        results["scan"] = scan_data
        emit_progress(job_id, "scan", f"Discovered {len(scan_data.get('hosts', []))} host(s)", 20)

        # ── 2. Service & Banner Grab ──────────────────────────────────────
        emit_progress(job_id, "enum", "Enumerating services & banners…", 25)
        enum_data = scanner.enumerate_services(scan_data)
        results["enumeration"] = enum_data
        emit_progress(job_id, "enum", "Service enumeration complete", 40)

        # ── 3. Vulnerability Check ────────────────────────────────────────
        emit_progress(job_id, "vuln", "Checking vulnerability databases…", 42)
        vuln_data = vuln_checker.check(scan_data, enum_data)
        results["vulnerabilities"] = vuln_data
        emit_progress(job_id, "vuln",
                      f"Found {vuln_data.get('total', 0)} potential vulnerability/ies", 60)

        # ── 4. Exploit Testing (safe / non-destructive) ───────────────────
        if options.get("test_exploits", False):
            emit_progress(job_id, "exploit", "Running safe exploit tests…", 62)
            exploit_data = exploit.test(scan_data, vuln_data)
            results["exploits"] = exploit_data
            emit_progress(job_id, "exploit", "Exploit testing complete", 68)

        # ── 5. CLS(IoT) Level 4 Compliance Assessment ─────────────────────
        emit_progress(job_id, "cls", "Running CSA CLS(IoT) Level 4 compliance checks…", 70)
        vendor_info = {"vendor_url": options.get("vendor_url", "")}
        cls_data = cls_checker.run_all(scan_data, enum_data, vendor_info)
        results["cls_compliance"] = cls_data
        summary = cls_data.get("summary", {})
        emit_progress(job_id, "cls",
                      f"CLS check: {summary.get('passed',0)} passed, "
                      f"{summary.get('failed',0)} failed, "
                      f"{summary.get('manual',0)} require manual review", 78)

        # ── 6. AI Analysis ────────────────────────────────────────────────
        emit_progress(job_id, "ai", "Running AI analysis & patch recommendations…", 80)
        ai_data = ai_engine.analyze(results)
        results["ai_analysis"] = ai_data
        emit_progress(job_id, "ai", "AI analysis complete", 92)

        # ── 6. Report Generation ──────────────────────────────────────────
        emit_progress(job_id, "report", "Generating report…", 92)
        report_path = reporter.generate(job_id, results)
        results["report_path"] = report_path
        results["completed_at"] = datetime.now().isoformat()

        jobs[job_id].update({"status": "completed", "results": results})
        emit_progress(job_id, "done", "Audit complete!", 100)
        socketio.emit("audit_complete", {"job_id": job_id, "results": results})

    except Exception as exc:
        logger.exception("Audit %s failed", job_id)
        jobs[job_id]["status"] = "failed"
        jobs[job_id]["error"] = str(exc)
        socketio.emit("audit_error", {"job_id": job_id, "error": str(exc)})


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/api/discover", methods=["POST"])
def discover():
    """Quick local-network discovery — returns live hosts."""
    data   = request.json or {}
    subnet = data.get("subnet", scanner.detect_local_subnet())
    hosts  = scanner.discover_hosts(subnet)
    return jsonify({"subnet": subnet, "hosts": hosts})


@app.route("/api/audit", methods=["POST"])
def start_audit():
    """Kick off a full audit job."""
    data   = request.json or {}
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "target IP or range is required"}), 400

    job_id = str(uuid.uuid4())
    options = {
        "scan_type":    data.get("scan_type", "full"),
        "test_exploits": data.get("test_exploits", False),
        "aggressive":   data.get("aggressive", False),
        "vendor_url":   data.get("vendor_url", ""),
    }
    jobs[job_id] = {"status": "queued", "target": target,
                    "created_at": datetime.now().isoformat()}

    thread = threading.Thread(target=run_audit,
                              args=(job_id, target, options), daemon=True)
    thread.start()
    return jsonify({"job_id": job_id, "status": "queued"})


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
    summary = [{
        "job_id":     jid,
        "target":     j.get("target"),
        "status":     j.get("status"),
        "created_at": j.get("created_at"),
    } for jid, j in jobs.items()]
    return jsonify(sorted(summary, key=lambda x: x["created_at"], reverse=True))


@app.route("/api/report/<job_id>", methods=["GET"])
def get_report(job_id):
    fmt = request.args.get("format", "json")
    job = jobs.get(job_id)
    if not job or job["status"] != "completed":
        return jsonify({"error": "Report not available"}), 404
    if fmt == "html":
        path = job["results"].get("report_path", "")
        if os.path.exists(path):
            return send_from_directory(os.path.dirname(path),
                                       os.path.basename(path))
    return jsonify(job.get("results", {}))


@app.route("/api/ai/query", methods=["POST"])
def ai_query():
    """Ad-hoc AI chat about a specific job or a free question."""
    data    = request.json or {}
    question = data.get("question", "")
    job_id  = data.get("job_id")
    context = jobs.get(job_id, {}).get("results") if job_id else None
    answer  = ai_engine.query(question, context)
    return jsonify({"answer": answer})


@app.route("/api/status", methods=["GET"])
def status():
    return jsonify({
        "status": "online",
        "ai_available":  ai_engine.is_available(),
        "nmap_available": scanner.nmap_available(),
        "version": "1.0.0",
        "timestamp": datetime.now().isoformat()
    })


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
        emit("subscribed", {"job_id": job_id,
                            "status": jobs[job_id]["status"]})


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    os.makedirs(REPORT_DIR, exist_ok=True)
    logger.info("Starting IoT PenTest Tool on http://localhost:5000")
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)
