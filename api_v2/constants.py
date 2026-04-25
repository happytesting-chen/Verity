import os
import pathlib

VERSION = "0.1.0"
APP_TITLE = "Celos Audit Pipeline API"
APP_DESCRIPTION = (
    "Trigger and track two-layer security audit runs.\n\n"
    "**Layer 1** — prerequisite-gated tools collect raw data "
    "from target systems.\n\n"
    "**Layer 2** — declarative audit checks evaluate the collected "
    "data and produce PASS / FAIL / PARTIAL / MANUAL / SKIPPED "
    "verdicts with supporting evidence.\n\n"
    "Credentials supplied in `POST /runs` are used solely within "
    "the pipeline execution and are **never stored or echoed** in "
    "any response."
)
LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 8000

BASE_DIR = pathlib.Path(__file__).resolve().parents[1]
REPORT_DIR = os.path.join(BASE_DIR, "reports")
UPLOAD_DIR = BASE_DIR / "uploads"
FIRMWARE_UPLOAD_DIR = UPLOAD_DIR / "firmwares"
PCAP_UPLOAD_DIR = UPLOAD_DIR / "captures"
