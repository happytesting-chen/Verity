import os

VERSION = "0.1.0"

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 5000

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_DIR = os.path.join(BASE_DIR, "reports")
