"""
checks.firmware.mts_2_3_1_firmware_retrieval
==================================================
MTS-2-3-1  ·  Firmware Retrieval & Credential Scan

Input  : FILE_UPLOAD — firmware_path (optional)
         CONTEXT     — firmware_dir (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

HASH_ALGORITHMS = {
    "$1$": ("MD5", "CRITICAL"),
    "$2$": ("Blowfish/bcrypt", "INFO"),
    "$2a$": ("bcrypt", "INFO"),
    "$2b$": ("bcrypt", "INFO"),
    "$5$": ("SHA-256", "MEDIUM"),
    "$6$": ("SHA-512", "LOW"),
    "$y$": ("yescrypt", "INFO"),
    "$7$": ("scrypt", "INFO"),
    "!": ("Locked/disabled", "INFO"),
    "*": ("Locked/disabled", "INFO"),
    "x": ("Shadow password", "INFO"),
    "": ("Empty password — NO AUTH REQUIRED", "CRITICAL"),
}

_CREDENTIAL_PATTERNS = re.compile(
    r"(?i)(password|passwd|secret|api[_\-]?key|auth[_\-]?token|access[_\-]?token"
    r'|private[_\-]?key|credential)\s*[=:]\s*["\']?(?P<value>\S+)',
)

_SKIP_EXTENSIONS = {
    ".o",
    ".so",
    ".a",
    ".ko",
    ".elf",
    ".bin",
    ".img",
    ".gz",
    ".xz",
    ".bz2",
    ".lzma",
    ".zst",
    ".zip",
    ".tar",
    ".cpio",
    ".squashfs",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".ico",
    ".svg",
    ".ttf",
    ".otf",
    ".woff",
    ".woff2",
    ".pyc",
    ".pyo",
}

_PRIVATE_KEY_NAMES = re.compile(
    r"(?i)(id_rsa|id_dsa|id_ecdsa|id_ed25519|\.pem|\.key|\.p12|\.pfx|\.jks|private)"
)


class FirmwareRetrievalCheck(AuditCheck):
    check_id = "MTS-2-3-1"
    title = "Firmware Retrieval and Credential Scan"
    description = (
        "Retrieve and extract the firmware image for subsequent static analysis. Runs binwalk "
        "to unpack the firmware binary, then scans the extracted filesystem for credentials: "
        "password hashes in /etc/shadow, hardcoded credentials in config files, and embedded "
        "private key material. Sets firmware_dir output for downstream firmware checks."
    )
    section = "2.3"
    section_label = "Firmware Analysis"
    category = "Firmware"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.3.1"]

    input_specs = [
        InputSpec(
            name="firmware_bin_file_id",
            kind=InputKind.FILE_UPLOAD,
            description="Path to a locally available firmware binary",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        firmware_path: str | None = inputs.get("firmware_bin_file_id")

        firmware_dir: str | None = None
        if firmware_path:
            outcome.add_evidence(
                "firmware_path",
                f"Firmware binary provided at: {firmware_path}",
                source=self.check_id,
            )
            outcome.add_test_step("Firmware source", firmware_path)
            firmware_dir = self._extract_with_binwalk(firmware_path, outcome)
        else:
            outcome.add_evidence(
                "no_firmware",
                "No firmware source provided — manual retrieval required. "
                "Options: UART/JTAG extraction, vendor download portal, or network capture during OTA update.",
                source=self.check_id,
            )
            outcome.add_test_step(
                "Firmware retrieval", "No firmware_path provided", "MANUAL"
            )

        outcome.add_evidence(
            "retrieval_steps",
            "Manual retrieval steps: (1) Connect to device via UART/JTAG. "
            "(2) Download firmware from vendor support page or update URL. "
            "(3) Pass the .bin file path to firmware_path for subsequent analysis.",
            source=self.check_id,
        )

        if firmware_dir and os.path.isdir(firmware_dir):
            outcome.set_output("firmware_dir", firmware_dir)
            self._scan_credentials(firmware_dir, outcome)
        else:
            outcome.result = CheckResult.PARTIAL
            for rem in [
                "Use UART or JTAG to extract firmware from device flash memory",
                "Download firmware from vendor update server if publicly available",
                "Capture firmware update traffic with Wireshark during OTA update",
                "Remove all hardcoded credentials from firmware images",
                "Lock or disable accounts with empty or weak password hashes",
                "Store private keys outside the firmware image; provision at deployment",
            ]:
                outcome.add_remediation(rem)
            return outcome

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Use UART or JTAG to extract firmware from device flash memory",
            "Download firmware from vendor update server if publicly available",
            "Capture firmware update traffic with Wireshark during OTA update",
            "Remove all hardcoded credentials from firmware images",
            "Lock or disable accounts with empty or weak password hashes",
            "Store private keys outside the firmware image; provision at deployment",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _extract_with_binwalk(
        self, firmware_path: str, outcome: CheckOutcome
    ) -> str | None:
        out_dir = tempfile.mkdtemp(prefix="verity_fw_")
        cmd = ["binwalk3", "--extract", "--directory", out_dir, firmware_path]
        outcome.add_test_step("binwalk3 extract", f"Running: {' '.join(cmd)}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.stdout:
                outcome.add_evidence(
                    "binwalk_output",
                    f"binwalk3 output (truncated): {result.stdout[:2000]}",
                    source="binwalk3",
                )
            if result.returncode != 0:
                outcome.add_evidence(
                    "binwalk_error",
                    f"binwalk3 exited {result.returncode}: {result.stderr[:500]}",
                    source="binwalk3",
                )
            extracted = self._find_extracted_root(out_dir)
            if extracted:
                outcome.add_evidence(
                    "extracted_root",
                    f"Extracted filesystem root: {extracted}",
                    source="binwalk3",
                )
            else:
                outcome.add_evidence(
                    "no_fs",
                    "binwalk3 ran but found no recognisable filesystem",
                    source="binwalk3",
                )
            return extracted
        except FileNotFoundError:
            outcome.add_evidence(
                "binwalk_missing",
                "binwalk3 not found — install with: pip install binwalk3",
                source=self.check_id,
            )
        except subprocess.TimeoutExpired:
            outcome.add_evidence(
                "binwalk_timeout",
                "binwalk3 extraction timed out (300 s)",
                source=self.check_id,
            )
        except Exception as exc:
            outcome.add_evidence(
                "binwalk_exc", f"binwalk3 extraction error: {exc}", source=self.check_id
            )
        return None

    @staticmethod
    def _find_extracted_root(out_dir: str) -> str | None:
        fs_markers = {"etc", "bin", "usr", "lib", "sbin", "var"}
        candidates = []
        for root, dirs, _files in os.walk(out_dir):
            if fs_markers.intersection(dirs):
                candidates.append(root)
        if candidates:
            return min(candidates, key=lambda p: p.count(os.sep))
        return out_dir if os.listdir(out_dir) else None

    def _scan_credentials(self, firmware_dir: str, outcome: CheckOutcome) -> None:
        shadow_entries = self._find_and_parse_shadow(firmware_dir)
        outcome.add_test_step(
            f"Scan {firmware_dir}/etc/shadow",
            f"Found {len(shadow_entries)} shadow entries",
        )

        for username, entry in shadow_entries.items():
            assessment = self._assess_hash(entry["hash"])
            if assessment["severity"] in ("CRITICAL", "HIGH"):
                outcome.add_issue(
                    f"Account '{username}' uses weak/absent password hash: "
                    f"{assessment['algorithm']} ({assessment['severity']})"
                )
            elif assessment["algorithm"]:
                outcome.add_evidence(
                    "hash_ok",
                    f"Account '{username}' hash algorithm: {assessment['algorithm']}",
                    source="shadow",
                )

        if shadow_entries:
            outcome.add_evidence(
                "shadow_scanned",
                f"Scanned /etc/shadow: {len(shadow_entries)} entries",
                source="shadow",
            )

        key_files = self._find_private_keys(firmware_dir)
        for path in key_files:
            outcome.add_issue(f"Private key material found: {path}")
        if key_files:
            outcome.add_evidence(
                "key_files", f"Private key files found: {len(key_files)}", source="fs"
            )

        hardcoded = self._scan_hardcoded_credentials(firmware_dir)
        for path, matches in hardcoded.items():
            for match in matches:
                outcome.add_issue(f"Possible hardcoded credential in {path}: {match}")
        if hardcoded:
            outcome.add_evidence(
                "hardcoded",
                f"Files with possible hardcoded credentials: {len(hardcoded)}",
                source="fs",
            )

    def _find_and_parse_shadow(self, firmware_dir: str) -> dict[str, dict]:
        for root, _dirs, files in os.walk(firmware_dir):
            for fname in files:
                if fname == "shadow" and os.path.basename(root) == "etc":
                    return self._parse_shadow(os.path.join(root, fname))
        return {}

    def _find_private_keys(self, firmware_dir: str) -> list[str]:
        found = []
        for root, _dirs, files in os.walk(firmware_dir):
            for fname in files:
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, firmware_dir)
                _, ext = os.path.splitext(fname)
                if ext.lower() in (".pem", ".key", ".p12", ".pfx"):
                    found.append(rel)
                    continue
                if _PRIVATE_KEY_NAMES.search(fname):
                    try:
                        with open(full, "rb") as fh:
                            header = fh.read(512)
                        if b"PRIVATE KEY" in header or b"CERTIFICATE" in header:
                            found.append(rel)
                    except Exception:
                        pass
        return found

    def _scan_hardcoded_credentials(self, firmware_dir: str) -> dict[str, list[str]]:
        results: dict[str, list[str]] = {}
        for root, _dirs, files in os.walk(firmware_dir):
            for fname in files:
                _, ext = os.path.splitext(fname)
                if ext.lower() in _SKIP_EXTENSIONS:
                    continue
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, firmware_dir)
                try:
                    with open(full, "r", errors="ignore") as fh:
                        content = fh.read(65536)
                    matches = []
                    for m in _CREDENTIAL_PATTERNS.finditer(content):
                        value = m.group("value").strip("\"'")
                        if len(value) >= 4 and value.lower() not in (
                            "true",
                            "false",
                            "none",
                            "null",
                            "yes",
                            "no",
                            "changeme",
                            "placeholder",
                            "example",
                            "todo",
                        ):
                            matches.append(m.group(0)[:80])
                    if matches:
                        results[rel] = matches
                except Exception:
                    pass
        return results

    @staticmethod
    def _parse_shadow(path: str) -> dict[str, dict]:
        entries: dict[str, dict] = {}
        try:
            with open(path, "r", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(":")
                    if len(parts) < 2:
                        continue
                    entries[parts[0]] = {
                        "hash": parts[1],
                        "last_changed": parts[2] if len(parts) > 2 else "",
                    }
        except Exception:
            pass
        return entries

    @staticmethod
    def _assess_hash(hash_str: str) -> dict:
        if not hash_str:
            return {
                "algorithm": "Empty password (no authentication)",
                "severity": "CRITICAL",
            }
        if hash_str in ("!", "!!", "*"):
            return {"algorithm": "Locked/disabled", "severity": "INFO"}
        if hash_str == "x":
            return {
                "algorithm": "Shadow password (see /etc/shadow)",
                "severity": "INFO",
            }
        for prefix, (algo, sev) in HASH_ALGORITHMS.items():
            if hash_str.startswith(prefix):
                return {"algorithm": algo, "severity": sev}
        if len(hash_str) == 13:
            return {"algorithm": "DES crypt (deprecated)", "severity": "CRITICAL"}
        return {
            "algorithm": f"Unknown format ({hash_str[:8]}...)",
            "severity": "MEDIUM",
        }
