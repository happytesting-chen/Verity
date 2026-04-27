"""
MTS 2.3.1 — Firmware Retrieval & Credential Scan

Test ID: 2.3.1
MTS Reference: CLS SP-151-5 §2.3.1
Description:
    Retrieve the firmware image from the device or the vendor's distribution
    channel for subsequent static analysis. Methods include: extracting via
    UART/JTAG, downloading from the vendor's update server, or pulling from
    the device's firmware upgrade admin page.

    When an extracted firmware directory is provided, also scans the filesystem
    for credentials of any kind: password hashes in /etc/shadow, hardcoded
    credentials in configuration files, and embedded private key material.

Dependencies: None. Produces a firmware binary path consumed by
    mts_2_4_5_firmware_encryption.FirmwareEncryptionChecker.run_2_4_5 and
    (after extraction) by mts_2_3_2_account_audit and mts_2_3_3_process_audit.
"""

import os
import re
import logging
import subprocess
import tempfile
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

HASH_ALGORITHMS = {
    "$1$":  ("MD5",                               "CRITICAL"),
    "$2$":  ("Blowfish/bcrypt",                   "INFO"),
    "$2a$": ("bcrypt",                            "INFO"),
    "$2b$": ("bcrypt",                            "INFO"),
    "$5$":  ("SHA-256",                           "MEDIUM"),
    "$6$":  ("SHA-512",                           "LOW"),
    "$y$":  ("yescrypt",                          "INFO"),
    "$7$":  ("scrypt",                            "INFO"),
    "!":    ("Locked/disabled",                   "INFO"),
    "*":    ("Locked/disabled",                   "INFO"),
    "x":    ("Shadow password",                   "INFO"),
    "":     ("Empty password — NO AUTH REQUIRED", "CRITICAL"),
}

_CREDENTIAL_PATTERNS = re.compile(
    r'(?i)(password|passwd|secret|api[_\-]?key|auth[_\-]?token|access[_\-]?token'
    r'|private[_\-]?key|credential)\s*[=:]\s*["\']?(?P<value>\S+)',
)

_SKIP_EXTENSIONS = {
    ".o", ".so", ".a", ".ko", ".elf", ".bin", ".img", ".gz", ".xz",
    ".bz2", ".lzma", ".zst", ".zip", ".tar", ".cpio", ".squashfs",
    ".jpg", ".jpeg", ".png", ".gif", ".ico", ".svg",
    ".ttf", ".otf", ".woff", ".woff2",
    ".pyc", ".pyo",
}

_PRIVATE_KEY_NAMES = re.compile(
    r'(?i)(id_rsa|id_dsa|id_ecdsa|id_ed25519|\.pem|\.key|\.p12|\.pfx|\.jks|private)'
)


class FirmwareRetrievalChecker:
    """
    MTS 2.3.1 — Firmware retrieval and credential scan.
    """

    def run_2_3_1(
        self,
        firmware_path: str | None = None,
        update_url: str | None = None,
        firmware_dir: str | None = None,
    ) -> dict:
        """
        Firmware retrieval check. Accepts a pre-downloaded firmware_path or
        an update_url to attempt download. When firmware_dir is provided,
        scans the extracted filesystem for credentials of any kind.

        Args:
            firmware_path: Path to a locally available firmware binary.
            update_url:    URL to the vendor's firmware update endpoint.
            firmware_dir:  Root of the extracted firmware filesystem for
                           credential scanning.
        """
        step_begin()
        evidence = []
        issues = []

        if firmware_path:
            evidence.append(f"Firmware binary provided at: {firmware_path}")
            if not firmware_dir:
                firmware_dir = self._extract_with_binwalk(firmware_path, evidence, issues)
        elif update_url:
            evidence.append(
                f"Firmware update URL provided: {update_url} — "
                "automated download not yet implemented; download manually"
            )
        else:
            evidence.append(
                "No firmware source provided — manual retrieval required. "
                "Options: UART/JTAG extraction, vendor download portal, "
                "or network capture during OTA update."
            )

        evidence.append(
            "Manual retrieval steps: (1) Connect to device via UART/JTAG. "
            "(2) Download firmware from vendor support page or update URL. "
            "(3) Pass the .bin file path to firmware_path for subsequent analysis."
        )

        if firmware_dir and os.path.isdir(firmware_dir):
            self._scan_credentials(firmware_dir, issues, evidence)
            result = "FAIL" if issues else "PASS"
        else:
            result = "MANUAL"

        for issue in issues:
            step("Credential finding", issue, "FAIL")

        return {
            "test_id": "2.3.1",
            "section": "2.3",
            "section_label": "Firmware Analysis",
            "title": "Firmware Retrieval and Credential Scan",
            "cls_provision": "5.1-3",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "firmware_path": firmware_path,
            "remediation": [
                "Use UART or JTAG to extract firmware from device flash memory",
                "Download firmware from vendor update server if publicly available",
                "Capture firmware update traffic with Wireshark during OTA update",
                "Remove all hardcoded credentials from firmware images",
                "Lock or disable accounts with empty or weak password hashes",
                "Store private keys outside the firmware image; provision at deployment",
            ],
            "reference": "CCC SP-151-5 §2.3.1",
            "checked_at": datetime.now().isoformat(),
        }

    def _extract_with_binwalk(
        self, firmware_path: str, evidence: list, issues: list
    ) -> str | None:
        out_dir = tempfile.mkdtemp(prefix="verity_fw_")
        cmd = ["binwalk3", "--extract", "--directory", out_dir, firmware_path]
        step("binwalk3 extract", f"Running: {' '.join(cmd)}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.stdout:
                evidence.append(f"binwalk3 output (truncated): {result.stdout[:2000]}")
            if result.returncode != 0:
                evidence.append(f"binwalk3 exited {result.returncode}: {result.stderr[:500]}")
            extracted = self._find_extracted_root(out_dir)
            if extracted:
                evidence.append(f"Extracted filesystem root: {extracted}")
            else:
                evidence.append("binwalk3 ran but found no recognisable filesystem")
            return extracted
        except FileNotFoundError:
            evidence.append("binwalk3 not found — install with: pip install binwalk3")
        except subprocess.TimeoutExpired:
            evidence.append("binwalk3 extraction timed out (300 s)")
        except Exception as exc:
            evidence.append(f"binwalk3 extraction error: {exc}")
        return None

    @staticmethod
    def _find_extracted_root(out_dir: str) -> str | None:
        """Return the shallowest directory under out_dir that looks like a
        filesystem root (contains etc/, bin/, usr/, or lib/)."""
        fs_markers = {"etc", "bin", "usr", "lib", "sbin", "var"}
        candidates = []
        for root, dirs, _files in os.walk(out_dir):
            if fs_markers.intersection(dirs):
                candidates.append(root)
        if candidates:
            return min(candidates, key=lambda p: p.count(os.sep))
        return out_dir if os.listdir(out_dir) else None

    def _scan_credentials(self, firmware_dir: str, issues: list, evidence: list) -> None:
        shadow_entries = self._find_and_parse_shadow(firmware_dir)
        step(f"Scan {firmware_dir}/etc/shadow", f"Found {len(shadow_entries)} shadow entries")

        for username, entry in shadow_entries.items():
            assessment = self._assess_hash(entry["hash"])
            if assessment["severity"] in ("CRITICAL", "HIGH"):
                issues.append(
                    f"Account '{username}' uses weak/absent password hash: "
                    f"{assessment['algorithm']} ({assessment['severity']})"
                )
            elif assessment["algorithm"]:
                evidence.append(
                    f"Account '{username}' hash algorithm: {assessment['algorithm']}"
                )

        if shadow_entries:
            evidence.append(f"Scanned /etc/shadow: {len(shadow_entries)} entries")

        key_files = self._find_private_keys(firmware_dir)
        for path in key_files:
            issues.append(f"Private key material found: {path}")
        if key_files:
            evidence.append(f"Private key files found: {len(key_files)}")

        hardcoded = self._scan_hardcoded_credentials(firmware_dir)
        for path, matches in hardcoded.items():
            for match in matches:
                issues.append(f"Possible hardcoded credential in {path}: {match}")
        if hardcoded:
            evidence.append(f"Files with possible hardcoded credentials: {len(hardcoded)}")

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
                            "true", "false", "none", "null", "yes", "no",
                            "changeme", "placeholder", "example", "todo",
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
        except Exception as exc:
            logger.warning("Failed to parse shadow %s: %s", path, exc)
        return entries

    @staticmethod
    def _assess_hash(hash_str: str) -> dict:
        if not hash_str:
            return {"algorithm": "Empty password (no authentication)", "severity": "CRITICAL"}
        if hash_str in ("!", "!!", "*"):
            return {"algorithm": "Locked/disabled", "severity": "INFO"}
        if hash_str == "x":
            return {"algorithm": "Shadow password (see /etc/shadow)", "severity": "INFO"}
        for prefix, (algo, sev) in HASH_ALGORITHMS.items():
            if hash_str.startswith(prefix):
                return {"algorithm": algo, "severity": sev}
        if len(hash_str) == 13:
            return {"algorithm": "DES crypt (deprecated)", "severity": "CRITICAL"}
        return {"algorithm": f"Unknown format ({hash_str[:8]}...)", "severity": "MEDIUM"}
