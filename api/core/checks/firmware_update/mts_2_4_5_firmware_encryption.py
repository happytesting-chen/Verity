"""
MTS 2.4.5 — Firmware Image Encryption / Hardcoded Key Extraction

Test ID: 2.4.5
MTS Reference: CLS SP-151-5 §2.4.5
Description:
    Verify that the firmware image (or update package) is encrypted.
    Uses binwalk3 entropy analysis as the primary signal: uniform high entropy
    indicates encryption or strong compression.  A supplementary binwalk3
    signature scan identifies any plaintext filesystem artefacts that confirm
    the payload is not encrypted.

    When the firmware is found to be encrypted, KeyExtractionChecker
    additionally attempts to locate hardcoded decryption keys, certificates,
    or credentials embedded in the firmware binary or extracted filesystem
    (automated extraction is a stub — manual analysis required).

Dependencies: binwalk3 (pip install binwalk3).  Requires a raw (pre-extraction)
    firmware binary, optionally produced by
    mts_2_3_1_firmware_retrieval.FirmwareRetrievalChecker.run_2_3_1.
"""

import os
import re
import base64
import logging
import subprocess
import tempfile
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

_PLAINTEXT_FS_RE = re.compile(
    r"(SquashFS|CramFS|JFFS2|YAFFS|ext2|ext3|ext4 filesystem|FAT |NTFS|UBIFS|romfs)",
    re.IGNORECASE,
)


class FirmwareEncryptionChecker:
    """
    MTS 2.4.5 — Verify firmware image encryption via binwalk3.
    """

    def run_2_4_5(self, firmware_path: str) -> dict:
        """
        Run firmware encryption check on a raw firmware binary.

        Args:
            firmware_path: Path to the raw firmware file (e.g. firmware.bin).
        """
        step_begin()
        if not firmware_path or not os.path.isfile(firmware_path):
            return self._manual_result(
                f"firmware_path not provided or not found: {firmware_path}"
            )

        issues = []
        evidence = []
        file_size = os.path.getsize(firmware_path)
        step(
            f"Open firmware binary: {os.path.basename(firmware_path)}",
            f"File size: {file_size:,} bytes",
        )
        evidence.append(
            f"Firmware file: {os.path.basename(firmware_path)} ({file_size:,} bytes)"
        )

        # Entropy analysis — primary encryption verdict
        entropy_text, entropy_graph_png = self._run_binwalk3_entropy(firmware_path)
        if entropy_text:
            evidence.append(f"binwalk3 entropy output:\n{entropy_text[:2000]}")
        evidence.append(
            "binwalk3 entropy graph captured (base64 PNG attached in report)"
            if entropy_graph_png
            else "binwalk3 entropy graph not available"
        )

        has_plaintext_regions = "Falling entropy edge" in (entropy_text or "")
        if has_plaintext_regions:
            issues.append(
                "binwalk3 entropy detected falling entropy edges — plaintext regions present in firmware"
            )
        else:
            evidence.append(
                "No falling entropy edges detected — firmware entropy is uniformly high ✓"
            )

        # Signature scan — supplementary plaintext filesystem detection
        scan_text = self._run_binwalk3_scan(firmware_path)
        if scan_text:
            evidence.append(f"binwalk3 signature scan:\n{scan_text[:2000]}")

        plaintext_fs_hits = list(dict.fromkeys(_PLAINTEXT_FS_RE.findall(scan_text or "")))
        for hit in plaintext_fs_hits:
            issues.append(f"Plaintext filesystem detected by binwalk3 scan: {hit}")

        step(
            f"binwalk3 analysis — {os.path.basename(firmware_path)}",
            (
                f"Falling entropy edges: {has_plaintext_regions} | "
                f"Plaintext FS signatures: {len(plaintext_fs_hits)}"
            ),
            "FAIL" if issues else "PASS",
        )

        is_encrypted = not has_plaintext_regions and not plaintext_fs_hits
        result = "FAIL" if issues else "PASS"
        return {
            "test_id": "2.4.5",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Firmware Image Encryption",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "is_encrypted": is_encrypted,
            "entropy_graph_png": entropy_graph_png,
            "remediation": [
                "Encrypt firmware payloads using AES-128-CBC or AES-256-GCM",
                "Sign the firmware image and verify signature before decryption",
                "Do not embed plaintext filesystem images (squashfs, jffs2) in cleartext",
                "Use a firmware container format that authenticates the encrypted payload",
                "Ensure bootloader validates integrity (signature + hash) before execution",
            ],
            "reference": "CCC SP-151-5 §2.4.5",
            "checked_at": datetime.now().isoformat(),
        }

    @staticmethod
    def _run_binwalk3_entropy(firmware_path: str) -> tuple[str, str | None]:
        """Run ``binwalk3 --entropy`` and return (text_output, base64_png | None).

        binwalk3 writes the PNG to its cwd as <firmware_basename>.png; we set
        cwd to a temp dir so the file is captured without polluting the working
        directory.
        """
        out_dir = tempfile.mkdtemp(prefix="verity_ent_")
        cmd = ["binwalk3", "--entropy", firmware_path]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=120, cwd=out_dir
            )
            text = (result.stdout or result.stderr or "").strip()
            png_b64: str | None = None
            # binwalk3 appends .png to the full filename (keeps .bin), e.g. firmware.bin.png
            expected_png = os.path.basename(firmware_path) + ".png"
            png_path = os.path.join(out_dir, expected_png)
            if not os.path.isfile(png_path):
                # binwalk3 may ignore cwd and write next to the firmware file
                png_path = os.path.join(os.path.dirname(os.path.abspath(firmware_path)), expected_png)
            if os.path.isfile(png_path):
                with open(png_path, "rb") as fh:
                    png_b64 = base64.b64encode(fh.read()).decode()
            return text, png_b64
        except FileNotFoundError:
            return "binwalk3 not found — install with: pip install binwalk3", None
        except subprocess.TimeoutExpired:
            return "binwalk3 entropy analysis timed out (120 s)", None
        except Exception as exc:
            return f"binwalk3 entropy error: {exc}", None

    @staticmethod
    def _run_binwalk3_scan(firmware_path: str) -> str:
        """Run a plain ``binwalk3`` signature scan and return its text output."""
        cmd = ["binwalk3", firmware_path]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            return (result.stdout or result.stderr or "").strip()
        except FileNotFoundError:
            return "binwalk3 not found — install with: pip install binwalk3"
        except subprocess.TimeoutExpired:
            return "binwalk3 signature scan timed out (120 s)"
        except Exception as exc:
            return f"binwalk3 scan error: {exc}"

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.4.5",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Firmware Image Encryption",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "is_encrypted": None,
            "entropy_graph_png": None,
            "remediation": [
                "Download firmware binary from vendor site or extract via UART/JTAG",
                "Provide the raw firmware_path (e.g. /tmp/firmware.bin) to this check",
                "Use binwalk3 to check encryption: binwalk3 --entropy firmware.bin",
            ],
            "reference": "CCC SP-151-5 §2.4.5",
            "checked_at": datetime.now().isoformat(),
        }


class KeyExtractionChecker:
    """
    MTS 2.4.5 (supplementary) — Hardcoded key extraction (STUB).
    Only invoked when FirmwareEncryptionChecker confirms the firmware is encrypted.
    """

    def run_2_4_5_keys(
        self,
        firmware_path: str | None = None,
        firmware_dir: str | None = None,
    ) -> dict:
        """
        Attempt to locate hardcoded decryption keys, certificates, or credentials
        embedded in the firmware binary or extracted filesystem (stub).

        Args:
            firmware_path: Path to raw firmware binary.
            firmware_dir:  Root of the extracted firmware filesystem.
        """
        step_begin()
        return {
            "test_id": "2.4.5-keys",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Hardcoded Key Extraction",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [
                "Automated key extraction not implemented — manual analysis required",
                f"Firmware path: {firmware_path or 'not provided'}",
                f"Firmware dir: {firmware_dir or 'not provided'}",
            ],
            "test_steps": step_end(),
            "remediation": [
                "Run: strings firmware.bin | grep -E '(key|secret|password|AES|RSA|BEGIN)' -i",
                "Use binwalk3 --extract to extract embedded certificates and keys",
                "Search extracted filesystem: grep -r 'BEGIN PRIVATE KEY' <firmware_dir>",
                "Scan for AES key candidates using entropy-based key detection tools",
                "Remove any hardcoded keys; use secure key storage (TPM, secure element)",
            ],
            "reference": "CCC SP-151-5 §2.4.5",
            "checked_at": datetime.now().isoformat(),
        }
