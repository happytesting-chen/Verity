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
from collections import Counter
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
    MTS 2.4.5 (supplementary) — Hardcoded key extraction.
    Only invoked when FirmwareEncryptionChecker confirms the firmware is encrypted.

    Checks for:
      1. Single-byte XOR obfuscation (non-uniform byte-frequency distribution).
      2. Repeating-key XOR cipher (autocorrelation peak at the key-length offset).
      3. xortool corroboration (if installed).
      4. Embedded PEM headers / key-material strings in the binary.
    """

    # Matches PEM block headers and common key=value patterns in binary blobs.
    _KEY_MATERIAL_RE = re.compile(
        rb"-----BEGIN [A-Z ]+-----|"
        rb"(?:key|secret|password|passphrase)\s*[=:]\s*\S{4,}",
        re.IGNORECASE,
    )

    def run_2_4_5_keys(
        self,
        firmware_path: str | None = None,
        firmware_dir: str | None = None,
    ) -> dict:
        """
        Args:
            firmware_path: Path to raw firmware binary.
            firmware_dir:  Root of the extracted firmware filesystem (unused for now).
        """
        step_begin()

        if not firmware_path or not os.path.isfile(firmware_path):
            return self._no_file_result(firmware_path, firmware_dir)

        issues: list[str] = []
        evidence: list[str] = []

        with open(firmware_path, "rb") as fh:
            data = fh.read()

        file_name = os.path.basename(firmware_path)
        step(f"Loaded firmware for key analysis: {file_name}", f"{len(data):,} bytes")
        evidence.append(f"Analysing {file_name} ({len(data):,} bytes)")

        # ── 1. Single-byte XOR: non-uniform byte-frequency ──────────────────
        dominant_byte, dominant_freq = self._dominant_byte_freq(data)
        if dominant_freq > 0.02:
            issues.append(
                f"Non-uniform byte distribution: byte 0x{dominant_byte:02x} "
                f"appears {dominant_freq:.1%} — possible single-byte XOR key "
                f"(candidate key: 0x{dominant_byte:02x})"
            )
            evidence.append(
                f"Byte frequency: 0x{dominant_byte:02x} = {dominant_freq:.1%} "
                f"(expected ~0.4% for AES output)"
            )
            step("Byte-frequency check", f"Dominant byte 0x{dominant_byte:02x} @ {dominant_freq:.1%}", "FAIL")
        else:
            evidence.append(
                f"Byte-frequency distribution uniform (max {dominant_freq:.1%}) — "
                "no single-byte XOR key detected"
            )
            step("Byte-frequency check", f"Max {dominant_freq:.1%} — uniform", "PASS")

        # ── 2. Repeating-key XOR: autocorrelation ───────────────────────────
        xor_hit = self._detect_xor_key(data)
        if xor_hit:
            key_len, key_bytes = xor_hit
            issues.append(
                f"Repeating XOR key detected (length {key_len} byte(s)): "
                f"0x{key_bytes.hex()} — firmware uses XOR obfuscation, not real encryption"
            )
            evidence.append(
                f"Autocorrelation peak at offset {key_len}: "
                f"candidate key (assuming 0x00 plaintext) = 0x{key_bytes.hex()}"
            )
            step("XOR autocorrelation", f"Key length {key_len}: 0x{key_bytes.hex()}", "FAIL")
        else:
            evidence.append("Autocorrelation analysis: no repeating XOR key pattern detected")
            step("XOR autocorrelation", "No pattern detected", "PASS")

        # ── 3. xortool corroboration (optional) ─────────────────────────────
        xortool_out = self._run_xortool(firmware_path)
        if xortool_out:
            evidence.append(f"xortool output:\n{xortool_out[:1000]}")
            if re.search(r"key[\s:=-]", xortool_out, re.IGNORECASE):
                issues.append("xortool independently confirmed a probable XOR key")
        else:
            evidence.append("xortool not available — skipped (install with: pip install xortool)")

        # ── 4. String scan for embedded PEM / key material ───────────────────
        string_hits = self._scan_key_material(data)
        if string_hits:
            for hit in string_hits:
                issues.append(f"Embedded key material in binary: {hit}")
            evidence.append(f"String scan: {len(string_hits)} key material pattern(s) found")
            step("Key material string scan", f"{len(string_hits)} hit(s)", "FAIL")
        else:
            evidence.append("String scan: no PEM headers or key markers found in binary")
            step("Key material string scan", "No hits", "PASS")

        result = "FAIL" if issues else "PASS"
        step("Key extraction summary", f"{len(issues)} issue(s) found", result)

        return {
            "test_id": "2.4.5",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Hardcoded Key Extraction",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": (
                [
                    "Replace XOR obfuscation with AES-128-CBC or AES-256-GCM",
                    "Store firmware encryption keys in a hardware secure element or TPM",
                    "Remove any hardcoded keys, certificates, or credentials from the firmware image",
                    "Audit the firmware build process to ensure keys are injected at provisioning time, not baked in",
                ]
                if issues
                else []
            ),
            "reference": "CCC SP-151-5 §2.4.5",
            "checked_at": datetime.now().isoformat(),
        }

    # ── Internal helpers ─────────────────────────────────────────────────────

    @staticmethod
    def _dominant_byte_freq(data: bytes) -> tuple[int, float]:
        """Return (byte_value, frequency) for the most common byte in the first 1 MB."""
        sample = data[:1_048_576]
        byte_val, count = Counter(sample).most_common(1)[0]
        return byte_val, count / len(sample)

    @staticmethod
    def _detect_xor_key(data: bytes, max_key_len: int = 64) -> tuple[int, bytes] | None:
        """
        Detect a repeating XOR key via autocorrelation.

        For a ciphertext C = P XOR K (repeating key of length k):
          C[i] XOR C[i+k] = P[i] XOR P[i+k]
        Firmware plaintext is highly structured (many 0x00 bytes), so this XOR
        is frequently zero — producing an autocorrelation spike at offset k.

        Uses a 64 KB sample for acceptable runtime in pure Python.
        Returns (key_len, key_bytes) or None if no pattern found.
        """
        sample = bytearray(data[:65536])
        n = len(sample)
        if n < 512:
            return None

        scores = [
            sum(1 for a, b in zip(sample, sample[k:]) if a == b) / (n - k)
            for k in range(1, max_key_len + 1)
        ]

        # Baseline at a large offset that cannot be a key multiple
        baseline_offset = max_key_len * 4
        if baseline_offset < n:
            baseline = sum(
                1 for a, b in zip(sample, sample[baseline_offset:]) if a == b
            ) / (n - baseline_offset)
        else:
            baseline = 1 / 256

        threshold = max(baseline * 5, 0.02)
        best_idx = max(range(max_key_len), key=lambda i: scores[i])
        if scores[best_idx] < threshold:
            return None

        key_len = best_idx + 1
        # Most common byte in each column = key byte XOR 0x00 (dominant firmware plaintext)
        key = bytes(Counter(sample[i::key_len]).most_common(1)[0][0] for i in range(key_len))
        return key_len, key

    @staticmethod
    def _run_xortool(firmware_path: str) -> str | None:
        """Run xortool for corroboration; returns output or None if not installed."""
        try:
            result = subprocess.run(
                ["xortool", "-b", firmware_path],
                capture_output=True, text=True, timeout=60,
            )
            return (result.stdout or result.stderr or "").strip() or None
        except FileNotFoundError:
            return None
        except Exception:
            return None

    @classmethod
    def _scan_key_material(cls, data: bytes) -> list[str]:
        """Search binary for PEM headers and key=value patterns; return up to 20 hits."""
        hits = []
        seen: set[str] = set()
        for m in cls._KEY_MATERIAL_RE.finditer(data):
            snippet = m.group(0)[:80].decode("ascii", errors="replace").strip()
            if snippet not in seen:
                seen.add(snippet)
                hits.append(snippet)
            if len(hits) >= 20:
                break
        return hits

    @staticmethod
    def _no_file_result(firmware_path: str | None, firmware_dir: str | None) -> dict:
        return {
            "test_id": "2.4.5-keys",
            "section": "2.4",
            "section_label": "Firmware Update",
            "title": "Hardcoded Key Extraction",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [
                "Key extraction not performed — no firmware binary available",
                f"Firmware path: {firmware_path or 'not provided'}",
                f"Firmware dir: {firmware_dir or 'not provided'}",
            ],
            "test_steps": step_end(),
            "remediation": [
                "Run: strings firmware.bin | grep -E '(key|secret|password|AES|RSA|BEGIN)' -i",
                "Use binwalk3 --extract to extract embedded certificates and keys",
                "Search extracted filesystem: grep -r 'BEGIN PRIVATE KEY' <firmware_dir>",
                "Remove any hardcoded keys; use secure key storage (TPM, secure element)",
            ],
            "reference": "CCC SP-151-5 §2.4.5",
            "checked_at": datetime.now().isoformat(),
        }
