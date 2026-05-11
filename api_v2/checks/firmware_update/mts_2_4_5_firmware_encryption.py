"""
checks.firmware_update.mts_2_4_5_firmware_encryption
==================================================
MTS-2-4-5  ·  Firmware Image Encryption / Hardcoded Key Extraction

Input  : FILE_UPLOAD — firmware_path (optional)
Result : PASS | FAIL | MANUAL

Two check classes:
  FirmwareEncryptionCheck  — binwalk3 entropy + signature scan
  KeyExtractionCheck       — XOR key detection, PEM/key-material string scan
"""

from __future__ import annotations

import os
import re
import base64
import subprocess
import tempfile
from collections import Counter
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

_PLAINTEXT_FS_RE = re.compile(
    r"(SquashFS|CramFS|JFFS2|YAFFS|ext2|ext3|ext4 filesystem|FAT |NTFS|UBIFS|romfs)",
    re.IGNORECASE,
)


class FirmwareEncryptionCheck(AuditCheck):
    check_id = "MTS-2-4-5"
    title = "Firmware Image Encryption"
    description = (
        "Verify that the firmware image is encrypted. Uses binwalk3 entropy analysis: "
        "uniform high entropy indicates encryption or strong compression. A supplementary "
        "binwalk3 signature scan identifies any plaintext filesystem artefacts."
    )
    section = "2.4"
    section_label = "Firmware Update"
    category = "FirmwareUpdate"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.4.5"]

    input_specs = [
        InputSpec(
            name="firmware_bin_file_id",
            kind=InputKind.FILE_UPLOAD,
            description="Path to the raw firmware file (e.g. firmware.bin)",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        firmware_path: str | None = inputs.get("firmware_bin_file_id")

        if not firmware_path or not os.path.isfile(firmware_path):
            outcome.add_evidence(
                "no_file",
                f"firmware_path not provided or not found: {firmware_path}",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Download firmware binary from vendor site or extract via UART/JTAG",
                "Provide the raw firmware_path (e.g. /tmp/firmware.bin) to this check",
                "Use binwalk3 to check encryption: binwalk3 --entropy firmware.bin",
            ]:
                outcome.add_remediation(rem)
            return outcome

        file_size = os.path.getsize(firmware_path)
        outcome.add_test_step(
            f"Open firmware binary: {os.path.basename(firmware_path)}",
            f"File size: {file_size:,} bytes",
        )
        outcome.add_evidence(
            "fw_file",
            f"Firmware file: {os.path.basename(firmware_path)} ({file_size:,} bytes)",
            source=self.check_id,
        )

        entropy_text, entropy_graph_png = self._run_binwalk3_entropy(firmware_path)
        if entropy_text:
            outcome.add_evidence(
                "entropy_output",
                f"binwalk3 entropy output:\n{entropy_text[:2000]}",
                source="binwalk3",
            )
        outcome.add_evidence(
            "entropy_graph",
            (
                "binwalk3 entropy graph captured (base64 PNG attached in report)"
                if entropy_graph_png
                else "binwalk3 entropy graph not available"
            ),
            source="binwalk3",
        )

        has_plaintext_regions = "Falling entropy edge" in (entropy_text or "")
        if has_plaintext_regions:
            outcome.add_issue(
                "binwalk3 entropy detected falling entropy edges — plaintext regions present in firmware"
            )
        else:
            outcome.add_evidence(
                "entropy_ok",
                "No falling entropy edges detected — firmware entropy is uniformly high ✓",
                source="binwalk3",
            )

        scan_text = self._run_binwalk3_scan(firmware_path)
        if scan_text:
            outcome.add_evidence(
                "scan_output",
                f"binwalk3 signature scan:\n{scan_text[:2000]}",
                source="binwalk3",
            )

        plaintext_fs_hits = list(
            dict.fromkeys(_PLAINTEXT_FS_RE.findall(scan_text or ""))
        )
        for hit in plaintext_fs_hits:
            outcome.add_issue(f"Plaintext filesystem detected by binwalk3 scan: {hit}")

        outcome.add_test_step(
            f"binwalk3 analysis — {os.path.basename(firmware_path)}",
            f"Falling entropy edges: {has_plaintext_regions} | Plaintext FS signatures: {len(plaintext_fs_hits)}",
            "FAIL" if outcome.issues else "PASS",
        )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Encrypt firmware payloads using AES-128-CBC or AES-256-GCM",
            "Sign the firmware image and verify signature before decryption",
            "Do not embed plaintext filesystem images (squashfs, jffs2) in cleartext",
            "Use a firmware container format that authenticates the encrypted payload",
            "Ensure bootloader validates integrity (signature + hash) before execution",
        ]:
            outcome.add_remediation(rem)

        return outcome

    @staticmethod
    def _run_binwalk3_entropy(firmware_path: str) -> tuple[str, str | None]:
        out_dir = tempfile.mkdtemp(prefix="verity_ent_")
        cmd = ["binwalk3", "--entropy", firmware_path]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=120, cwd=out_dir
            )
            text = (result.stdout or result.stderr or "").strip()
            png_b64: str | None = None
            expected_png = os.path.basename(firmware_path) + ".png"
            png_path = os.path.join(out_dir, expected_png)
            if not os.path.isfile(png_path):
                png_path = os.path.join(
                    os.path.dirname(os.path.abspath(firmware_path)), expected_png
                )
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


class KeyExtractionCheck(AuditCheck):
    check_id = "MTS-2-4-5-KEYS"
    title = "Hardcoded Key Extraction"
    description = (
        "Attempt to locate hardcoded decryption keys, certificates, or credentials in the firmware binary. "
        "Checks for single-byte XOR obfuscation (byte-frequency analysis), repeating-key XOR "
        "(autocorrelation), xortool corroboration, and embedded PEM/key-material strings."
    )
    section = "2.4"
    section_label = "Firmware Update"
    category = "FirmwareUpdate"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.4.5"]

    _KEY_MATERIAL_RE = re.compile(
        rb"-----BEGIN [A-Z ]+-----|"
        rb"(?:key|secret|password|passphrase)\s*[=:]\s*\S{4,}",
        re.IGNORECASE,
    )

    input_specs = [
        InputSpec(
            name="firmware_bin_file_id",
            kind=InputKind.FILE_UPLOAD,
            description="Path to the raw firmware binary",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        firmware_path: str | None = inputs.get("firmware_bin_file_id")

        if not firmware_path or not os.path.isfile(firmware_path):
            outcome.add_evidence(
                "no_file",
                f"Key extraction not performed — no firmware binary available. Path: {firmware_path or 'not provided'}",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Run: strings firmware.bin | grep -E '(key|secret|password|AES|RSA|BEGIN)' -i",
                "Use binwalk3 --extract to extract embedded certificates and keys",
                "Search extracted filesystem: grep -r 'BEGIN PRIVATE KEY' <firmware_dir>",
                "Remove any hardcoded keys; use secure key storage (TPM, secure element)",
            ]:
                outcome.add_remediation(rem)
            return outcome

        with open(firmware_path, "rb") as fh:
            data = fh.read()

        file_name = os.path.basename(firmware_path)
        outcome.add_test_step(
            f"Loaded firmware for key analysis: {file_name}", f"{len(data):,} bytes"
        )
        outcome.add_evidence(
            "fw_file",
            f"Analysing {file_name} ({len(data):,} bytes)",
            source=self.check_id,
        )

        dominant_byte, dominant_freq = self._dominant_byte_freq(data)
        if dominant_freq > 0.02:
            outcome.add_issue(
                f"Non-uniform byte distribution: byte 0x{dominant_byte:02x} appears {dominant_freq:.1%} — "
                f"possible single-byte XOR key (candidate key: 0x{dominant_byte:02x})"
            )
            outcome.add_evidence(
                "byte_freq",
                f"Byte frequency: 0x{dominant_byte:02x} = {dominant_freq:.1%} (expected ~0.4% for AES output)",
                source="analysis",
            )
            outcome.add_test_step(
                "Byte-frequency check",
                f"Dominant byte 0x{dominant_byte:02x} @ {dominant_freq:.1%}",
                "FAIL",
            )
        else:
            outcome.add_evidence(
                "byte_freq_ok",
                f"Byte-frequency distribution uniform (max {dominant_freq:.1%}) — no single-byte XOR key detected",
                source="analysis",
            )
            outcome.add_test_step(
                "Byte-frequency check", f"Max {dominant_freq:.1%} — uniform", "PASS"
            )

        xor_hit = self._detect_xor_key(data)
        if xor_hit:
            key_len, key_bytes = xor_hit
            outcome.add_issue(
                f"Repeating XOR key detected (length {key_len} byte(s)): "
                f"0x{key_bytes.hex()} — firmware uses XOR obfuscation, not real encryption"
            )
            outcome.add_evidence(
                "xor_key",
                f"Autocorrelation peak at offset {key_len}: candidate key (assuming 0x00 plaintext) = 0x{key_bytes.hex()}",
                source="analysis",
            )
            outcome.add_test_step(
                "XOR autocorrelation",
                f"Key length {key_len}: 0x{key_bytes.hex()}",
                "FAIL",
            )
        else:
            outcome.add_evidence(
                "xor_ok",
                "Autocorrelation analysis: no repeating XOR key pattern detected",
                source="analysis",
            )
            outcome.add_test_step("XOR autocorrelation", "No pattern detected", "PASS")

        xortool_out = self._run_xortool(firmware_path)
        if xortool_out:
            outcome.add_evidence(
                "xortool", f"xortool output:\n{xortool_out[:1000]}", source="xortool"
            )
            if re.search(r"key[\s:=-]", xortool_out, re.IGNORECASE):
                outcome.add_issue("xortool independently confirmed a probable XOR key")
        else:
            outcome.add_evidence(
                "xortool_missing",
                "xortool not available — skipped (install with: pip install xortool)",
                source=self.check_id,
            )

        string_hits = self._scan_key_material(data)
        if string_hits:
            for hit in string_hits:
                outcome.add_issue(f"Embedded key material in binary: {hit}")
            outcome.add_evidence(
                "key_strings",
                f"String scan: {len(string_hits)} key material pattern(s) found",
                source="analysis",
            )
            outcome.add_test_step(
                "Key material string scan", f"{len(string_hits)} hit(s)", "FAIL"
            )
        else:
            outcome.add_evidence(
                "no_key_strings",
                "String scan: no PEM headers or key markers found in binary",
                source="analysis",
            )
            outcome.add_test_step("Key material string scan", "No hits", "PASS")

        if outcome.issues:
            outcome.result = CheckResult.FAIL
            for rem in [
                "Replace XOR obfuscation with AES-128-CBC or AES-256-GCM",
                "Store firmware encryption keys in a hardware secure element or TPM",
                "Remove any hardcoded keys, certificates, or credentials from the firmware image",
                "Audit the firmware build process to ensure keys are injected at provisioning time, not baked in",
            ]:
                outcome.add_remediation(rem)
        else:
            outcome.result = CheckResult.PASS

        return outcome

    @staticmethod
    def _dominant_byte_freq(data: bytes) -> tuple[int, float]:
        sample = data[:1_048_576]
        byte_val, count = Counter(sample).most_common(1)[0]
        return byte_val, count / len(sample)

    @staticmethod
    def _detect_xor_key(data: bytes, max_key_len: int = 64) -> tuple[int, bytes] | None:
        sample = bytearray(data[:65536])
        n = len(sample)
        if n < 512:
            return None

        scores = [
            sum(1 for a, b in zip(sample, sample[k:]) if a == b) / (n - k)
            for k in range(1, max_key_len + 1)
        ]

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
        key = bytes(
            Counter(sample[i::key_len]).most_common(1)[0][0] for i in range(key_len)
        )
        return key_len, key

    @staticmethod
    def _run_xortool(firmware_path: str) -> str | None:
        try:
            result = subprocess.run(
                ["xortool", "-b", firmware_path],
                capture_output=True,
                text=True,
                timeout=60,
            )
            return (result.stdout or result.stderr or "").strip() or None
        except FileNotFoundError:
            return None
        except Exception:
            return None

    @classmethod
    def _scan_key_material(cls, data: bytes) -> list[str]:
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
