"""
MTS 2.4.5 — Firmware Image Encryption / Hardcoded Key Extraction

Test ID: 2.4.5
MTS Reference: CLS SP-151-5 §2.4.5
Description:
    Verify that the firmware image (or update package) is encrypted. Uses
    Shannon entropy analysis on the raw binary: high entropy (≥ 7.0 bits/byte)
    indicates encryption or strong compression. Also scans for unencrypted
    filesystem signatures (squashfs, cramfs, jffs2, ext2/3/4, gzip, etc.)
    that would reveal plaintext sections, and detects known firmware container
    formats (uImage, TRX, Chk, SHRS).

    When the firmware is found to be encrypted, KeyExtractionChecker
    additionally attempts to locate hardcoded decryption keys, certificates,
    or credentials embedded in the firmware binary or extracted filesystem
    (automated extraction is a stub — manual analysis required).

Dependencies: None. Requires a raw (pre-extraction) firmware binary.
    Optionally produced by mts_2_3_1_firmware_retrieval.FirmwareRetrievalChecker.run_2_3_1.
"""

import os
import math
import logging
from datetime import datetime
from typing import Iterator

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

FS_SIGNATURES: list[tuple[bytes, int, str]] = [
    (b"sqsh", 0, "SquashFS (little-endian)"),
    (b"hsqs", 0, "SquashFS (big-endian)"),
    (b"qshs", 0, "SquashFS (v3 LE)"),
    (b"shsq", 0, "SquashFS (v3 BE)"),
    (b"\x45\x3d\xcd\x28", 0, "CramFS (little-endian)"),
    (b"\x28\xcd\x3d\x45", 0, "CramFS (big-endian)"),
    (b"\x19\x85", 0, "JFFS2"),
    (b"\x85\x19", 0, "JFFS2 (big-endian)"),
    (b"\x55\xaa", 510, "MBR / DOS partition table"),
    (b"\x53\xef", 1080, "ext2/3/4 filesystem"),
    (b"YAFFS", 0, "YAFFS2"),
    (b"\xeb\x3c\x90", 0, "FAT boot sector"),
    (b"PK\x03\x04", 0, "ZIP archive"),
    (b"\x1f\x8b", 0, "gzip stream"),
    (b"BZh", 0, "bzip2 stream"),
    (b"\xfd\x37\x7a\x58\x5a\x00", 0, "XZ stream"),
    (b"\x04\x22\x4d\x18", 0, "LZ4 frame"),
    (b"\x28\xb5\x2f\xfd", 0, "Zstandard frame"),
    (b"ustar", 257, "POSIX tar archive"),
    (b"\xc7\x71", 0, "cpio (little-endian)"),
    (b"070701", 0, "cpio (newc)"),
    (b"070702", 0, "cpio (newc CRC)"),
]

CONTAINER_MAGIC: list[tuple[bytes, str]] = [
    (b"\x27\x05\x19\x56", "uImage (U-Boot)"),
    (b"HDR0", "TRX firmware header"),
    (b"\x2a\x23\x24\x5e", "Chk firmware (Netgear)"),
    (b"SHRS", "SHRS firmware container"),
    (b"W54S", "WRGG firmware (D-Link)"),
    (b"\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00", "SEAMA firmware (Engenius/D-Link)"),
]

ENTROPY_ENCRYPTED_MIN = 7.0
ENTROPY_SUSPECT_MIN = 6.0
ENTROPY_PLAINTEXT_MAX = 6.0
BLOCK_SIZE = 65536


class FirmwareEncryptionChecker:
    """
    MTS 2.4.5 — Verify firmware image encryption via entropy analysis.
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

        container = self._detect_container(firmware_path)
        if container:
            evidence.append(f"Firmware container format detected: {container}")
        else:
            evidence.append("No recognised firmware container header found")

        plaintext_sigs = self._scan_signatures(firmware_path, file_size)
        if plaintext_sigs:
            for sig, offset in plaintext_sigs:
                issues.append(
                    f"Plaintext filesystem/archive signature found at offset 0x{offset:08x}: "
                    f"{sig} — firmware payload may not be encrypted"
                )
        else:
            evidence.append("No plaintext filesystem signatures found in firmware blob ✓")

        entropy_results = list(self._block_entropy(firmware_path))
        if not entropy_results:
            return self._manual_result("Could not read firmware file for entropy analysis")

        overall_entropy = sum(e for _, e in entropy_results) / len(entropy_results)
        low_entropy_blocks = [(off, ent) for off, ent in entropy_results if ent < ENTROPY_PLAINTEXT_MAX]
        suspect_blocks = [
            (off, ent) for off, ent in entropy_results
            if ENTROPY_PLAINTEXT_MAX <= ent < ENTROPY_ENCRYPTED_MIN
        ]

        evidence.append(f"Overall mean entropy: {overall_entropy:.3f} bits/byte")
        evidence.append(f"Total blocks analysed: {len(entropy_results)}")

        if overall_entropy >= ENTROPY_ENCRYPTED_MIN:
            evidence.append(
                f"High entropy ({overall_entropy:.3f} ≥ {ENTROPY_ENCRYPTED_MIN}) — "
                "firmware image is likely encrypted or strongly compressed ✓"
            )
        elif overall_entropy >= ENTROPY_SUSPECT_MIN:
            issues.append(
                f"Moderate entropy ({overall_entropy:.3f}) — firmware may be compressed "
                "but not encrypted; verify with binwalk -e"
            )
        else:
            issues.append(
                f"Low overall entropy ({overall_entropy:.3f} < {ENTROPY_PLAINTEXT_MAX}) — "
                "firmware image does not appear to be encrypted"
            )

        if low_entropy_blocks:
            offsets_str = ", ".join(f"0x{off:08x}" for off, _ in low_entropy_blocks[:5])
            issues.append(
                f"{len(low_entropy_blocks)} low-entropy block(s) detected "
                f"(at offsets: {offsets_str}{'...' if len(low_entropy_blocks) > 5 else ''}) — "
                "plaintext regions present in firmware"
            )
        elif suspect_blocks:
            evidence.append(
                f"{len(suspect_blocks)} moderate-entropy block(s) — may be compressed headers"
            )

        step(
            f"Entropy analysis — {os.path.basename(firmware_path)}",
            f"Mean entropy: {overall_entropy:.4f} bits/byte | Low-entropy blocks: {len(low_entropy_blocks)} | Suspect: {len(suspect_blocks)}",
            (
                "PASS"
                if overall_entropy >= ENTROPY_ENCRYPTED_MIN
                else f"FAIL — entropy {overall_entropy:.3f} below threshold"
            ),
        )

        is_encrypted = overall_entropy >= ENTROPY_ENCRYPTED_MIN and not plaintext_sigs
        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.4.5",
            "title": "Firmware Image Encryption",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "is_encrypted": is_encrypted,
            "entropy_summary": {
                "mean_entropy": round(overall_entropy, 4),
                "low_entropy_blocks": len(low_entropy_blocks),
                "suspect_blocks": len(suspect_blocks),
                "total_blocks": len(entropy_results),
                "file_size_bytes": file_size,
            },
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
    def _block_entropy(firmware_path: str) -> Iterator[tuple[int, float]]:
        try:
            with open(firmware_path, "rb") as fh:
                offset = 0
                while True:
                    block = fh.read(BLOCK_SIZE)
                    if not block or len(block) < 16:
                        break
                    counts = [0] * 256
                    for byte in block:
                        counts[byte] += 1
                    length = len(block)
                    entropy = 0.0
                    for c in counts:
                        if c > 0:
                            p = c / length
                            entropy -= p * math.log2(p)
                    yield offset, entropy
                    offset += length
        except Exception as exc:
            logger.warning("Entropy analysis failed: %s", exc)

    @staticmethod
    def _scan_signatures(firmware_path: str, file_size: int) -> list[tuple[str, int]]:
        found = []
        try:
            with open(firmware_path, "rb") as fh:
                data = fh.read()
        except Exception as exc:
            logger.warning("Could not read firmware for signature scan: %s", exc)
            return []

        for magic, magic_offset, label in FS_SIGNATURES:
            search_start = 0
            while True:
                pos = data.find(magic, search_start)
                if pos == -1:
                    break
                if magic_offset == 0 or pos >= magic_offset:
                    actual_offset = pos - magic_offset if magic_offset else pos
                    found.append((label, actual_offset))
                break

        return found

    @staticmethod
    def _detect_container(firmware_path: str) -> str | None:
        try:
            with open(firmware_path, "rb") as fh:
                header = fh.read(512)
        except Exception:
            return None

        for magic, label in CONTAINER_MAGIC:
            if header.startswith(magic):
                return label

        return None

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.4.5",
            "title": "Firmware Image Encryption",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "is_encrypted": None,
            "entropy_summary": {},
            "remediation": [
                "Download firmware binary from vendor site or extract via UART/JTAG",
                "Provide the raw firmware_path (e.g. /tmp/firmware.bin) to this check",
                "Use binwalk to identify unencrypted sections: binwalk -E firmware.bin",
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
                "Use binwalk --dd='.*' to extract embedded certificates and keys",
                "Search extracted filesystem: grep -r 'BEGIN PRIVATE KEY' <firmware_dir>",
                "Scan for AES key candidates using entropy-based key detection tools",
                "Remove any hardcoded keys; use secure key storage (TPM, secure element)",
            ],
            "reference": "CCC SP-151-5 §2.4.5",
            "checked_at": datetime.now().isoformat(),
        }
