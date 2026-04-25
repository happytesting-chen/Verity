"""
tools.firmware_analyzer_tool
=============================================================
TOOL-FIRMWARE-001  ·  Static firmware string extractor and pattern scanner.

Feeds      : firmware checks via output keys ``fw_strings`` and ``fw_findings``
Prerequisites:
  - firmware_path_present   : context must supply a non-empty ``firmware_path``
                              value (a file ID registered in the FileRegistry)
  - firmware_file_registered : the file ID must resolve to a path on disk via
                               the FileRegistry
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from typing import Any, Generator

from core.base import AuditTool
from core.models import PrerequisiteSpec
from routers.upload import file_registry

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Pattern constants
# ---------------------------------------------------------------------------

_HARDCODED_SECRET_PATTERNS: list[tuple] = [
    (
        r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "PEM private key",
        "CRITICAL",
        "5.4-3",
    ),
    (r"-----BEGIN CERTIFICATE-----", "Embedded X.509 certificate", "HIGH", "5.4-3"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "CRITICAL", "5.4-3"),
    (
        r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}",
        "AWS Secret Key",
        "CRITICAL",
        "5.4-3",
    ),
    (
        r'(?i)(password|passwd|pwd)\s*[=:]\s*["\'][^"\']{4,}["\']',
        "Hard-coded password string",
        "CRITICAL",
        "5.4-3",
    ),
    (
        r'(?i)(secret|api_?key|token|auth_?key)\s*[=:]\s*["\'][^"\']{8,}["\']',
        "Hard-coded secret/token",
        "CRITICAL",
        "5.4-3",
    ),
    (
        r"(?i)ssh-rsa AAAA[A-Za-z0-9+/=]{100,}",
        "Embedded SSH public key (check for paired private)",
        "MEDIUM",
        "5.4-3",
    ),
    (
        r'(?i)(admin|root|supervisor)\s*[=:]\s*["\'][^"\']{1,20}["\']',
        "Potential default credential",
        "HIGH",
        "5.1-1",
    ),
    (
        r"\b(?:192\.168|10\.\d+|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b",
        "Hard-coded private IP address",
        "MEDIUM",
        "5.4-3",
    ),
]

_WEAK_CRYPTO_PATTERNS: list[tuple] = [
    (r"\bMD5\b", "MD5 (deprecated hash)", "HIGH"),
    (r"\bSHA1\b|\bSHA-1\b", "SHA-1 (deprecated hash)", "HIGH"),
    (r"\bDES\b(?!tination)", "DES (deprecated cipher)", "CRITICAL"),
    (r"\b3DES\b|\bTRIPLE.?DES\b", "3DES (deprecated cipher)", "HIGH"),
    (r"\bRC4\b", "RC4 (deprecated stream cipher)", "CRITICAL"),
    (r"\bSSLv[23]\b", "SSLv2/3 (deprecated protocol)", "CRITICAL"),
    (r"\bTLSv1\b(?!\.2|\.3)", "TLS 1.0/1.1 (deprecated)", "HIGH"),
    (r"\bECB\b", "ECB mode (insecure block cipher mode)", "HIGH"),
    (r"\bNULL.?CIPHER\b", "NULL cipher suite", "CRITICAL"),
]

# ---------------------------------------------------------------------------
# String extraction helpers
# ---------------------------------------------------------------------------

_TEXT_EXTS = {
    ".conf",
    ".cfg",
    ".sh",
    ".py",
    ".js",
    ".lua",
    ".json",
    ".xml",
    ".ini",
    ".env",
    ".txt",
    ".pem",
    ".crt",
    ".key",
    ".config",
    ".yaml",
    ".yml",
}
_BINARY_EXTS = {".bin", ".so", ".elf", "", ".ko", ".img"}


def _extract_strings_from_binary(path: str) -> list[str]:
    strings: list[str] = []
    try:
        cmd = ["strings", "-n", "6", path]
        logger.debug("[CMD] %s", " ".join(cmd))
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if result.returncode == 0:
            strings = [
                s.strip() for s in result.stdout.splitlines() if len(s.strip()) >= 6
            ]
            logger.info("strings command: %d strings from %s", len(strings), path)
            return strings[:50000]
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    try:
        with open(path, "rb") as f:
            data = f.read(50 * 1024 * 1024)
        current: list[str] = []
        for byte in data:
            if 32 <= byte < 127:
                current.append(chr(byte))
            else:
                if len(current) >= 6:
                    strings.append("".join(current))
                current = []
        if len(current) >= 6:
            strings.append("".join(current))
        logger.info("Python string extraction: %d strings from %s", len(strings), path)
    except Exception as exc:
        logger.warning("Failed to extract strings from %s: %s", path, exc)

    return strings[:50000]


def _extract_strings_from_dir(dirpath: str) -> list[str]:
    all_strings: list[str] = []
    count = 0
    for root, dirs, files in os.walk(dirpath):
        dirs[:] = [d for d in dirs if d not in {"proc", "sys", "dev"}]
        for fname in files:
            if count > 200:
                break
            fpath = os.path.join(root, fname)
            ext = os.path.splitext(fname)[1].lower()
            try:
                if ext in _TEXT_EXTS:
                    with open(fpath, "r", errors="ignore") as f:
                        lines = f.readlines()
                    all_strings.extend(line.strip() for line in lines if line.strip())
                    count += 1
                elif ext in _BINARY_EXTS or not ext:
                    all_strings.extend(_extract_strings_from_binary(fpath))
                    count += 1
            except Exception:
                pass
            if len(all_strings) > 50000:
                break
    return all_strings[:50000]


# ---------------------------------------------------------------------------
# Pattern scan helpers
# ---------------------------------------------------------------------------


def _scan_hardcoded_secrets(strings: list[str], source: str) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple] = set()
    for s in strings:
        for pattern, label, severity, provision in _HARDCODED_SECRET_PATTERNS:
            if re.search(pattern, s, re.IGNORECASE):
                key = (label, s[:40])
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    {
                        "provision": provision,
                        "source": os.path.basename(source),
                        "description": f"Hard-coded {label} found in firmware",
                        "severity": severity,
                        "evidence": s[:120] + ("…" if len(s) > 120 else ""),
                        "type": "HARDCODED_SECRET",
                    }
                )
    return findings


def _scan_weak_crypto(strings: list[str], source: str) -> list[dict]:
    findings: list[dict] = []
    seen: set[str] = set()
    for s in strings:
        for pattern, label, severity in _WEAK_CRYPTO_PATTERNS:
            if re.search(pattern, s):
                if label in seen:
                    continue
                seen.add(label)
                findings.append(
                    {
                        "provision": "5.4-1",
                        "source": os.path.basename(source),
                        "description": f"Deprecated/weak cryptographic algorithm reference: {label}",
                        "severity": severity,
                        "evidence": s[:120] + ("…" if len(s) > 120 else ""),
                        "type": "WEAK_CRYPTO",
                    }
                )
    return findings


def _scan_personal_data_http(strings: list[str], source: str) -> list[dict]:
    http_urls = [
        s
        for s in strings
        if re.search(r"\bhttp://", s, re.IGNORECASE)
        and not re.search(r"\bhttps://", s, re.IGNORECASE)
        and len(s) < 300
    ]
    if not http_urls:
        return []
    return [
        {
            "provision": "5.8-2",
            "source": os.path.basename(source),
            "description": (
                f"Plain HTTP URL(s) found in firmware — personal data may be "
                f"transmitted unencrypted ({len(http_urls)} instance(s))"
            ),
            "severity": "HIGH",
            "evidence": "; ".join(http_urls[:3]),
            "type": "PLAINTEXT_TRANSMISSION",
        }
    ]


# ---------------------------------------------------------------------------
# Tool
# ---------------------------------------------------------------------------


class FirmwareAnalysisTool(AuditTool):
    """
    Extracts printable strings from a firmware binary or directory and runs
    static pattern analysis for hardcoded secrets, weak cryptography, and
    plaintext HTTP transmission.

    Context keys consumed
    ---------------------
    firmware_path : str
        File ID registered in the FileRegistry (returned by POST /upload).

    Output keys produced
    --------------------
    fw_strings  : list[str]
        All printable strings extracted from the firmware (capped at 50 000).
    fw_findings : list[dict]
        Security findings, each with keys: provision, source, description,
        severity, evidence, type.
    """

    tool_id = "TOOL-FIRMWARE-001"
    title = "Firmware static string analyser"
    description = (
        "Extracts printable strings from a firmware binary or extracted "
        "filesystem and runs pattern matching for hardcoded secrets, "
        "deprecated cryptographic algorithms, and plaintext HTTP URLs."
    )
    category = "Firmware"
    output_keys = ["fw_strings", "fw_findings"]

    prerequisite_specs = [
        PrerequisiteSpec(
            name="firmware_path_present",
            description="context['firmware_path'] must be a non-empty file ID string.",
            required=True,
        ),
        PrerequisiteSpec(
            name="firmware_file_registered",
            description="The file ID must resolve to an existing path via the FileRegistry.",
            required=True,
        ),
    ]

    # ---- Prerequisite checks -----------------------------------------------

    def prerequisite_checks(
        self, context: dict[str, Any]
    ) -> Generator[tuple[PrerequisiteSpec, bool, str], None, None]:

        file_id = context.get("firmware_path", "")
        if file_id:
            yield self.prerequisite_specs[0], True, ""
        else:
            yield self.prerequisite_specs[
                0
            ], False, "'firmware_path' key missing or empty in context"
            yield self.prerequisite_specs[
                1
            ], False, "Cannot resolve path — firmware_path not provided"
            return

        resolved = file_registry.get(file_id)
        if resolved and os.path.exists(resolved):
            yield self.prerequisite_specs[1], True, ""
        else:
            detail = (
                f"file_id {file_id!r} not registered"
                if not resolved
                else f"path {resolved!r} does not exist on disk"
            )
            yield self.prerequisite_specs[1], False, detail

    # ---- Execution ---------------------------------------------------------

    def execute(self, context: dict[str, Any]) -> dict[str, Any]:
        file_id: str = context["firmware_path"]
        path: str = file_registry.get(file_id)

        if os.path.isdir(path):
            strings_list = _extract_strings_from_dir(path)
        else:
            strings_list = _extract_strings_from_binary(path)

        findings: list[dict] = []
        findings += _scan_hardcoded_secrets(strings_list, path)
        findings += _scan_weak_crypto(strings_list, path)
        findings += _scan_personal_data_http(strings_list, path)

        return {
            "fw_strings": strings_list,
            "fw_findings": findings,
        }
