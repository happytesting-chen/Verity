"""
firmware/account_audit.py — CLS SP-151-5 §5 Test FW-2

FW-2: Check for undocumented hidden accounts and their privileges.

Accepts a firmware extraction directory (post-binwalk or equivalent)
and parses /etc/passwd and /etc/shadow to enumerate all accounts.
Compares against a developer-declared account list and flags any
undeclared accounts. Also assesses password hash strength.

Input:
    firmware_dir: path to extracted firmware filesystem root
    declared_accounts: list of account names declared by the developer
                       in the Declaration of Conformity (can be empty list
                       to flag all non-standard accounts)
"""

import os
import re
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

# Accounts universally expected in any Linux-based firmware
STANDARD_SYSTEM_ACCOUNTS = {
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "nobody",
    "systemd-network",
    "systemd-resolve",
    "messagebus",
    "halt",
    "shutdown",
    "operator",
    "nfsnobody",
    "dbus",
    "vcsa",
    "rtkit",
    "avahi",
    "ntp",
    "sshd",
    "postfix",
    "chrony",
    "tcpdump",
    "tss",
    "syslog",
    "uuidd",
    "systemd-timesync",
}

# Shells that indicate interactive (non-service) accounts
INTERACTIVE_SHELLS = {
    "/bin/sh",
    "/bin/bash",
    "/bin/ash",
    "/bin/zsh",
    "/bin/csh",
    "/bin/tcsh",
}
# Shells for disabled / service accounts
NOLOGIN_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/dev/null"}

# Hash prefixes → algorithm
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


class AccountAuditor:
    """
    FW-2 — Parse firmware filesystem for hidden/undeclared accounts.
    """

    def run_2_3_2(
        self,
        firmware_dir: str,
        declared_accounts: list[str] | None = None,
    ) -> dict:
        """
        Run FW-2 check on an extracted firmware directory.

        Args:
            firmware_dir: Root of the extracted firmware filesystem.
            declared_accounts: Account names declared by the developer.
                               If None, only flags accounts with interactive shells.
        """
        step_begin()
        if not firmware_dir or not os.path.isdir(firmware_dir):
            return self._manual_result("firmware_dir not provided or does not exist")

        declared = set(declared_accounts or [])
        issues = []
        evidence = []

        passwd_entries = self._find_and_parse_passwd(firmware_dir)
        shadow_entries = self._find_and_parse_shadow(firmware_dir)
        step(f"Read {firmware_dir}/etc/passwd", f"Found {len(passwd_entries)} accounts")

        if not passwd_entries:
            return self._manual_result(
                f"No /etc/passwd found under {firmware_dir} — "
                "filesystem extraction may be incomplete"
            )

        evidence.append(f"Found {len(passwd_entries)} accounts in /etc/passwd")

        for entry in passwd_entries:
            username = entry["username"]
            uid = entry["uid"]
            shell = entry["shell"]

            # Check against declared list if provided
            if (
                declared
                and username not in declared
                and username not in STANDARD_SYSTEM_ACCOUNTS
            ):
                priv = "root" if uid == 0 else f"UID {uid}"
                issues.append(
                    f"Undeclared account: '{username}' ({priv}, shell: {shell})"
                )

            # Flag interactive shells for non-root service accounts
            if shell in INTERACTIVE_SHELLS and username not in STANDARD_SYSTEM_ACCOUNTS:
                if uid == 0:
                    issues.append(
                        f"Account '{username}' has UID 0 (root) and interactive shell {shell} — "
                        "universal root account is a critical violation"
                    )
                else:
                    evidence.append(
                        f"Account '{username}' (UID {uid}) has interactive shell {shell} — "
                        "verify this is declared and necessary"
                    )

            # Check shadow hash if available
            shadow = shadow_entries.get(username)
            if shadow:
                hash_assessment = self._assess_hash(shadow["hash"])
                if hash_assessment["severity"] in ("CRITICAL", "HIGH"):
                    issues.append(
                        f"Account '{username}' uses weak password hash: "
                        f"{hash_assessment['algorithm']} ({hash_assessment['severity']})"
                    )
                elif hash_assessment["algorithm"]:
                    evidence.append(
                        f"Account '{username}' hash: {hash_assessment['algorithm']}"
                    )
                if shadow["hash"] == "":
                    issues.append(
                        f"Account '{username}' has NO PASSWORD — empty hash in /etc/shadow"
                    )

        # Summarise accounts for report
        evidence.append(
            "Accounts found: "
            + ", ".join(f"{e['username']}(uid={e['uid']})" for e in passwd_entries)
        )

        for issue in issues:
            step("Account audit finding", issue, "FAIL")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.3.2",
            "title": "Undocumented Hidden Accounts",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "accounts_found": passwd_entries,
            "remediation": [
                "Remove all undeclared accounts from production firmware",
                "Disable interactive shell (use /sbin/nologin) for all service accounts",
                "Use SHA-512 ($6$) or stronger for any stored password hashes",
                "Document all accounts in the Declaration of Conformity",
                "Lock root account if not required; use sudo-restricted service accounts",
            ],
            "reference": "CCC SP-151-5 §2.3.2",
            "checked_at": datetime.now().isoformat(),
        }

    # ── Parsers ───────────────────────────────────────────────────────────────

    def _find_and_parse_passwd(self, firmware_dir: str) -> list[dict]:
        """Search for /etc/passwd in the extracted filesystem."""
        candidates = [
            os.path.join(firmware_dir, "etc", "passwd"),
            os.path.join(firmware_dir, "squashfs-root", "etc", "passwd"),
        ]
        # Also do a walk to find passwd files anywhere
        for root, dirs, files in os.walk(firmware_dir):
            for fname in files:
                if fname == "passwd" and os.path.basename(root) == "etc":
                    candidates.append(os.path.join(root, fname))

        for path in candidates:
            if os.path.isfile(path):
                return self._parse_passwd(path)
        return []

    def _find_and_parse_shadow(self, firmware_dir: str) -> dict[str, dict]:
        """Search for /etc/shadow and return {username: {hash, ...}}."""
        for root, dirs, files in os.walk(firmware_dir):
            for fname in files:
                if fname == "shadow" and os.path.basename(root) == "etc":
                    path = os.path.join(root, fname)
                    return self._parse_shadow(path)
        return {}

    @staticmethod
    def _parse_passwd(path: str) -> list[dict]:
        entries = []
        try:
            with open(path, "r", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(":")
                    if len(parts) < 7:
                        continue
                    entries.append(
                        {
                            "username": parts[0],
                            "password_field": parts[1],  # 'x' = shadow, '' = no pass
                            "uid": int(parts[2]) if parts[2].isdigit() else -1,
                            "gid": int(parts[3]) if parts[3].isdigit() else -1,
                            "gecos": parts[4],
                            "home": parts[5],
                            "shell": parts[6],
                        }
                    )
        except Exception as exc:
            logger.warning("Failed to parse %s: %s", path, exc)
        return entries

    @staticmethod
    def _parse_shadow(path: str) -> dict[str, dict]:
        entries = {}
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
        # Unknown format — could be DES (13-char) or something else
        if len(hash_str) == 13:
            return {"algorithm": "DES crypt (deprecated)", "severity": "CRITICAL"}
        return {
            "algorithm": f"Unknown format ({hash_str[:8]}...)",
            "severity": "MEDIUM",
        }

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.3.2",
            "title": "Undocumented Hidden Accounts",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "accounts_found": [],
            "remediation": [
                "Extract firmware using binwalk -e <firmware.bin>",
                "Provide firmware_dir pointing to the extracted root filesystem",
                "Alternatively provide shell output from: cat /etc/passwd /etc/shadow",
            ],
            "reference": "CCC SP-151-5 §2.3.2",
            "checked_at": datetime.now().isoformat(),
        }
