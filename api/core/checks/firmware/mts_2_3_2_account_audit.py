"""
MTS 2.3.2 — Undocumented Hidden Accounts

Test ID: 2.3.2
MTS Reference: CLS SP-151-5 §2.3.2
Description:
    Check the extracted firmware filesystem for undocumented hidden accounts
    and assess their privileges. Parses /etc/passwd to enumerate all accounts,
    compares against a developer-declared account list, and flags undeclared
    accounts with interactive shells or UID 0.

    Password/credential checks are performed by
    mts_2_3_1_firmware_retrieval.FirmwareRetrievalChecker.run_2_3_1.

Dependencies: None. Requires an extracted firmware filesystem directory
    (post-binwalk or equivalent). Optionally produced by
    mts_2_3_1_firmware_retrieval.FirmwareRetrievalChecker.run_2_3_1.
"""

import os
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

STANDARD_SYSTEM_ACCOUNTS = {
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats",
    "nobody", "systemd-network", "systemd-resolve", "messagebus", "halt",
    "shutdown", "operator", "nfsnobody", "dbus", "vcsa", "rtkit", "avahi",
    "ntp", "sshd", "postfix", "chrony", "tcpdump", "tss", "syslog", "uuidd",
    "systemd-timesync",
}

INTERACTIVE_SHELLS = {"/bin/sh", "/bin/bash", "/bin/ash", "/bin/zsh", "/bin/csh", "/bin/tcsh"}
NOLOGIN_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/dev/null"}


class AccountAuditor:
    """
    MTS 2.3.2 — Parse firmware filesystem for hidden/undeclared accounts.
    """

    def run_2_3_2(
        self,
        firmware_dir: str,
        declared_accounts: list[str] | None = None,
    ) -> dict:
        """
        Run account audit on an extracted firmware directory.

        Args:
            firmware_dir:       Root of the extracted firmware filesystem.
            declared_accounts:  Account names declared by the developer.
                                If None, only flags accounts with interactive shells.
        """
        step_begin()
        if not firmware_dir or not os.path.isdir(firmware_dir):
            return self._manual_result("firmware_dir not provided or does not exist")

        declared = set(declared_accounts or [])
        issues = []
        evidence = []

        passwd_entries = self._find_and_parse_passwd(firmware_dir)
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

            if (
                declared
                and username not in declared
                and username not in STANDARD_SYSTEM_ACCOUNTS
            ):
                priv = "root" if uid == 0 else f"UID {uid}"
                issues.append(
                    f"Undeclared account: '{username}' ({priv}, shell: {shell})"
                )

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

        evidence.append(
            "Accounts found: "
            + ", ".join(f"{e['username']}(uid={e['uid']})" for e in passwd_entries)
        )

        for issue in issues:
            step("Account audit finding", issue, "FAIL")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.3.2",
            "section": "2.3",
            "section_label": "Firmware Analysis",
            "title": "Undocumented Hidden Accounts",
            "cls_provision": "CK-LP-05",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "accounts_found": passwd_entries,
            "remediation": [
                "Remove all undeclared accounts from production firmware",
                "Disable interactive shell (use /sbin/nologin) for all service accounts",
                "Document all accounts in the Declaration of Conformity",
                "Lock root account if not required; use sudo-restricted service accounts",
            ],
            "reference": "CCC SP-151-5 §2.3.2",
            "checked_at": datetime.now().isoformat(),
        }

    def _find_and_parse_passwd(self, firmware_dir: str) -> list[dict]:
        candidates = [
            os.path.join(firmware_dir, "etc", "passwd"),
            os.path.join(firmware_dir, "squashfs-root", "etc", "passwd"),
        ]
        for root, dirs, files in os.walk(firmware_dir):
            for fname in files:
                if fname == "passwd" and os.path.basename(root) == "etc":
                    candidates.append(os.path.join(root, fname))
        for path in candidates:
            if os.path.isfile(path):
                return self._parse_passwd(path)
        return []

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
                    entries.append({
                        "username": parts[0],
                        "password_field": parts[1],
                        "uid": int(parts[2]) if parts[2].isdigit() else -1,
                        "gid": int(parts[3]) if parts[3].isdigit() else -1,
                        "gecos": parts[4],
                        "home": parts[5],
                        "shell": parts[6],
                    })
        except Exception as exc:
            logger.warning("Failed to parse %s: %s", path, exc)
        return entries

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.3.2",
            "section": "2.3",
            "section_label": "Firmware Analysis",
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
                "Alternatively provide shell output from: cat /etc/passwd",
            ],
            "reference": "CCC SP-151-5 §2.3.2",
            "checked_at": datetime.now().isoformat(),
        }
