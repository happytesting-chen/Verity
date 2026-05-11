"""
checks.firmware.mts_2_3_2_account_audit
==================================================
MTS-2-3-2  ·  Undocumented Hidden Accounts

Input  : CONTEXT — firmware_dir (required), declared_accounts (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import os
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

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

INTERACTIVE_SHELLS = {
    "/bin/sh",
    "/bin/bash",
    "/bin/ash",
    "/bin/zsh",
    "/bin/csh",
    "/bin/tcsh",
}
NOLOGIN_SHELLS = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/dev/null"}


class AccountAuditCheck(AuditCheck):
    check_id = "MTS-2-3-2"
    title = "Undocumented Hidden Accounts"
    description = (
        "Parse the extracted firmware /etc/passwd to enumerate all accounts, "
        "compare against a developer-declared account list, and flag undeclared "
        "accounts with interactive shells or UID 0."
    )
    section = "2.3"
    section_label = "Firmware Analysis"
    category = "Firmware"
    cls_level = 4
    severity = Severity.CRITICAL
    references = ["CCC SP-151-5 §2.3.2"]

    input_specs = [
        InputSpec(
            name="firmware_dir",
            kind=InputKind.DEPENDENCY,
            description="Root of the extracted firmware filesystem",
            required=True,
            dependency_check_id="MTS-2-3-1",
        ),
        InputSpec(
            name="declared_accounts",
            kind=InputKind.CONTEXT,
            description="Account names declared by the developer (list of strings)",
            required=False,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        _fw_raw = inputs.get("firmware_dir")
        firmware_dir: str | None = (
            _fw_raw.outputs.get("firmware_dir")
            if hasattr(_fw_raw, "outputs")
            else _fw_raw
        )
        declared_accounts: list[str] | None = inputs.get("declared_accounts")

        if not firmware_dir:
            outcome.add_evidence(
                "no_dir",
                "firmware_dir not available — MTS-2-3-1 did not produce an extracted filesystem",
                source=self.check_id,
            )
            outcome.add_test_step(
                "Account audit", "firmware_dir not available", "MANUAL"
            )
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Extract firmware using binwalk -e <firmware.bin>",
                "Provide firmware_dir pointing to the extracted root filesystem",
                "Alternatively provide shell output from: cat /etc/passwd",
            ]:
                outcome.add_remediation(rem)
            return outcome

        declared = set(declared_accounts or [])

        passwd_entries = self._find_and_parse_passwd(firmware_dir)
        outcome.add_test_step(
            f"Read {firmware_dir}/etc/passwd", f"Found {len(passwd_entries)} accounts"
        )

        if not passwd_entries:
            outcome.add_evidence(
                "no_passwd",
                f"No /etc/passwd found under {firmware_dir} — filesystem extraction may be incomplete",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            return outcome

        outcome.add_evidence(
            "passwd_found",
            f"Found {len(passwd_entries)} accounts in /etc/passwd",
            source="passwd",
        )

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
                outcome.add_issue(
                    f"Undeclared account: '{username}' ({priv}, shell: {shell})"
                )

            if shell in INTERACTIVE_SHELLS and username not in STANDARD_SYSTEM_ACCOUNTS:
                if uid == 0:
                    outcome.add_issue(
                        f"Account '{username}' has UID 0 (root) and interactive shell {shell} — "
                        "universal root account is a critical violation"
                    )
                else:
                    outcome.add_evidence(
                        "interactive_shell",
                        f"Account '{username}' (UID {uid}) has interactive shell {shell} — "
                        "verify this is declared and necessary",
                        source="passwd",
                    )

        outcome.add_evidence(
            "accounts_list",
            "Accounts found: "
            + ", ".join(f"{e['username']}(uid={e['uid']})" for e in passwd_entries),
            source="passwd",
        )

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        else:
            outcome.result = CheckResult.PASS

        for rem in [
            "Remove all undeclared accounts from production firmware",
            "Disable interactive shell (use /sbin/nologin) for all service accounts",
            "Document all accounts in the Declaration of Conformity",
            "Lock root account if not required; use sudo-restricted service accounts",
        ]:
            outcome.add_remediation(rem)

        return outcome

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
                    entries.append(
                        {
                            "username": parts[0],
                            "password_field": parts[1],
                            "uid": int(parts[2]) if parts[2].isdigit() else -1,
                            "gid": int(parts[3]) if parts[3].isdigit() else -1,
                            "gecos": parts[4],
                            "home": parts[5],
                            "shell": parts[6],
                        }
                    )
        except Exception:
            pass
        return entries
