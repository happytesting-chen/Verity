"""
checks.firmware.mts_2_3_3_process_audit
==================================================
MTS-2-3-3  ·  Principle of Least Privilege for Running Processes

Input  : CONTEXT — firmware_dir (required)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import os
import re
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

EXPECTED_ROOT_PROCESSES = {
    "init",
    "systemd",
    "kthreadd",
    "ksoftirqd",
    "migration",
    "watchdog",
    "kworker",
    "kdevtmpfs",
    "netns",
    "kauditd",
    "kswapd",
    "kcompactd",
    "khugepaged",
    "scsi_eh",
    "ata_sff",
    "md",
    "edac-poller",
    "dhclient",
    "dhcp",
    "dhcpd",
    "udhcpc",
    "ntpd",
    "ntpdate",
    "chronyd",
    "hostapd",
    "wpa_supplicant",
    "pppd",
    "openvpn",
    "xl2tpd",
    "racoon",
    "ipsec",
    "charon",
    "bird",
    "quagga",
    "zebra",
    "ripd",
    "ospfd",
    "iptables",
    "nftables",
    "tc",
    "ip",
    "tcpdump",
    "udevd",
    "mdev",
    "devd",
    "hotplugd",
    "klogd",
    "syslogd",
    "syslog-ng",
    "rsyslogd",
    "logd",
    "sshd",
    "sudo",
    "su",
    "updaterd",
    "fwupd",
    "rauc",
    "swupdate",
    "crond",
    "atd",
}

SHOULD_NOT_BE_ROOT = {
    "httpd",
    "lighttpd",
    "nginx",
    "thttpd",
    "mini_httpd",
    "boa",
    "goahead",
    "uhttpd",
    "mongoose",
    "python",
    "python2",
    "python3",
    "lua",
    "node",
    "nodejs",
    "php",
    "php-fpm",
    "perl",
    "ruby",
    "sqlite3",
    "redis-server",
    "mosquitto",
    "telnetd",
    "inetd",
    "xinetd",
    "smbd",
    "nmbd",
    "cupsd",
    "sh",
    "bash",
    "ash",
    "dash",
}

SUID_BIT = 0o4000
SGID_BIT = 0o2000

_SYSTEMD_EXEC_PREFIX = re.compile(r"^[-@+!]+")
_INITTAB_BOOT_ACTIONS = frozenset(
    {
        "sysinit",
        "wait",
        "once",
        "boot",
        "bootwait",
        "respawn",
        "askfirst",
    }
)
_SSD_EXEC = re.compile(r"start-stop-daemon\s+--start\b[^#\n]*--exec\s+(\S+)")
_SSD_NAME = re.compile(r"start-stop-daemon\s+--start\b[^#\n]*--name\s+(\S+)")
_SSD_CHUID = re.compile(r"--chuid\s+([^:\s]+)")
_DAEMON_EXEC = re.compile(r"\bdaemon\s+(?:--[^\s]+\s+)*/?\S*/(\w[\w.-]+)")
_USER_FLAG = re.compile(r"--user[= ](?!root\b)(\w[\w-]*)")
_SU_CMD = re.compile(r"\bsu\s+(?:-[lmc]\s+)*(?!root\b)(\w[\w-]+)\b")
_RUNUSER_CMD = re.compile(r"\brunuser\s+(?:-\w+\s+)*(?!root\b)(\w[\w-]+)\b")
_ORC_COMMAND = re.compile(r"^command\s*=\s*[\"']?(/?\S+?)[\"']?\s*$", re.MULTILINE)
_ORC_COMMAND_USER = re.compile(r"^command_user\s*=\s*[\"']?([^\"':\s]+)", re.MULTILINE)
_RC_SKIP_BINARIES = frozenset(
    {
        "exit",
        "echo",
        "export",
        "source",
        "set",
        "read",
        "test",
        "true",
        "false",
        ":",
    }
)
_SHELL_KEYWORDS = frozenset(
    {
        "if",
        "fi",
        "else",
        "elif",
        "for",
        "while",
        "do",
        "done",
        "case",
        "esac",
        "then",
        "function",
    }
)


def _infer_user(content: str) -> str:
    for pat in (_SSD_CHUID, _USER_FLAG, _SU_CMD, _RUNUSER_CMD):
        m = pat.search(content)
        if m:
            return m.group(1).split(":")[0]
    return "root"


class ProcessAuditCheck(AuditCheck):
    check_id = "MTS-2-3-3"
    title = "Principle of Least Privilege for Running Processes"
    description = (
        "Verify that running processes operate with the principle of least privilege. "
        "Analyses the extracted firmware filesystem to enumerate boot-time processes via "
        "systemd units, /etc/inittab, SysV init scripts, rc.local, and OpenRC runlevels. "
        "Flags processes that run as root when they should use a dedicated service account, "
        "and SUID/SGID binaries outside the expected set."
    )
    section = "2.3"
    section_label = "Firmware Analysis"
    category = "Firmware"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.3.3"]

    input_specs = [
        InputSpec(
            name="firmware_dir",
            kind=InputKind.DEPENDENCY,
            description="Root of the extracted firmware filesystem",
            required=True,
            dependency_check_id="MTS-2-3-1",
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

        if not firmware_dir:
            outcome.add_evidence(
                "no_dir",
                "firmware_dir not available — MTS-2-3-1 did not produce an extracted filesystem",
                source=self.check_id,
            )
            outcome.add_test_step(
                "Process audit", "firmware_dir not available", "MANUAL"
            )
            outcome.result = CheckResult.MANUAL
            outcome.add_remediation(
                "Extract firmware and provide firmware_dir for static init-script analysis"
            )
            return outcome

        outcome.add_test_step("Boot process enumeration", f"Scanning {firmware_dir}")
        processes = self._enumerate_boot_processes(firmware_dir)
        outcome.add_evidence(
            "process_count",
            f"Enumerated {len(processes)} boot-time process definition(s)",
            source=self.check_id,
        )

        self._check_boot_privileges(processes, outcome)
        self._find_suid_binaries(firmware_dir, outcome)

        if outcome.issues:
            outcome.result = CheckResult.FAIL
        elif outcome.evidence:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Run HTTP/application services as a dedicated non-root user (e.g. www, nobody)",
            "Add 'User=' and 'Group=' directives to all systemd unit files",
            "Use '--chuid user:group' in start-stop-daemon invocations",
            "Set 'command_user' in OpenRC service scripts",
            "Remove SUID bit from binaries that do not strictly require it",
            "Drop capabilities with CAP_DROP in service definitions where possible",
        ]:
            outcome.add_remediation(rem)

        return outcome

    def _enumerate_boot_processes(
        self, firmware_dir: str
    ) -> list[tuple[str, str, str]]:
        procs: list[tuple[str, str, str]] = []
        procs += self._parse_systemd_units(firmware_dir)
        procs += self._parse_inittab(firmware_dir)
        procs += self._parse_sysv_scripts(firmware_dir)
        procs += self._parse_rc_local(firmware_dir)
        procs += self._parse_openrc_runlevels(firmware_dir)
        return procs

    def _parse_systemd_units(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        results: list[tuple[str, str, str]] = []
        unit_dirs = [
            os.path.join(firmware_dir, "lib", "systemd", "system"),
            os.path.join(firmware_dir, "usr", "lib", "systemd", "system"),
            os.path.join(firmware_dir, "etc", "systemd", "system"),
        ]
        for unit_dir in unit_dirs:
            if not os.path.isdir(unit_dir):
                continue
            for fname in os.listdir(unit_dir):
                if not fname.endswith(".service"):
                    continue
                fpath = os.path.join(unit_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                rel = os.path.relpath(fpath, firmware_dir)
                try:
                    content = open(fpath, errors="ignore").read()
                except Exception:
                    continue

                service_keys: dict[str, list[str]] = {}
                in_service = False
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("["):
                        in_service = stripped == "[Service]"
                        continue
                    if not in_service or "=" not in stripped:
                        continue
                    key, _, val = stripped.partition("=")
                    key = key.strip()
                    if key in ("User", "ExecStart"):
                        service_keys.setdefault(key, []).append(val.strip())

                user = (service_keys.get("User") or ["root"])[-1] or "root"
                for cmd_raw in service_keys.get("ExecStart", []):
                    if not cmd_raw:
                        continue
                    cmd = _SYSTEMD_EXEC_PREFIX.sub("", cmd_raw).strip()
                    binary = os.path.basename(cmd.split()[0]) if cmd else ""
                    if binary:
                        results.append((binary, user, rel))

        if results:
            self._add_step_for_list(results, "Systemd units", firmware_dir)
        return results

    def _parse_inittab(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        results: list[tuple[str, str, str]] = []
        path = os.path.join(firmware_dir, "etc", "inittab")
        if not os.path.isfile(path):
            return results
        rel = os.path.relpath(path, firmware_dir)
        try:
            with open(path, errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(":", 3)
                    if len(parts) < 4:
                        continue
                    action = parts[2].strip().lower()
                    if action not in _INITTAB_BOOT_ACTIONS:
                        continue
                    cmd = parts[3].strip()
                    if not cmd:
                        continue
                    binary = os.path.basename(cmd.split()[0])
                    if binary:
                        results.append((binary, "root", rel))
        except Exception:
            pass
        return results

    def _parse_sysv_scripts(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        results: list[tuple[str, str, str]] = []
        script_dirs = [
            os.path.join(firmware_dir, "etc", "init.d"),
            os.path.join(firmware_dir, "etc", "rc.d"),
        ]
        for sdir in script_dirs:
            if not os.path.isdir(sdir):
                continue
            for fname in os.listdir(sdir):
                fpath = os.path.join(sdir, fname)
                if not os.path.isfile(fpath):
                    continue
                rel = os.path.relpath(fpath, firmware_dir)
                try:
                    content = open(fpath, errors="ignore").read()
                except Exception:
                    continue

                user = _infer_user(content)
                found = False

                for m in _SSD_EXEC.finditer(content):
                    binary = os.path.basename(m.group(1))
                    if binary:
                        results.append((binary, user, rel))
                        found = True

                if not found:
                    for m in _SSD_NAME.finditer(content):
                        binary = m.group(1)
                        if binary:
                            results.append((binary, user, rel))
                            found = True

                if not found:
                    for m in _DAEMON_EXEC.finditer(content):
                        binary = m.group(1)
                        if binary and not binary.startswith("-"):
                            results.append((binary, user, rel))

        return results

    def _parse_rc_local(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        results: list[tuple[str, str, str]] = []
        candidates = [
            os.path.join(firmware_dir, "etc", "rc.local"),
            os.path.join(firmware_dir, "etc", "rc.d", "rc.local"),
        ]
        for path in candidates:
            if not os.path.isfile(path):
                continue
            rel = os.path.relpath(path, firmware_dir)
            try:
                content = open(path, errors="ignore").read()
            except Exception:
                continue

            for line in content.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                first = stripped.split()[0]
                if first in _SHELL_KEYWORDS:
                    continue
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", stripped):
                    continue
                m = re.match(r"^(/[^\s#&;|<>]+)", stripped)
                if m:
                    binary = os.path.basename(m.group(1))
                    if binary and binary not in _RC_SKIP_BINARIES:
                        results.append((binary, "root", rel))

        return results

    def _parse_openrc_runlevels(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        results: list[tuple[str, str, str]] = []
        runlevels_dir = os.path.join(firmware_dir, "etc", "runlevels")
        if not os.path.isdir(runlevels_dir):
            return results

        active_runlevels = {"default", "boot", "sysinit", "nonetwork"}
        enabled_scripts: set[str] = set()

        for rl in os.listdir(runlevels_dir):
            if rl not in active_runlevels:
                continue
            rl_dir = os.path.join(runlevels_dir, rl)
            if not os.path.isdir(rl_dir):
                continue
            for fname in os.listdir(rl_dir):
                script = os.path.join(firmware_dir, "etc", "init.d", fname)
                if os.path.isfile(script):
                    enabled_scripts.add(script)

        for script_path in sorted(enabled_scripts):
            rel = os.path.relpath(script_path, firmware_dir)
            try:
                content = open(script_path, errors="ignore").read()
            except Exception:
                continue

            m = _ORC_COMMAND_USER.search(content)
            user = m.group(1).split(":")[0] if m else _infer_user(content)

            m = _ORC_COMMAND.search(content)
            if m:
                binary = os.path.basename(m.group(1).strip("\"'"))
                if binary:
                    results.append((binary, user, rel))

        return results

    def _check_boot_privileges(
        self, processes: list[tuple[str, str, str]], outcome: CheckOutcome
    ) -> None:
        if not processes:
            outcome.add_evidence(
                "no_procs",
                "No boot-time process definitions found — init system may not be recognised (manual review required)",
                source=self.check_id,
            )
            return

        seen: set[tuple[str, str]] = set()
        for binary, user, source in processes:
            binary_lower = binary.lower()
            key = (binary_lower, source)
            if key in seen:
                continue
            seen.add(key)

            is_root = user in ("root", "0", "")
            if is_root and binary_lower in SHOULD_NOT_BE_ROOT:
                outcome.add_issue(
                    f"'{binary}' starts as root in {source} — should use a dedicated service account"
                )
                outcome.add_test_step(
                    f"Process privilege — {binary}", f"Runs as root in {source}", "FAIL"
                )
            elif not is_root:
                outcome.add_evidence(
                    "priv_ok", f"'{binary}' in {source} runs as '{user}' ✓", source="fs"
                )
            elif binary_lower in EXPECTED_ROOT_PROCESSES:
                outcome.add_evidence(
                    "priv_expected",
                    f"'{binary}' in {source} runs as root (expected) ✓",
                    source="fs",
                )
            else:
                outcome.add_evidence(
                    "priv_review",
                    f"'{binary}' in {source} runs as root — review whether root is required",
                    source="fs",
                )

    def _find_suid_binaries(self, firmware_dir: str, outcome: CheckOutcome) -> None:
        expected_suid = {
            "sudo",
            "su",
            "passwd",
            "ping",
            "ping6",
            "traceroute",
            "newgrp",
            "chsh",
            "chfn",
            "mount",
            "umount",
            "crontab",
        }
        suid_found: list[tuple[str, str]] = []

        for root, dirs, files in os.walk(firmware_dir):
            dirs[:] = [d for d in dirs if d not in ("proc", "sys", "dev")]
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    st = os.lstat(fpath)
                    mode = st.st_mode
                    if mode & SUID_BIT or mode & SGID_BIT:
                        rel = os.path.relpath(fpath, firmware_dir)
                        suid_found.append((rel, oct(mode)))
                        if fname not in expected_suid:
                            bit = "SUID" if mode & SUID_BIT else "SGID"
                            outcome.add_issue(
                                f"Unexpected {bit} binary: /{rel} (mode {oct(mode)}) — "
                                "review whether elevated privileges are required"
                            )
                            outcome.add_test_step(
                                f"{bit} binary — /{rel}", oct(mode), "FAIL"
                            )
                except OSError:
                    pass

        if suid_found:
            outcome.add_evidence(
                "suid_found",
                f"SUID/SGID binaries found ({len(suid_found)}): "
                + ", ".join(f"/{r}" for r, _ in suid_found[:10])
                + (" ..." if len(suid_found) > 10 else ""),
                source="fs",
            )
        else:
            outcome.add_evidence(
                "no_suid",
                "No SUID/SGID binaries found in firmware image ✓",
                source="fs",
            )

    @staticmethod
    def _add_step_for_list(results: list, label: str, firmware_dir: str) -> None:
        pass
