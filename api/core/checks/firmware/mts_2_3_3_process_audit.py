"""
MTS 2.3.3 — Principle of Least Privilege for Running Processes

Test ID: 2.3.3
MTS Reference: CLS SP-151-5 §2.3.3
Description:
    Verify that running processes operate with the principle of least
    privilege. Analyses the extracted firmware filesystem to enumerate
    processes that start at boot via systemd units, /etc/inittab (SysV /
    Busybox init), SysV init scripts, rc.local, and OpenRC runlevels.
    Flags processes that run as root when they should use a dedicated
    service account, and SUID/SGID binaries outside the expected set.

Dependencies: None. Requires firmware_dir from mts_2_3_1_firmware_retrieval.
"""

import os
import re
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

EXPECTED_ROOT_PROCESSES = {
    "init", "systemd", "kthreadd", "ksoftirqd", "migration", "watchdog",
    "kworker", "kdevtmpfs", "netns", "kauditd", "kswapd", "kcompactd",
    "khugepaged", "scsi_eh", "ata_sff", "md", "edac-poller",
    "dhclient", "dhcp", "dhcpd", "udhcpc", "ntpd", "ntpdate", "chronyd",
    "hostapd", "wpa_supplicant", "pppd", "openvpn", "xl2tpd", "racoon",
    "ipsec", "charon", "bird", "quagga", "zebra", "ripd", "ospfd",
    "iptables", "nftables", "tc", "ip", "tcpdump",
    "udevd", "mdev", "devd", "hotplugd", "klogd", "syslogd", "syslog-ng",
    "rsyslogd", "logd",
    "sshd", "sudo", "su",
    "updaterd", "fwupd", "rauc", "swupdate",
    "crond", "atd",
}

SHOULD_NOT_BE_ROOT = {
    "httpd", "lighttpd", "nginx", "thttpd", "mini_httpd", "boa", "goahead",
    "uhttpd", "mongoose",
    "python", "python2", "python3", "lua", "node", "nodejs", "php", "php-fpm",
    "perl", "ruby",
    "sqlite3", "redis-server", "mosquitto",
    "telnetd", "inetd", "xinetd",
    "smbd", "nmbd", "cupsd",
    "sh", "bash", "ash", "dash",
}

SUID_BIT = 0o4000
SGID_BIT = 0o2000

# Systemd ExecStart prefixes that modify execution but are not part of the path
# (see systemd.service(5): -, @, +, !, !!)
_SYSTEMD_EXEC_PREFIX = re.compile(r"^[-@+!]+")

# Inittab: these actions indicate the process runs during boot
_INITTAB_BOOT_ACTIONS = frozenset({
    "sysinit", "wait", "once", "boot", "bootwait", "respawn", "askfirst",
})

# SysV start-stop-daemon invocation patterns
_SSD_EXEC = re.compile(r"start-stop-daemon\s+--start\b[^#\n]*--exec\s+(\S+)")
_SSD_NAME = re.compile(r"start-stop-daemon\s+--start\b[^#\n]*--name\s+(\S+)")
_SSD_CHUID = re.compile(r"--chuid\s+([^:\s]+)")

# Generic daemon() helper (common in OpenWrt/LEDE init scripts)
_DAEMON_EXEC = re.compile(r"\bdaemon\s+(?:--[^\s]+\s+)*/?\S*/(\w[\w.-]+)")

# Privilege-drop indicators in shell scripts
_USER_FLAG = re.compile(r"--user[= ](?!root\b)(\w[\w-]*)")
_SU_CMD = re.compile(r"\bsu\s+(?:-[lmc]\s+)*(?!root\b)(\w[\w-]+)\b")
_RUNUSER_CMD = re.compile(r"\brunuser\s+(?:-\w+\s+)*(?!root\b)(\w[\w-]+)\b")

# OpenRC service definition variables
_ORC_COMMAND = re.compile(r"^command\s*=\s*[\"']?(/?\S+?)[\"']?\s*$", re.MULTILINE)
_ORC_COMMAND_USER = re.compile(r"^command_user\s*=\s*[\"']?([^\"':\s]+)", re.MULTILINE)

# Absolute-path invocations in rc.local
_RC_EXEC = re.compile(r"^\s*(/[^\s#&;|<>]+)", re.MULTILINE)

_RC_SKIP_BINARIES = frozenset({
    "exit", "echo", "export", "source", "set", "read", "test", "true", "false", ":",
})

_SHELL_KEYWORDS = frozenset({
    "if", "fi", "else", "elif", "for", "while", "do", "done",
    "case", "esac", "then", "function",
})


def _infer_user(content: str) -> str:
    """Return the non-root user a script drops to, or 'root' if none found."""
    for pat in (_SSD_CHUID, _USER_FLAG, _SU_CMD, _RUNUSER_CMD):
        m = pat.search(content)
        if m:
            return m.group(1).split(":")[0]
    return "root"


class ProcessAuditor:
    """
    MTS 2.3.3 — Check that boot-time processes use the principle of least privilege.
    """

    def run_2_3_3(self, firmware_dir: str | None = None) -> dict:
        """
        Run process privilege check against an extracted firmware filesystem.

        Args:
            firmware_dir: Root of the extracted firmware filesystem.
        """
        step_begin()
        issues = []
        evidence = []

        if not firmware_dir or not os.path.isdir(firmware_dir):
            return self._manual_result("firmware_dir not provided or does not exist")

        step("Boot process enumeration", f"Scanning {firmware_dir}")
        processes = self._enumerate_boot_processes(firmware_dir)
        evidence.append(f"Enumerated {len(processes)} boot-time process definition(s)")

        i, e = self._check_boot_privileges(processes)
        issues += i
        evidence += e

        i, e = self._find_suid_binaries(firmware_dir)
        issues += i
        evidence += e

        for issue in issues:
            step("Privilege finding", issue, "FAIL")

        result = "FAIL" if issues else ("PASS" if evidence else "MANUAL")
        return {
            "test_id": "2.3.3",
            "section": "2.3",
            "section_label": "Firmware Analysis",
            "title": "Principle of Least Privilege for Running Processes",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Run HTTP/application services as a dedicated non-root user (e.g. www, nobody)",
                "Add 'User=' and 'Group=' directives to all systemd unit files",
                "Use '--chuid user:group' in start-stop-daemon invocations",
                "Set 'command_user' in OpenRC service scripts",
                "Remove SUID bit from binaries that do not strictly require it",
                "Drop capabilities with CAP_DROP in service definitions where possible",
            ],
            "reference": "CCC SP-151-5 §2.3.3",
            "checked_at": datetime.now().isoformat(),
        }

    # ------------------------------------------------------------------
    # Enumeration
    # ------------------------------------------------------------------

    def _enumerate_boot_processes(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        """
        Return list of (binary_name, user, source_file) for every process
        definition found across all supported init systems.
        """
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

                # Collect all key=value pairs in [Service] section.
                # User= applies to all ExecStart= lines in the same section.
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
            step("Systemd units", f"Found {len(results)} ExecStart definition(s)")
        return results

    def _parse_inittab(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        """Parse /etc/inittab (SysV and Busybox init)."""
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
                    # Format: id:runlevels:action:process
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

        if results:
            step("inittab", f"Found {len(results)} boot entry/entries in {rel}")
        return results

    def _parse_sysv_scripts(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        """
        Parse SysV-style init scripts in /etc/init.d and /etc/rc.d.
        Extracts daemon invocations from start-stop-daemon and daemon() calls.
        """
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

        if results:
            step("SysV init scripts", f"Found {len(results)} daemon invocation(s)")
        return results

    def _parse_rc_local(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        """Parse /etc/rc.local for directly-invoked absolute-path executables."""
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

        if results:
            step("rc.local", f"Found {len(results)} invocation(s)")
        return results

    def _parse_openrc_runlevels(self, firmware_dir: str) -> list[tuple[str, str, str]]:
        """
        Parse OpenRC-enabled services from /etc/runlevels and extract the
        command= and command_user= variables that OpenRC uses to launch daemons.
        """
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

            # command_user= is the authoritative OpenRC privilege-drop variable
            m = _ORC_COMMAND_USER.search(content)
            user = m.group(1).split(":")[0] if m else _infer_user(content)

            m = _ORC_COMMAND.search(content)
            if m:
                binary = os.path.basename(m.group(1).strip("\"'"))
                if binary:
                    results.append((binary, user, rel))

        if results:
            step("OpenRC runlevels", f"Found {len(results)} enabled service(s)")
        return results

    # ------------------------------------------------------------------
    # Analysis
    # ------------------------------------------------------------------

    def _check_boot_privileges(
        self, processes: list[tuple[str, str, str]]
    ) -> tuple[list, list]:
        issues: list[str] = []
        evidence: list[str] = []
        seen: set[tuple[str, str]] = set()

        if not processes:
            evidence.append(
                "No boot-time process definitions found — init system may not be "
                "recognised (manual review required)"
            )
            return issues, evidence

        for binary, user, source in processes:
            binary_lower = binary.lower()
            key = (binary_lower, source)
            if key in seen:
                continue
            seen.add(key)

            is_root = user in ("root", "0", "")
            if is_root and binary_lower in SHOULD_NOT_BE_ROOT:
                issues.append(
                    f"'{binary}' starts as root in {source} — "
                    "should use a dedicated service account"
                )
            elif not is_root:
                evidence.append(f"'{binary}' in {source} runs as '{user}' ✓")
            elif binary_lower in EXPECTED_ROOT_PROCESSES:
                evidence.append(f"'{binary}' in {source} runs as root (expected) ✓")
            else:
                evidence.append(
                    f"'{binary}' in {source} runs as root — review whether "
                    "root is required"
                )

        return issues, evidence

    def _find_suid_binaries(self, firmware_dir: str) -> tuple[list, list]:
        issues: list[str] = []
        evidence: list[str] = []
        suid_found: list[tuple[str, str]] = []

        expected_suid = {
            "sudo", "su", "passwd", "ping", "ping6", "traceroute",
            "newgrp", "chsh", "chfn", "mount", "umount", "crontab",
        }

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
                            issues.append(
                                f"Unexpected {bit} binary: /{rel} (mode {oct(mode)}) — "
                                "review whether elevated privileges are required"
                            )
                except OSError:
                    pass

        if suid_found:
            evidence.append(
                f"SUID/SGID binaries found ({len(suid_found)}): "
                + ", ".join(f"/{r}" for r, _ in suid_found[:10])
                + (" ..." if len(suid_found) > 10 else "")
            )
        else:
            evidence.append("No SUID/SGID binaries found in firmware image ✓")

        return issues, evidence

    @staticmethod
    def _manual_result(reason: str) -> dict:
        return {
            "test_id": "2.3.3",
            "section": "2.3",
            "section_label": "Firmware Analysis",
            "title": "Principle of Least Privilege for Running Processes",
            "cls_provision": "N/A",
            "result": "MANUAL",
            "issues": [],
            "evidence": [reason],
            "test_steps": step_end(),
            "remediation": [
                "Extract firmware and provide firmware_dir for static init-script analysis",
            ],
            "reference": "CCC SP-151-5 §2.3.3",
            "checked_at": datetime.now().isoformat(),
        }
