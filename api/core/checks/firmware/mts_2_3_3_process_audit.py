"""
MTS 2.3.3 — Principle of Least Privilege for Running Processes

Test ID: 2.3.3
MTS Reference: CLS SP-151-5 §2.3.3
Description:
    Verify that running processes operate with the principle of least
    privilege. Accepts either a firmware extraction directory for static
    analysis of init scripts, systemd units, and SUID binaries, or a
    live ps-aux string captured from the device. Flags processes that
    run as root when they do not require root, SUID/SGID binaries that
    are not part of the standard set, and service definitions lacking
    privilege-drop directives.

Dependencies: None. Optionally consumes a firmware_dir from
    mts_2_3_1_firmware_retrieval or ps_aux_output captured from the device.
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

PRIV_DROP_PATTERNS = [
    re.compile(r"User\s*=\s*(?!root)(\w+)", re.IGNORECASE),
    re.compile(r"Group\s*=\s*(?!root)(\w+)", re.IGNORECASE),
    re.compile(r"setuid\s*\(", re.IGNORECASE),
    re.compile(r"su\s+-\w+\s+", re.IGNORECASE),
    re.compile(r"runuser\s+-", re.IGNORECASE),
    re.compile(r"--user\s+(?!root)\w+", re.IGNORECASE),
    re.compile(r"nobody|www-data|daemon|www|http", re.IGNORECASE),
]

SUID_BIT = 0o4000
SGID_BIT = 0o2000


class ProcessAuditor:
    """
    MTS 2.3.3 — Check that running processes use the principle of least privilege.
    """

    def run_2_3_3(
        self,
        firmware_dir: str | None = None,
        ps_aux_output: str | None = None,
    ) -> dict:
        """
        Run process privilege check.

        Args:
            firmware_dir:   Root of the extracted firmware filesystem.
            ps_aux_output:  Raw text of `ps aux` or `ps -ef` from the live device.
        """
        step_begin()
        issues = []
        evidence = []

        if ps_aux_output:
            step("Process list analysis", f"Parsing ps aux output ({len(ps_aux_output)} chars)")
            i, e = self._analyse_ps_output(ps_aux_output)
            issues += i
            evidence += e

        if firmware_dir and os.path.isdir(firmware_dir):
            i, e = self._analyse_init_scripts(firmware_dir)
            issues += i
            evidence += e

            i, e = self._find_suid_binaries(firmware_dir)
            issues += i
            evidence += e
        elif not ps_aux_output:
            return self._manual_result("Neither firmware_dir nor ps_aux_output was provided")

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
                "Remove SUID bit from binaries that do not strictly require it",
                "Drop capabilities with CAP_DROP in service definitions where possible",
                "Audit all processes listed as UID 0 in ps aux after factory reset",
            ],
            "reference": "CCC SP-151-5 §2.3.3",
            "checked_at": datetime.now().isoformat(),
        }

    def _analyse_ps_output(self, ps_text: str) -> tuple[list, list]:
        issues = []
        evidence = []
        root_count = 0
        flagged = []

        for line in ps_text.splitlines():
            line = line.strip()
            if not line or line.startswith("USER") or line.startswith("UID"):
                continue
            parts = line.split()
            if len(parts) < 8:
                continue
            user = parts[0]
            cmd_start = 10 if len(parts) > 10 else 7
            cmd = " ".join(parts[cmd_start:]) if len(parts) > cmd_start else parts[-1]
            binary = os.path.basename(cmd.split()[0].lstrip("-")) if cmd else ""

            if user in ("root", "0"):
                root_count += 1
                if binary and binary.lower() in SHOULD_NOT_BE_ROOT:
                    flagged.append((binary, cmd[:120]))
                    issues.append(
                        f"Process '{binary}' running as root — should use a dedicated "
                        f"service account (cmd: {cmd[:80]})"
                    )

        evidence.append(f"Parsed ps output: {root_count} root processes found")
        if not flagged:
            evidence.append("No obviously over-privileged processes detected in ps output ✓")
        return issues, evidence

    def _analyse_init_scripts(self, firmware_dir: str) -> tuple[list, list]:
        issues = []
        evidence = []
        checked = 0

        search_dirs = [
            os.path.join(firmware_dir, "etc", "init.d"),
            os.path.join(firmware_dir, "etc", "rc.d"),
            os.path.join(firmware_dir, "lib", "systemd", "system"),
            os.path.join(firmware_dir, "usr", "lib", "systemd", "system"),
            os.path.join(firmware_dir, "etc", "systemd", "system"),
            os.path.join(firmware_dir, "etc", "config"),
        ]

        for sdir in search_dirs:
            if not os.path.isdir(sdir):
                continue
            for fname in os.listdir(sdir):
                fpath = os.path.join(sdir, fname)
                if not os.path.isfile(fpath):
                    continue
                checked += 1
                try:
                    with open(fpath, "r", errors="ignore") as fh:
                        content = fh.read()
                except Exception:
                    continue

                for svc in SHOULD_NOT_BE_ROOT:
                    if svc in content.lower():
                        has_priv_drop = any(p.search(content) for p in PRIV_DROP_PATTERNS)
                        if not has_priv_drop:
                            issues.append(
                                f"Init script '{fname}' starts '{svc}' with no "
                                "apparent privilege-drop directive"
                            )
                        else:
                            evidence.append(
                                f"Init script '{fname}' starts '{svc}' with privilege drop ✓"
                            )
                        break

        if checked:
            evidence.append(f"Analysed {checked} init/service scripts")
        return issues, evidence

    def _find_suid_binaries(self, firmware_dir: str) -> tuple[list, list]:
        issues = []
        evidence = []
        suid_found = []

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
                "Capture ps aux output from live device: adb shell ps aux  OR  ssh root@<ip> ps aux",
                "Extract firmware and provide firmware_dir for static init-script analysis",
            ],
            "reference": "CCC SP-151-5 §2.3.3",
            "checked_at": datetime.now().isoformat(),
        }
