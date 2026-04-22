"""
api/core/cls_checker.py
Singapore CSA Cybersecurity Labelling Scheme (CLS) IoT Level 4
Assessment Methodology — CCC SP-151-4 (April 2025, v1.2)

Orchestrates all network-scan-level CLS compliance checks by delegating
to the SP-151-5 category modules. Each test is implemented in the module
that corresponds to its SP-151-5 section, named by test ID.

Provisions covered:
  5.1-1  No universal default passwords          → authentication §2.8.2
  5.1-3  Crypto on auth channels                 → communications §2.5.2
  5.1-5  Brute-force protection                  → authentication §2.8.1
  5.2-1  Vulnerability Disclosure Policy (VDP)   → (inline, no SP-151-5 equivalent)
  5.3-7  Encrypted update channel                → firmware_update §2.4.1
  5.5-1  Secure comms (TLS 1.2+, WPA2)          → communications §2.5.2
  5.5-5  Auth before security-relevant changes   → portal §2.6.2
  5.5-7  Remote access via TLS only              → communications §2.5.3
  5.6-1  Unused interfaces/ports disabled        → ports §2.2.1
  5.6-2  No unauthenticated info disclosure      → portal §2.6.2
  5.6-4  Debug interfaces disabled               → ports §2.9.3
  5.13-1 Input validation (injection/fuzzing)    → portal §2.6.3
"""

import urllib.request
import logging
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

from .checks.ports.mts_2_10_2_disabled_services import DisabledServicesChecker
from .checks.communications.mts_2_5_2_mgmt_encryption import MgmtEncryptionChecker
from .checks.communications.mts_2_5_3_tls_quality import TLSQualityChecker
from .checks.authentication.mts_2_10_3_password_complexity import PasswordComplexityChecker
from .checks.authentication.mts_2_8_1_brute_force import BruteForceTester
from .checks.firmware_update.mts_2_4_1_channel_security import ChannelSecurityChecker
from .checks.portal.mts_2_6_2_auth_bypass import AuthBypassChecker
from .checks.portal.mts_2_6_3_sql_injection import SQLInjectionChecker

logger = logging.getLogger(__name__)


class CLSChecker:
    """
    Runs all CLS(IoT) Level 4 automated network-scan tests.
    Returns a structured report mapping each SP-151-4 provision to
    PASS / FAIL / MANUAL / WARNING, delegating to SP-151-5 category modules.
    """

    def __init__(self):
        self._disabled_svc = DisabledServicesChecker()
        self._mgmt_encryption = MgmtEncryptionChecker()
        self._tls_quality = TLSQualityChecker()
        self._passwords = PasswordComplexityChecker()
        self._brute_force = BruteForceTester()
        self._channel = ChannelSecurityChecker()
        self._auth_bypass = AuthBypassChecker()
        self._injection = SQLInjectionChecker()

    def run_all(
        self,
        scan_data: dict,
        enum_data: dict,
        vendor_info: dict | None = None,
        prior_sp151: dict | None = None,
    ) -> dict:
        """
        Entry point — runs all automated CLS checks.

        Args:
            scan_data:    Nmap scan result dict (from NetworkScanner.scan).
            enum_data:    Service enumeration dict.
            vendor_info:  Optional dict with keys: vendor_url, vendor_name.
            prior_sp151:  Optional dict of already-computed SP-151-5 results
                          (keys: 'co2', 'co3') produced by TLSChecker.  When
                          present, the matching CLS TLS provisions are derived
                          from those results instead of re-probing each host,
                          eliminating duplicate TLS handshakes.
                          Expected keys:
                            co2 → SP-151-5 §2.5.2 result (run_2_5_2)
                            co3 → SP-151-5 §2.5.3 result (run_2_5_3)
        """
        ps = prior_sp151 or {}
        hosts = scan_data.get("hosts", [])
        results = []

        for host in hosts:
            ip = host["ip"]
            ports = [p["port"] for p in host.get("ports", [])]
            banners = {
                p["port"]: (
                    p.get("banner", "")
                    + " "
                    + p.get("product", "")
                    + " "
                    + p.get("version", "")
                ).strip()
                for p in host.get("ports", [])
            }

            # §2.8.2 — Default passwords (SP-151-4 §5.1-1)
            results.append(self._passwords.check_2_8_2_network(ip, ports, banners))

            # §2.5.2 — TLS on auth channels (SP-151-4 §5.1-3)
            # Skipped per-host when co2 SP-151-5 result is available (added below).
            if "co2" not in ps:
                results.append(self._mgmt_encryption.check_2_5_2_auth_channel(ip, ports, banners))

            # §2.8.1 — Brute-force protection (SP-151-4 §5.1-5)
            results.append(self._brute_force.check_2_8_1_network(ip, ports))

            # §2.4.1 — Encrypted update channel (SP-151-4 §5.3-7)
            results.append(self._channel.check_2_4_1_network(ip, ports, banners))

            # §2.5.2 — Secure comms / cleartext protocols (SP-151-4 §5.5-1)
            # Skipped per-host when co2 SP-151-5 result is available (added below).
            if "co2" not in ps:
                results.append(self._mgmt_encryption.check_2_5_2_network(ip, ports, banners))

            # §2.6.2 — Auth before security-relevant changes (SP-151-4 §5.5-5)
            results.append(self._auth_bypass.check_2_6_2_network(ip, ports))

            # §2.5.3 — Remote access TLS (SP-151-4 §5.5-7)
            # Skipped per-host when co3 SP-151-5 result is available (added below).
            if "co3" not in ps:
                results.append(self._tls_quality.check_2_5_3_remote_access(ip, ports, banners))

            # §2.2.1 — Unused interfaces disabled (SP-151-4 §5.6-1)
            results.append(self._disabled_svc.check_2_2_1_network(ip, ports, banners))

            # §2.6.2 — No unauthenticated info disclosure (SP-151-4 §5.6-2)
            results.append(self._auth_bypass.check_2_6_2_disclosure(ip, ports, banners))

            # §2.9.3 — Debug interfaces disabled (SP-151-4 §5.6-4)
            results.append(self._disabled_svc.check_2_9_3(ip, ports))

            # §2.6.3 — Input validation / fuzzing (SP-151-4 §5.13-1)
            results.append(self._injection.check_2_6_3_network(ip, ports))

        # Derive CLS provisions from prior SP-151-5 results where available,
        # replacing the per-host probes that were skipped in the loop above.
        if "co2" in ps:
            # co2 covers cleartext management → maps to 5.1-3 (auth channel crypto)
            # and 5.5-1 (secure comms / cleartext protocols).
            results.append(
                self._sp151_to_cls(
                    ps["co2"],
                    provision="5.1-3",
                    title="Best-Practice Cryptography on Authentication",
                    cls_level=1,
                    reference="CCC SP-151-4 §5.1-3 | CCC SP-151-5 §2.5.2",
                )
            )
            results.append(
                self._sp151_to_cls(
                    ps["co2"],
                    provision="5.5-1",
                    title="Secure Communications (Best-Practice Cryptography)",
                    cls_level=2,
                    reference="CCC SP-151-4 §5.5-1 | CCC SP-151-5 §2.5.2",
                )
            )
        if "co3" in ps:
            # co3 covers TLS quality → maps to 5.5-7 (remote access via TLS only).
            results.append(
                self._sp151_to_cls(
                    ps["co3"],
                    provision="5.5-7",
                    title="Remote Access Protected (TLS Only / Disabled by Default)",
                    cls_level=2,
                    reference="CCC SP-151-4 §5.5-7 | CCC SP-151-5 §2.5.3",
                )
            )

        # Network-independent checks
        vendor_url = (vendor_info or {}).get("vendor_url", "")
        results.append(self._check_vdp(vendor_url))

        # Deduplicate by provision (take worst result per provision)
        merged = self._merge_by_provision(results)

        passed = sum(1 for r in merged if r["result"] == "PASS")
        failed = sum(1 for r in merged if r["result"] == "FAIL")
        manual = sum(1 for r in merged if r["result"] == "MANUAL")
        warning = sum(1 for r in merged if r["result"] == "WARNING")

        return {
            "standard": "CLS(IoT) CCC SP-151-4 v1.2 — Level 4",
            "checked_at": datetime.now().isoformat(),
            "provisions": merged,
            "summary": {
                "total": len(merged),
                "passed": passed,
                "failed": failed,
                "manual": manual,
                "warning": warning,
                "compliance_pct": round(passed / max(len(merged), 1) * 100, 1),
            },
        }

    # ── 5.2-1  Vulnerability Disclosure Policy ────────────────────────────────
    # No SP-151-5 penetration test equivalent — assessed against SP-151-4 only.

    def _check_vdp(self, vendor_url: str) -> dict:
        """Check for a published Vulnerability Disclosure Policy on the vendor website."""
        step_begin()
        issues = []
        evidence = []

        if not vendor_url:
            return {
                "provision": "5.2-1",
                "title": "Vulnerability Disclosure Policy (VDP)",
                "cls_level": 1,
                "result": "MANUAL",
                "issues": ["No vendor URL provided — cannot auto-check VDP"],
                "evidence": [],
                "test_steps": step_end(),
                "remediation": [
                    "Publish a VDP on the vendor website with: contact info, "
                    "acknowledgement procedures (within 3 working days), "
                    "and status update procedures",
                ],
                "reference": "CCC SP-151-4 §5.2-1 | ISO/IEC 29147:2018",
            }

        vdp_keywords = [
            "vulnerability",
            "disclosure",
            "security",
            "report",
            "bug",
            "responsible",
            "cvd",
            "cve",
            "bounty",
        ]
        vdp_paths = [
            "/security",
            "/vulnerability-disclosure",
            "/security-policy",
            "/responsible-disclosure",
            "/.well-known/security.txt",
            "/security.txt",
            "/vdp",
        ]

        found_vdp = False
        for path in vdp_paths:
            try:
                url = vendor_url.rstrip("/") + path
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                resp = urllib.request.urlopen(req, timeout=5)
                content = resp.read(4096).decode(errors="ignore").lower()
                if any(kw in content for kw in vdp_keywords):
                    found_vdp = True
                    evidence.append(f"VDP page found at: {url}")
                    has_contact = (
                        "contact" in content or "@" in content or "email" in content
                    )
                    has_ack = (
                        "acknowledg" in content
                        or "respond" in content
                        or "working day" in content
                    )
                    step(
                        f"GET {url}",
                        f"HTTP {resp.status} — VDP keywords found; contact={has_contact}, ack_timeline={has_ack}",
                        "PASS" if has_contact and has_ack else "WARNING",
                    )
                    if has_contact:
                        evidence.append("Contact mechanism present in VDP ✓")
                    else:
                        issues.append("VDP may lack contact mechanism")
                    if has_ack:
                        evidence.append("Acknowledgement procedure mentioned ✓")
                    else:
                        issues.append(
                            "VDP lacks acknowledgement timeline (CSA requires within 3 working days)"
                        )
                    break
                else:
                    step(
                        f"GET {url}",
                        f"HTTP {resp.status} — no VDP keywords in content",
                        "INFO",
                    )
            except Exception as exc:
                step(f"GET {vendor_url.rstrip('/')}{path}", f"Error: {exc}", "SKIP")
                continue

        if not found_vdp:
            issues.append(
                "No VDP page found at common paths — manual verification required"
            )
            evidence.append(
                f"Checked {len(vdp_paths)} standard VDP paths on {vendor_url}"
            )
            step(
                f"VDP probe — {vendor_url}",
                f"Checked {len(vdp_paths)} paths — none returned VDP content",
                "FAIL",
            )

        result = "FAIL" if (not found_vdp) else ("PASS" if not issues else "WARNING")
        return {
            "provision": "5.2-1",
            "title": "Vulnerability Disclosure Policy (VDP)",
            "cls_level": 1,
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Publish VDP at /.well-known/security.txt (RFC 9116)",
                "Include: contact email/form, acknowledgement SLA (≤3 working days), "
                "update procedures until resolution",
            ],
            "reference": "CCC SP-151-4 §5.2-1 | ISO/IEC 29147:2018",
        }

    @staticmethod
    def _sp151_to_cls(
        sp151_result: dict,
        provision: str,
        title: str,
        cls_level: int,
        reference: str,
    ) -> dict:
        """Convert an aggregated SP-151-5 check result into a CLS provision dict.

        Used to map SP-151-5 results computed earlier in the audit pipeline into
        the CLS provision schema, so the CLS checker does not re-probe the same
        network targets.
        """
        return {
            "provision": provision,
            "title": title,
            "cls_level": cls_level,
            "result": sp151_result.get("result", "MANUAL"),
            "issues": list(sp151_result.get("issues", [])),
            "evidence": list(sp151_result.get("evidence", [])),
            "test_steps": sp151_result.get("test_steps", []),
            "remediation": list(sp151_result.get("remediation", [])),
            "reference": reference,
        }

    @staticmethod
    def _merge_by_provision(results: list[dict]) -> list[dict]:
        """Where multiple hosts produced results for same provision, merge them."""
        merged = {}
        priority = {"FAIL": 0, "WARNING": 1, "MANUAL": 2, "PASS": 3}
        for r in results:
            p = r["provision"]
            if p not in merged:
                merged[p] = r
            else:
                existing = merged[p]
                if priority.get(r["result"], 9) < priority.get(existing["result"], 9):
                    merged[p] = r
                else:
                    existing["issues"] = list(set(existing["issues"] + r["issues"]))
                    existing["evidence"] = list(
                        set(existing["evidence"] + r["evidence"])
                    )
        return list(merged.values())
