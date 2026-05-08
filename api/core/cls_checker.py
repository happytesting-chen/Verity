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
  5.3-7  Encrypted update channel                → firmware_update §2.4.1
  5.5-1  Secure comms (TLS 1.2+, WPA2)          → communications §2.5.2
  5.5-5  Auth before security-relevant changes   → portal §2.6.2
  5.5-7  Remote access via TLS only              → communications §2.5.3
  5.6-1  Unused interfaces/ports disabled        → ports §2.2.1
  5.6-2  No unauthenticated info disclosure      → portal §2.6.2
  5.6-4  Debug interfaces disabled               → ports §2.9.3
  5.13-1 Input validation (injection/fuzzing)    → portal §2.6.3
"""

import logging
from datetime import datetime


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
        self._passwords = PasswordComplexityChecker()
        self._brute_force = BruteForceTester()
        self._channel = ChannelSecurityChecker()
        self._auth_bypass = AuthBypassChecker()
        self._injection = SQLInjectionChecker()

    def run_all(
        self,
        scan_data: dict,
        vendor_info: dict | None = None,
        prior_sp151: dict | None = None,
    ) -> dict:
        """
        Entry point — runs all automated CLS checks.

        Args:
            scan_data:    Nmap scan result dict (from NetworkScanner.scan).
            vendor_info:  Optional dict with keys: vendor_url, vendor_name.
            prior_sp151:  Optional dict of already-computed SP-151-5 results
                          (keys: 'co2', 'co3') produced by TLSChecker.  When
                          present, the matching CLS TLS provisions are derived
                          from those results instead of re-probing each host,
                          eliminating duplicate TLS handshakes.
                          Expected keys:
                            co2 → SP-151-5 §2.5.2 result (run_2_5_2); covers
                                  cleartext protocols, TLS version/cipher quality,
                                  and downgrade resistance — maps to 5.1-3, 5.5-7
                            co3 → SP-151-5 §2.5.3 result (run_2_5_3); covers
                                  TLS vulnerability probes (Heartbleed etc.)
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

            # §2.8.1 — Brute-force protection (SP-151-4 §5.1-5)
            results.append(self._brute_force.check_2_8_1_network(ip, ports))

            # §2.4.1 — Encrypted update channel (SP-151-4 §5.3-7)
            results.append(self._channel.check_2_4_1_network(ip, ports, banners))

            # §2.6.2 — Auth before security-relevant changes (SP-151-4 §5.5-5)
            results.append(self._auth_bypass.check_2_6_2_network(ip, ports))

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
        if "co2" in ps:
            # co2 covers TLS version/cipher quality → maps to 5.5-7 (remote access via TLS only).
            results.append(
                self._sp151_to_cls(
                    ps["co2"],
                    provision="5.5-7",
                    title="Remote Access Protected (TLS Only / Disabled by Default)",
                    cls_level=2,
                    reference="CCC SP-151-4 §5.5-7 | CCC SP-151-5 §2.5.2",
                )
            )


        # Deduplicate by provision (take worst result per provision)
        merged = self._merge_by_provision(results)

        passed = sum(1 for r in merged if r["result"] == "PASS")
        failed = sum(1 for r in merged if r["result"] == "FAIL")
        manual = sum(1 for r in merged if r["result"] == "MANUAL")
        warning = sum(1 for r in merged if r["result"] == "WARNING")

        return {
            "standard": "CLS(IoT) CCC SP-151-4 v1.2 (2025) — Network Compliance Analysis",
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
