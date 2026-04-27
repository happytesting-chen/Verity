"""
MTS 2.8.3 — Breach Corpus Check

Test ID: 2.8.3
MTS Reference: CLS SP-151-5 §2.8.3
Description:
    Verify that the device's current admin password does not appear in known
    breach databases. Uses the HIBP (Have I Been Pwned) k-anonymity API so
    the full password is never transmitted: only the first 5 hex characters
    of the SHA-1 hash are sent, and the response is matched locally.

Dependencies: None. Requires the current admin password as input.
"""

import hashlib
import logging
import urllib.request
import urllib.error
from datetime import datetime

from api.core.evidence import step_begin, step, step_end

logger = logging.getLogger(__name__)

HIBP_API_URL = "https://api.pwnedpasswords.com/range/"


class BreachCorpusChecker:
    """
    MTS 2.8.3 — Check admin password against known breach databases via HIBP.
    """

    def run_2_8_3(self, password: str | None = None) -> dict:
        """
        Run breach corpus check.

        Args:
            password: The admin password to check. If None, returns MANUAL.
        """
        step_begin()
        issues = []
        evidence = []

        if not password:
            evidence.append(
                "No password provided — breach corpus check requires the current "
                "admin password as input"
            )
            return self._build_result("MANUAL", issues, evidence)

        try:
            sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
            prefix, suffix = sha1[:5], sha1[5:]

            req = urllib.request.Request(
                HIBP_API_URL + prefix,
                headers={"User-Agent": "verity-cls-checker/1.0 (security audit tool)"},
            )
            resp = urllib.request.urlopen(req, timeout=5)
            body = resp.read().decode()
            step(
                f"GET {HIBP_API_URL + prefix}",
                f"HTTP {resp.status} ({len(body)} bytes)",
            )

            for line in body.splitlines():
                hash_suffix, count = line.strip().split(":")
                if hash_suffix.upper() == suffix:
                    issues.append(
                        f"Admin password found in {int(count):,} breach records "
                        "(HIBP k-anonymity check) — device must reject passwords "
                        "appearing in known breach databases"
                    )
                    step(
                        f"HIBP k-anonymity match [SHA-1 prefix: {prefix}]",
                        f"Matched in breach database ({int(count):,} occurrences)",
                        "FAIL — breached password",
                    )
                    return self._build_result("FAIL", issues, evidence)

            evidence.append("Admin password not found in HIBP breach database ✓")
            step(
                f"HIBP k-anonymity check [SHA-1 prefix: {prefix}]",
                "No match found in breach database",
                "PASS",
            )

        except urllib.error.URLError as exc:
            evidence.append(f"HIBP API unreachable — breach check inconclusive: {exc}")
            step("HIBP k-anonymity check", f"URL error: {exc}", "INCONCLUSIVE")
            return self._build_result("MANUAL", issues, evidence)
        except Exception as exc:
            evidence.append(f"HIBP check failed: {exc}")
            step("HIBP k-anonymity check", f"Exception: {exc}", "INCONCLUSIVE")
            return self._build_result("MANUAL", issues, evidence)

        return self._build_result("PASS", issues, evidence)

    @staticmethod
    def _build_result(result: str, issues: list, evidence: list) -> dict:
        return {
            "test_id": "2.8.3",
            "section": "2.8",
            "section_label": "Authentication",
            "title": "Breach Corpus Check",
            "cls_provision": "N/A",
            "result": result,
            "issues": issues,
            "evidence": evidence,
            "test_steps": step_end(),
            "remediation": [
                "Reject passwords that appear in known breach databases at "
                "the point of password entry (use HIBP k-anonymity API)",
                "Prompt the user to choose a different password when a breached "
                "one is submitted",
                "Change the current admin password if it appears in breach data",
            ],
            "reference": "CCC SP-151-5 §2.8.3",
            "checked_at": datetime.now().isoformat(),
        }
