"""
checks.authentication.mts_2_8_3_breach_corpus
==================================================
MTS-2-8-3  ·  Breach Corpus Check

Input  : CONTEXT — password (optional)
Result : PASS | FAIL | MANUAL
"""

from __future__ import annotations

import hashlib
import urllib.request
import urllib.error
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

HIBP_API_URL = "https://api.pwnedpasswords.com/range/"


class BreachCorpusCheck(AuditCheck):
    check_id = "MTS-2-8-3"
    title = "Breach Corpus Check"
    description = (
        "Verify that the device's current admin password does not appear in known breach databases. "
        "Uses the HIBP (Have I Been Pwned) k-anonymity API so the full password is never transmitted: "
        "only the first 5 hex characters of the SHA-1 hash are sent, and the response is matched locally."
    )
    section = "2.8"
    section_label = "Authentication"
    category = "Authentication"
    cls_level = 4
    severity = Severity.HIGH
    references = ["CCC SP-151-5 §2.8.3"]

    input_specs = [
        InputSpec(
            name="password",
            kind=InputKind.CONTEXT,
            description="The admin password to check against HIBP breach database",
            required=True,
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        password: str | None = inputs.get("password")

        if not password:
            outcome.add_evidence(
                "no_password",
                "No password provided — breach corpus check requires the current admin password as input",
                source=self.check_id,
            )
            outcome.result = CheckResult.MANUAL
            for rem in [
                "Reject passwords that appear in known breach databases at the point of password entry (use HIBP k-anonymity API)",
                "Prompt the user to choose a different password when a breached one is submitted",
                "Change the current admin password if it appears in breach data",
            ]:
                outcome.add_remediation(rem)
            return outcome

        try:
            sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
            prefix, suffix = sha1[:5], sha1[5:]

            req = urllib.request.Request(
                HIBP_API_URL + prefix,
                headers={"User-Agent": "verity-cls-checker/1.0 (security audit tool)"},
            )
            resp = urllib.request.urlopen(req, timeout=5)
            body = resp.read().decode()
            outcome.add_test_step(
                f"GET {HIBP_API_URL + prefix}",
                f"HTTP {resp.status} ({len(body)} bytes)",
            )

            for line in body.splitlines():
                hash_suffix, count = line.strip().split(":")
                if hash_suffix.upper() == suffix:
                    outcome.add_issue(
                        f"Admin password found in {int(count):,} breach records "
                        "(HIBP k-anonymity check) — device must reject passwords "
                        "appearing in known breach databases"
                    )
                    outcome.add_test_step(
                        f"HIBP k-anonymity match [SHA-1 prefix: {prefix}]",
                        f"Matched in breach database ({int(count):,} occurrences)",
                        "FAIL — breached password",
                    )
                    outcome.result = CheckResult.FAIL
                    for rem in [
                        "Reject passwords that appear in known breach databases at the point of password entry (use HIBP k-anonymity API)",
                        "Prompt the user to choose a different password when a breached one is submitted",
                        "Change the current admin password if it appears in breach data",
                    ]:
                        outcome.add_remediation(rem)
                    return outcome

            outcome.add_evidence(
                "hibp_ok",
                "Admin password not found in HIBP breach database ✓",
                source="hibp",
            )
            outcome.add_test_step(
                f"HIBP k-anonymity check [SHA-1 prefix: {prefix}]",
                "No match found in breach database",
                "PASS",
            )
            outcome.result = CheckResult.PASS

        except urllib.error.URLError as exc:
            outcome.add_evidence(
                "hibp_unreachable",
                f"HIBP API unreachable — breach check inconclusive: {exc}",
                source="hibp",
            )
            outcome.add_test_step(
                "HIBP k-anonymity check", f"URL error: {exc}", "INCONCLUSIVE"
            )
            outcome.result = CheckResult.MANUAL
        except Exception as exc:
            outcome.add_evidence(
                "hibp_error", f"HIBP check failed: {exc}", source="hibp"
            )
            outcome.add_test_step(
                "HIBP k-anonymity check", f"Exception: {exc}", "INCONCLUSIVE"
            )
            outcome.result = CheckResult.MANUAL

        for rem in [
            "Reject passwords that appear in known breach databases at the point of password entry (use HIBP k-anonymity API)",
            "Prompt the user to choose a different password when a breached one is submitted",
            "Change the current admin password if it appears in breach data",
        ]:
            outcome.add_remediation(rem)

        return outcome
