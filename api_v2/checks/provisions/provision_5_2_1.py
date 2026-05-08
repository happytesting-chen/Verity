from __future__ import annotations

from typing import Any
from urllib.request import urlopen, Request

from core.base import AuditCheck
from core.enums import CheckResult, InputKind
from core.models import CheckOutcome, InputSpec


class Provision_5_2_1(AuditCheck):
    check_id = "5.2-1"
    title = "Vulnerability Disclosure Policy (VDP)"
    description = "The manufacturer shall make a vulnerability disclosure policy publicly available."
    category = "Provisions"
    cls_level = 1
    references = ["CLS(IoT) CCC SP-151-4 v1.2 (2025) §5.2-1", "ISO/IEC 29147:2018"]

    input_specs = [
        InputSpec(
            name="vendor_url",
            kind=InputKind.CONTEXT,
            description=("URL of the device vendor's website."),
        ),
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        vendor_url: str = inputs["vendor_url"]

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
                req = Request(url, headers={"User-Agent": "Mozilla/5.0"})
                resp = urlopen(req, timeout=5)
                content = resp.read(4096).decode(errors="ignore").lower()
                if any(kw in content for kw in vdp_keywords):
                    found_vdp = True
                    outcome.add_evidence("found_vdp", f"VDP page found at: {url}")
                    has_contact = (
                        "contact" in content or "@" in content or "email" in content
                    )
                    has_ack = (
                        "acknowledg" in content
                        or "respond" in content
                        or "working day" in content
                    )
                    outcome.add_test_step(
                        f"GET {url}",
                        f"HTTP {resp.status} — VDP keywords found; contact={has_contact}, ack_timeline={has_ack}",
                        (
                            CheckResult.PASS
                            if has_contact and has_ack
                            else CheckResult.PARTIAL
                        ),
                    )
                    if has_contact:
                        outcome.add_evidence(
                            "has_contact", "Contact mechanism present in VDP ✓"
                        )
                    else:
                        outcome.add_issue("VDP may lack contact mechanism")
                    if has_ack:
                        outcome.add_evidence(
                            "has_ack", "Acknowledgement procedure mentioned ✓"
                        )
                    else:
                        outcome.add_issue(
                            "VDP lacks acknowledgement timeline (CSA requires within 3 working days)"
                        )
                    break
                else:
                    outcome.add_test_step(
                        f"GET {url}",
                        f"HTTP {resp.status} — no VDP keywords in content",
                        "INFO",
                    )
            except Exception as exc:
                outcome.add_test_step(
                    f"GET {vendor_url.rstrip('/')}{path}",
                    f"Error: {exc}",
                    CheckResult.SKIPPED,
                )
                continue

        if not found_vdp:
            outcome.add_issue(
                "No VDP page found at common paths — manual verification required"
            )
            outcome.add_evidence(
                "found_vdp",
                f"Checked {len(vdp_paths)} standard VDP paths on {vendor_url}",
            )
            outcome.add_test_step(
                f"VDP probe — {vendor_url}",
                f"Checked {len(vdp_paths)} paths — none returned VDP content",
                CheckResult.FAIL,
            )
            outcome.result = CheckResult.FAIL
        elif not outcome.issues:
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.PARTIAL

        outcome.add_remediation("Publish VDP at /.well-known/security.txt (RFC 9116)")
        outcome.add_remediation(
            "Include: contact email/form, acknowledgement SLA (≤3 working days)"
        )
        outcome.add_remediation("update procedures until resolution")

        return outcome
