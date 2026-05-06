"""
checks.network.net_001_firewall_rules
=====================================================
NET-001  ·  Firewall ruleset review.

Input    : file upload — exported firewall ruleset (parsed list of rule dicts)
Depends  : (none)
Result   : PARTIAL (always — automated flags + mandatory manual justification review)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from core.base import AuditCheck
from core.enums import CheckResult, InputKind, Severity
from core.models import CheckOutcome, InputSpec

from routers.upload import file_registry


#class FileInputTestCheck(AuditCheck):
class ContextTestCheck():
    check_id = "TEST-002"
    title = "Test if uploaded firmware file is accessible"
    description = "N.A."
    category = "TEST"
    cls_level = 2
    severity = Severity.CRITICAL
    references = [
        "CLS(IoT) CCC SP-151-4 v1.2 (2025)",
        "CLS(IoT) CCC SP-151-5 v1.1 (2021)",
    ]

    input_specs = [
        InputSpec(
            name="firmware_bin_file_id",
            kind=InputKind.FILE_UPLOAD,
            description=("Test if firmware_bin_file_id can be resolved correctly"),
        )
    ]

    def execute(self, inputs: dict[str, Any]) -> CheckOutcome:
        outcome = self.new_outcome(inputs)
        file_path = inputs["firmware_bin_file_id"]

        if file_path:
            firmware_file = Path(file_path)
            file_size = firmware_file.stat().st_size
            outcome.add_evidence(
                "firmware_size_in_bytes", file_size, source=self.check_id
            )
            outcome.result = CheckResult.PASS
        else:
            outcome.result = CheckResult.FAIL

        return outcome
