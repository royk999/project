from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState


class GetFreeSpaceRule(MethodRule):
    name = "GetFreeSpace"
    """GetFreeSpace returns remaining capacity for each table."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"FreeSpace": "uinteger", "TableRows": "table_sizes"}, "status_codes": "SUCCESS"}

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"status_codes": "SUCCESS"}

    def validate_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        errors = []
        status = normalized_output.get("status_codes")
        if status and status != "SUCCESS":
            errors.append(f"GetFreeSpace failed: status {status}")
        return errors, []
