from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState


class NextRule(MethodRule):
    name = "Next"
    """Next iterates through table rows and returns a list of UIDs."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "list"}, "status_codes": "SUCCESS"}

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
            errors.append(f"Next failed: status {status}")
        return errors, []
