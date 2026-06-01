from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState


class EndSessionRule(MethodRule):
    name = "EndSession"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "string"}

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS"}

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
            errors.append(f"EndSession failed: status {status}")
        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("EndSession return_values must be empty")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        state.session.clear()
