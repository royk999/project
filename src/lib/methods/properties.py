from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState


class PropertiesRule(MethodRule):
    name = "Properties"
    """Exchange host/TPer communication properties without opening a session."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {"Properties": "list", "HostProperties": "list"},
            "status_codes": "SUCCESS",
        }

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
            errors.append(f"Properties failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # Capture the properties exchange for later analysis.
        state.history.append({"method": "Properties", "output": normalized_output})
