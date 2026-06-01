from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState


class StartTrustedSessionRule(MethodRule):
    name = "StartTrustedSession"
    """StartTrustedSession begins the trusted session exchange."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "method": {"name": "SyncTrustedSession"},
            "return_values": "dict",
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
            errors.append(f"StartTrustedSession failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # Mark trusted exchange as successful for the current session.
        if normalized_output.get("status_codes") == "SUCCESS":
            state.session.authenticated = True
