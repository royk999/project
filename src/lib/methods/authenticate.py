from __future__ import annotations

from typing import Dict, Tuple, Any

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState


class AuthenticateRule(MethodRule):
    name = "Authenticate"
    """Authenticate explicitly validates an authority within a session."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Success": "boolean", "Challenge": "bytes"}, "status_codes": "SUCCESS"}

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
            errors.append(f"Authenticate failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # If Success is true, mark the session as authenticated.
        rv = normalized_output.get("return_values") or {}
        if isinstance(rv, dict) and rv.get("Success") is True:
            state.session.authenticated = True
