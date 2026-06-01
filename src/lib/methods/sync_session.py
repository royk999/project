from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import parse_int


class SyncSessionRule(MethodRule):
    name = "SyncSession"
    """SyncSession is the TPer response to StartSession."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"status_codes": "SUCCESS"}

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
            errors.append(f"SyncSession failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # If this appears as an input step, keep session ids in sync for later checks.
        rv = normalized_output.get("return_values") or {}
        if isinstance(rv, dict):
            host = parse_int(rv.get("HostSessionID"))
            sp = parse_int(rv.get("SPSessionID"))
            if host is not None:
                state.session.hsn = host
            if sp is not None:
                state.session.tsn = sp
