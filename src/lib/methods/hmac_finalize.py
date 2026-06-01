from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class HMACFinalizeRule(MethodRule):
    name = "HMACFinalize"
    """HMACFinalize closes the HMAC stream and returns the digest."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "bytes"}, "status_codes": "SUCCESS"}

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
        uid = normalize_uid(request.invoking_id.uid)
        if uid and uid not in state.streams.hmac:
            errors.append("HMACFinalize called without an open HMAC stream")
        status = normalized_output.get("status_codes")
        if status and status != "SUCCESS":
            errors.append(f"HMACFinalize failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # Close the HMAC stream for this object.
        uid = normalize_uid(request.invoking_id.uid)
        if uid:
            state.streams.hmac.discard(uid)
