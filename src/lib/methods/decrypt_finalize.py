from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class DecryptFinalizeRule(MethodRule):
    name = "DecryptFinalize"
    """DecryptFinalize closes a decryption stream and returns remaining bytes."""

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
        if uid and uid not in state.streams.decrypt:
            errors.append("DecryptFinalize called without an open decrypt stream")
        status = normalized_output.get("status_codes")
        if status and status != "SUCCESS":
            errors.append(f"DecryptFinalize failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # Close the decrypt stream for this credential.
        uid = normalize_uid(request.invoking_id.uid)
        if uid:
            state.streams.decrypt.discard(uid)
