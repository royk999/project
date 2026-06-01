from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState, KeyState
from ..utils import normalize_uid


class GenKeyRule(MethodRule):
    name = "GenKey"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS"}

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
            errors.append(f"GenKey failed: status {status}")
        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("GenKey return_values must be empty")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return
        key = state.find_key_by_uid(invoking_uid)
        if not key:
            key = KeyState(uid=invoking_uid, version=0)
        key.version += 1
        key.updated_at_step = None
        state.keys[invoking_uid] = key
