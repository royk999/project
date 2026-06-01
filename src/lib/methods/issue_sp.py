from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int


class IssueSPRule(MethodRule):
    name = "IssueSP"
    """IssueSP creates a new SP and returns its UID and size."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"UID": "uid", "Size": "uinteger"}, "status_codes": "SUCCESS"}

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"status_codes": "SUCCESS"}

    def _extract_values(self, normalized_output: Dict[str, Any]) -> Dict[str, Any]:
        rv = normalized_output.get("return_values") or {}
        if isinstance(rv, list) and rv:
            for item in rv:
                if isinstance(item, dict):
                    return item
        if isinstance(rv, dict):
            return rv
        return {}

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
            errors.append(f"IssueSP failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if normalized_output.get("status_codes") not in (None, "SUCCESS"):
            return

        values = self._extract_values(normalized_output)
        uid = normalize_uid(values.get("UID"))
        size = parse_int(values.get("Size"))
        if uid:
            state.sp_lifecycles[uid] = "issued"
        state.history.append({"method": "IssueSP", "uid": uid, "size": size})
