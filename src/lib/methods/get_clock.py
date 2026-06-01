from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import parse_int


class GetClockRule(MethodRule):
    name = "GetClock"
    """GetClock returns current clock values and increments monotonic time."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {
                "Kind": "clock_kind",
                "ExactTime": "clock_time",
                "LagTime": "lag",
                "MonotonicTime": "uinteger",
            },
            "status_codes": "SUCCESS",
        }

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
            errors.append(f"GetClock failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # Update cached clock fields for later validations.
        values = self._extract_values(normalized_output)
        if not values:
            return
        state.clock.kind = values.get("Kind")
        state.clock.exact_time = values.get("ExactTime")
        state.clock.lag_time = values.get("LagTime")
        monotonic = parse_int(values.get("MonotonicTime"))
        if monotonic is not None:
            state.clock.monotonic_time = monotonic
            state.device.monotonic_counter = monotonic
