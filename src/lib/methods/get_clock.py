from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid, parse_int
from ..uids import ObjectUID


class GetClockRule(MethodRule):
    name = "GetClock"
    """
    Logic:
        required_output_schema():
            require Kind, ExactTime, LagTime, MonotonicTime and SUCCESS or clock failure statuses.
        _expected_status():
            propagate non-SUCCESS input status.
            invoking_id.uid must be a valid UID and exactly ClockTime UID 0000040100000001.
            any method args cause INVALID_PARAMETER.
            an active session id must exist.
            otherwise expect SUCCESS.
        expected_output():
            on failure, expect empty return_values and failure status.
            on SUCCESS, require only status because clock values are read from output.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            failure return_values must be empty.
            on SUCCESS, extract values from flat/nested/list return_values.
            Kind, ExactTime, LagTime, and MonotonicTime must all be present.
            MonotonicTime must parse as integer.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            extract returned values; if empty, do nothing.
            store Kind, ExactTime, and LagTime in state.clock.
            if MonotonicTime parses, store it in both state.clock.monotonic_time and state.device.monotonic_counter.
    """

    CLOCK_TIME_TABLE_UID = ObjectUID.CLOCK_TIME
    FAILURE_STATUSES = "FAIL|INVALID_PARAMETER|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {
                "Kind": "clock_kind",
                "ExactTime": "clock_time",
                "LagTime": "lag",
                "MonotonicTime": "uinteger",
            },
            "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}",
        }

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: str | None) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _has_active_session(self, state: OpalState) -> bool:
        session = state.session
        return any(
            value is not None
            for value in (
                session.hsn,
                session.tsn,
                session.host_session_id,
                session.sp_session_id,
            )
        )

    def _has_args(self, request: MethodInput) -> bool:
        return bool(request.method.args.required or request.method.args.optional)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = normalize_status_code(request.status_codes)
        if input_status and input_status != "SUCCESS":
            return input_status

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if invoking_uid != self.CLOCK_TIME_TABLE_UID:
            return "FAIL"
        if self._has_args(request):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}
        return {"status_codes": "SUCCESS"}

    def _extract_values(self, normalized_output: Dict[str, Any]) -> Dict[str, Any]:
        rv = normalized_output.get("return_values") or {}
        if isinstance(rv, list) and rv:
            merged: Dict[str, Any] = {}
            for item in rv:
                if isinstance(item, dict):
                    merged.update(item)
            if merged:
                return merged
            if len(rv) >= 4:
                return {
                    "Kind": rv[0],
                    "ExactTime": rv[1],
                    "LagTime": rv[2],
                    "MonotonicTime": rv[3],
                }
        if isinstance(rv, dict):
            if "required" in rv or "optional" in rv:
                values = {}
                values.update(rv.get("required") or {})
                values.update(rv.get("optional") or {})
                return values
            return rv
        return {}

    def _return_values_empty(self, return_values: Any) -> bool:
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        return return_values in (None, [], {})

    def validate_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        errors = []
        warnings = []
        expected_status = expected.get("status_codes", "SUCCESS")
        status = normalized_output.get("status_codes")
        if status is None:
            if not self._status_matches("SUCCESS", expected_status):
                errors.append("GetClock output is missing status_codes")
            else:
                warnings.append("GetClock output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"GetClock status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        if status != "SUCCESS":
            if not self._return_values_empty(normalized_output.get("return_values")):
                errors.append("GetClock failure return_values must be empty")
            return errors, warnings

        values = self._extract_values(normalized_output)
        for key in ("Kind", "ExactTime", "LagTime", "MonotonicTime"):
            if key not in values:
                errors.append(f"GetClock missing {key}")
        if "MonotonicTime" in values and parse_int(values.get("MonotonicTime")) is None:
            errors.append("GetClock MonotonicTime must be an integer")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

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
