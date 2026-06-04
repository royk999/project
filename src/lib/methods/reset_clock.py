from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid
from ..uids import ObjectUID


class ResetClockRule(MethodRule):
    name = "ResetClock"
    """
    Logic:
        required_output_schema():
            require empty return_values and SUCCESS or clock failure statuses.
        _expected_status():
            propagate non-SUCCESS input status.
            invoking_id.uid must be valid and exactly ClockTime UID 0000040100000001.
            no method args are allowed.
            an active session id must exist.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty.
        apply_input_and_output():
            if input status was failing or output status is not SUCCESS, do nothing.
            set clock.kind to Timer.
            clear exact_time, set lag_time to 0, set monotonic_time to current device counter, and set trust_mode to Timer.
    """

    CLOCK_TIME_TABLE_UID = ObjectUID.CLOCK_TIME
    FAILURE_STATUSES = "FAIL|INVALID_PARAMETER|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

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
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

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
                errors.append("ResetClock output is missing status_codes")
            else:
                warnings.append("ResetClock output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"ResetClock status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("ResetClock return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        input_status = normalize_status_code(request.status_codes)
        if input_status and input_status != "SUCCESS":
            return
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        # Reset cached clock state to Timer mode.
        state.clock.kind = "Timer"
        state.clock.exact_time = None
        state.clock.lag_time = 0
        state.clock.monotonic_time = state.device.monotonic_counter
        state.clock.trust_mode = "Timer"
