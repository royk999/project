from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid


class EndSessionRule(MethodRule):
    name = "EndSession"
    """
    Logic:
        required_output_schema():
            require empty return_values and status SUCCESS, INVALID_PARAMETER, or FAIL.
        _expected_status():
            normalize request.status_codes.
            if input status exists and is not SUCCESS, propagate that status.
            if request contains a method UID or invoking UID, expect INVALID_PARAMETER.
            if any required or optional method args exist, expect INVALID_PARAMETER.
            if no active session field is set, expect INVALID_PARAMETER.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error when expected is not SUCCESS, otherwise a warning.
            present status must exactly equal the expected status.
            return_values must be None, [], or {}.
        apply_input_and_output():
            if the input step already carried a failing status, do nothing.
            treat missing output status as SUCCESS.
            if output status is not SUCCESS, do nothing.
            otherwise call state.session.clear().
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS|INVALID_PARAMETER|FAIL"}

    def _input_status(self, request: MethodInput) -> Optional[str]:
        status = normalize_status_code(request.status_codes)
        if status and status != "SUCCESS":
            return status
        return None

    def _has_active_session(self, state: OpalState) -> bool:
        return any(
            value is not None
            for value in (
                state.session.hsn,
                state.session.tsn,
                state.session.host_session_id,
                state.session.sp_session_id,
                state.session.sp_uid,
            )
        )

    def _has_unexpected_method_header(self, request: MethodInput) -> bool:
        return (
            normalize_uid(request.method.uid) is not None
            or normalize_uid(request.invoking_id.uid) is not None
        )

    def _has_args(self, request: MethodInput) -> bool:
        return bool(request.method.args.required or request.method.args.optional)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = self._input_status(request)
        if input_status:
            return input_status
        if self._has_unexpected_method_header(request) or self._has_args(request):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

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
            if expected_status != "SUCCESS":
                errors.append("EndSession output is missing status_codes")
            else:
                warnings.append("EndSession output is missing status_codes")
        elif status != expected_status:
            errors.append(f"EndSession status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("EndSession return_values must be empty")
        return errors, warnings

    def apply_input_and_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, Any],
        state: OpalState,
    ) -> None:
        if self._input_status(request):
            return
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS":
            return
        state.session.clear()
