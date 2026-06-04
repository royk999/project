from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid, parse_int
from ..uids import CommonUID

SESSION_MANAGER_UID = CommonUID.SMUID
EXPECTED_ARGS = {"RemoteSessionNumber", "LocalSessionNumber"}


class CloseSessionRule(MethodRule):
    name = "CloseSession"
    """
    Logic:
        required_output_schema():
            require empty return_values and a string status code.
        _expected_status():
            if request.status_codes normalizes to a non-SUCCESS input status, propagate it.
            invoking_id.uid must normalize to Session Manager UID 00000000000000FF; otherwise INVALID_PARAMETER.
            only RemoteSessionNumber and LocalSessionNumber are allowed as args; unknown args cause INVALID_PARAMETER.
            parse RemoteSessionNumber and LocalSessionNumber; if either is missing/unparseable, expect INVALID_PARAMETER.
            compute known host/sp session numbers from host_session_id/sp_session_id, falling back to hsn/tsn.
            if no host or SP session is known, expect SUCCESS only when the last history method is Revert or RevertSP; otherwise INVALID_PARAMETER.
            if a known host does not equal RemoteSessionNumber, expect INVALID_PARAMETER.
            if a known SP number does not equal LocalSessionNumber, expect INVALID_PARAMETER.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must exactly equal expected status.
            return_values must be None, [], or {}.
        apply_input_and_output():
            if input status is failing, do nothing.
            treat missing output status as SUCCESS.
            if output status is not SUCCESS, do nothing.
            if request session numbers do not match the active modeled session, do nothing.
            otherwise clear state.session.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "string"}

    def _input_status(self, request: MethodInput) -> Optional[str]:
        status = normalize_status_code(request.status_codes)
        if status and status != "SUCCESS":
            return status
        return None

    def _arg(self, request: MethodInput, name: str) -> Any:
        if name in request.method.args.required:
            return request.method.args.required.get(name)
        return request.method.args.optional.get(name)

    def _has_unknown_args(self, request: MethodInput) -> bool:
        required = set(request.method.args.required)
        optional = set(request.method.args.optional)
        return bool((required | optional) - EXPECTED_ARGS)

    def _recent_aborted_session(self, state: OpalState) -> bool:
        if not state.history:
            return False
        return state.history[-1].get("method") in {"Revert", "RevertSP"}

    def _known_session_numbers(self, state: OpalState) -> Tuple[Optional[int], Optional[int]]:
        host = state.session.host_session_id
        sp = state.session.sp_session_id
        if host is None:
            host = state.session.hsn
        if sp is None:
            sp = state.session.tsn
        return host, sp

    def _matches_active_session(self, request: MethodInput, state: OpalState) -> bool:
        remote = parse_int(self._arg(request, "RemoteSessionNumber"))
        local = parse_int(self._arg(request, "LocalSessionNumber"))
        host, sp = self._known_session_numbers(state)
        if host is not None and remote != host:
            return False
        if sp is not None and local != sp:
            return False
        return True

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = self._input_status(request)
        if input_status:
            return input_status

        if normalize_uid(request.invoking_id.uid) != SESSION_MANAGER_UID:
            return "INVALID_PARAMETER"
        if self._has_unknown_args(request):
            return "INVALID_PARAMETER"
        remote = parse_int(self._arg(request, "RemoteSessionNumber"))
        local = parse_int(self._arg(request, "LocalSessionNumber"))
        if remote is None or local is None:
            return "INVALID_PARAMETER"

        host, sp = self._known_session_numbers(state)
        if host is None and sp is None:
            return "SUCCESS" if self._recent_aborted_session(state) else "INVALID_PARAMETER"
        if not self._matches_active_session(request, state):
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
                errors.append("CloseSession output is missing status_codes")
            else:
                warnings.append("CloseSession output is missing status_codes")
        elif status != expected_status:
            errors.append(f"CloseSession status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("CloseSession return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # CloseSession terminates the active session state.
        if self._input_status(request):
            return
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS":
            return
        if not self._matches_active_session(request, state):
            return
        state.session.clear()
