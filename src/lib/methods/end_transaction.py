from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..uids import MethodUID
from ..utils import normalize_status_code, normalize_uid, parse_int


class EndTransactionRule(MethodRule):
    name = "EndTransaction"
    """
    Logic:
        required_output_schema():
            require empty return_values and status SUCCESS, ABORT, INVALID_PARAMETER, TRANSACTION_FAILURE, or FAIL.
        _host_status():
            look for Status, TransactionStatus, then Code in required/optional args.
            if none parse as int, parse request.status_codes as int.
            if request.status_codes normalizes to a non-SUCCESS string, return 1.
            otherwise return 0.
        _structural_status():
            if method UID exists and is not 000000060000FF11, return INVALID_PARAMETER.
            if any argument name is not status/transactionstatus/code, return INVALID_PARAMETER.
            if no active session field exists, return INVALID_PARAMETER.
            if invoking UID and active session SP UID both exist but differ, return INVALID_PARAMETER.
        expected_output():
            if structural status exists, use it.
            else if state.transaction_depth <= 0, expect INVALID_PARAMETER.
            else if host_status is not 0, expect ABORT, TRANSACTION_FAILURE, or FAIL.
            else expect SUCCESS.
            always expect empty return_values.
        validate_output():
            missing status is an error when SUCCESS is not allowed, otherwise a warning.
            present status must match one of the expected alternatives.
            return_values must be None, [], or {}.
        apply_input_and_output():
            if structural validation fails or transaction depth is already zero, do nothing.
            treat missing output status as SUCCESS.
            only close a transaction for statuses in SUCCESS, ABORT, TRANSACTION_FAILURE, or FAIL.
            decrement depth by one without going below zero.
            append method/depth/host_status and outcome commit when host_status is 0 and output status is SUCCESS, otherwise abort.
    """
    END_TRANSACTION_UID = MethodUID.END_TRANSACTION
    FAILURE_STATUSES = "ABORT|INVALID_PARAMETER|TRANSACTION_FAILURE|FAIL"
    STATUS_ARGS = {"status", "transactionstatus", "code"}
    CLOSE_STATUSES = {"SUCCESS", "ABORT", "TRANSACTION_FAILURE", "FAIL"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = name.lower()
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                if str(key).lower() == wanted:
                    return value
        return None

    def _host_status(self, request: MethodInput) -> int:
        for name in ("Status", "TransactionStatus", "Code"):
            parsed = parse_int(self._arg(request, name))
            if parsed is not None:
                return parsed
        parsed = parse_int(request.status_codes)
        if parsed is not None:
            return parsed
        status = normalize_status_code(request.status_codes)
        if status and status != "SUCCESS":
            return 1
        return 0

    def _has_active_session(self, state: OpalState) -> bool:
        session = state.session
        return any(
            value is not None
            for value in (
                session.hsn,
                session.tsn,
                session.host_session_id,
                session.sp_session_id,
                session.sp_uid,
            )
        )

    def _has_unknown_args(self, request: MethodInput) -> bool:
        arg_names = {
            str(key).lower()
            for source in (request.method.args.required, request.method.args.optional)
            for key in source
        }
        return bool(arg_names - self.STATUS_ARGS)

    def _structural_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.END_TRANSACTION_UID:
            return "INVALID_PARAMETER"
        if self._has_unknown_args(request):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"

        invoking_uid = normalize_uid(request.invoking_id.uid)
        session_sp_uid = normalize_uid(state.session.sp_uid)
        if invoking_uid and session_sp_uid and invoking_uid != session_sp_uid:
            return "INVALID_PARAMETER"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        structural_status = self._structural_status(request, state)
        if structural_status:
            return structural_status
        if state.transaction_depth <= 0:
            return "INVALID_PARAMETER"
        if self._host_status(request) != 0:
            return "ABORT|TRANSACTION_FAILURE|FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def validate_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        errors = []
        warnings = []
        status = normalized_output.get("status_codes")
        expected_status = expected.get("status_codes", "SUCCESS")
        if status is None:
            if not self._status_matches("SUCCESS", expected_status):
                errors.append("EndTransaction output is missing status_codes")
            else:
                warnings.append("EndTransaction output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"EndTransaction status mismatch: expected {expected_status}, got {status}")

        if normalized_output.get("return_values") not in (None, [], {}):
            errors.append("EndTransaction return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if self._structural_status(request, state) or state.transaction_depth <= 0:
            return
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status not in self.CLOSE_STATUSES:
            return
        state.transaction_depth = max(state.transaction_depth - 1, 0)
        host_status = self._host_status(request)
        state.history.append(
            {
                "method": self.name,
                "depth": state.transaction_depth,
                "host_status": host_status,
                "outcome": "commit" if host_status == 0 and status == "SUCCESS" else "abort",
            }
        )
