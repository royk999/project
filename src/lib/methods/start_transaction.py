from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..uids import MethodUID
from ..utils import normalize_status_code, normalize_uid, parse_int


class StartTransactionRule(MethodRule):
    name = "StartTransaction"
    """
    Logic:
        required_output_schema():
            require empty return_values and status SUCCESS, INVALID_PARAMETER, TRANSACTION_FAILURE, or FAIL.
        _host_status():
            look for Status, TransactionStatus, then Code in required/optional args.
            if none parse as int, parse request.status_codes as int.
            if request.status_codes normalizes to a non-SUCCESS string, return 1.
            if it normalizes to SUCCESS, return 0; otherwise return None.
        _structural_status():
            normalize request.method.uid.
            if it exists and is not 000000060000FF10, return INVALID_PARAMETER.
            if any argument name is not status/transactionstatus/code, return INVALID_PARAMETER.
            if no active session field is set, return INVALID_PARAMETER.
            normalize invoking_id.uid and state.session.sp_uid.
            if both exist and differ, return INVALID_PARAMETER.
            otherwise return None.
        expected_output():
            status is _structural_status() when structural validation fails, otherwise SUCCESS.
            always expect empty return_values.
        validate_output():
            if status_codes is missing and expected status is not compatible with SUCCESS, add missing-status error.
            if status_codes is missing but SUCCESS is acceptable, add a warning.
            if status_codes is present but not one of the expected alternatives, add a status mismatch error.
            if return_values is not None, [], or {}, add "return_values must be empty".
        apply_input_and_output():
            if structural validation fails, do nothing.
            if output status is missing, treat it as SUCCESS.
            if status is not SUCCESS, do nothing.
            otherwise increment state.transaction_depth by one and append method/depth/host_status to history.
    """
    START_TRANSACTION_UID = MethodUID.START_TRANSACTION
    FAILURE_STATUSES = "INVALID_PARAMETER|TRANSACTION_FAILURE|FAIL"
    STATUS_ARGS = {"status", "transactionstatus", "code"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = name.lower()
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                if str(key).lower() == wanted:
                    return value
        return None

    def _host_status(self, request: MethodInput) -> Optional[int]:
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
        if status == "SUCCESS":
            return 0
        return None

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
        if method_uid and method_uid != self.START_TRANSACTION_UID:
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
        return self._structural_status(request, state) or "SUCCESS"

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
                errors.append("StartTransaction output is missing status_codes")
            else:
                warnings.append("StartTransaction output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"StartTransaction status mismatch: expected {expected_status}, got {status}")

        if normalized_output.get("return_values") not in (None, [], {}):
            errors.append("StartTransaction return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if self._structural_status(request, state):
            return
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS":
            return
        state.transaction_depth += 1
        state.history.append(
            {"method": self.name, "depth": state.transaction_depth, "host_status": self._host_status(request)}
        )
