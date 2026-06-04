from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid, parse_int, values_equal
from ..uids import CommonUID, MethodUID


SESSION_MANAGER_UID = CommonUID.SMUID
SYNC_SESSION_UID = MethodUID.SYNC_SESSION
FIRST_TPER_SESSION_NUM = 0x1000
FAILURE_STATUSES = (
    "FAIL|INVALID_PARAMETER|NOT_AUTHORIZED|SP_BUSY|SP_FAILED|SP_DISABLED|"
    "SP_FROZEN|AUTHORITY_LOCKED_OUT"
)
EXPECTED_REQUIRED_ARGS = {"HostSessionID", "SPSessionID"}
EXPECTED_OPTIONAL_ARGS = {
    "SPChallenge",
    "SPExchangeCert",
    "SPSigningCert",
    "TransTimeout",
    "InitialCredit",
    "SignedHash",
}


class SyncSessionRule(MethodRule):
    name = "SyncSession"
    """
    Logic:
        required_output_schema():
            require return_values.required HostSessionID/SPSessionID.
            allow optional SPChallenge, SPExchangeCert, SPSigningCert, TransTimeout, InitialCredit, and SignedHash.
            allow SUCCESS plus FAIL, INVALID_PARAMETER, NOT_AUTHORIZED, SP_* failures, and AUTHORITY_LOCKED_OUT.
        _expected_status():
            if request.status_codes has a non-SUCCESS input status, propagate it.
            invoking_id.uid must be Session Manager UID 00000000000000FF.
            method.uid may be absent, but if present must be SyncSession UID 000000000000FF03.
            required/optional args may only contain the expected session and optional sync fields.
            HostSessionID and SPSessionID must both parse as integers.
            SPSessionID must be >= FIRST_TPER_SESSION_NUM (0x1000).
            otherwise expect SUCCESS.
        expected_output():
            on non-SUCCESS expected status, expect empty return_values and that status.
            on SUCCESS, only require status_codes == SUCCESS; detailed IDs are validated separately.
        validate_output():
            missing status is an error for non-SUCCESS expected status, otherwise a warning.
            present status must equal expected status.
            if actual status is not SUCCESS:
                return_values must be empty or contain only HostSessionID/SPSessionID.
                then stop further ID validation.
            extract IDs from nested required/optional return_values or flat return_values.
            compare HostSessionID output against request HostSessionID when both are present using values_equal().
            compare SPSessionID output against request SPSessionID when both are present using values_equal().
            HostSessionID must parse as an integer.
            SPSessionID must parse as an integer and must be >= 0x1000.
        apply_input_and_output():
            if the input status was failing, clear state.session and return.
            if output status is missing, treat it as SUCCESS.
            if output status is not SUCCESS, clear state.session and return.
            extract HostSessionID/SPSessionID from output, falling back to request args.
            if HostSessionID parses, set session.hsn and session.host_session_id.
            if SPSessionID parses, set session.tsn, session.sp_session_id, and next_tsn = sp + 1.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {
                "required": {"HostSessionID": "uinteger", "SPSessionID": "uinteger"},
                "optional": {
                    "SPChallenge": "bytes",
                    "SPExchangeCert": "bytes",
                    "SPSigningCert": "bytes",
                    "TransTimeout": "uinteger",
                    "InitialCredit": "uinteger",
                    "SignedHash": "bytes",
                },
            },
            "status_codes": f"SUCCESS|{FAILURE_STATUSES}",
        }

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
        allowed = EXPECTED_REQUIRED_ARGS | EXPECTED_OPTIONAL_ARGS
        return bool((set(request.method.args.required) | set(request.method.args.optional)) - allowed)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = self._input_status(request)
        if input_status:
            return input_status

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if invoking_uid != SESSION_MANAGER_UID:
            return "INVALID_PARAMETER"

        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != SYNC_SESSION_UID:
            return "INVALID_PARAMETER"

        if self._has_unknown_args(request):
            return "INVALID_PARAMETER"

        host = parse_int(self._arg(request, "HostSessionID"))
        sp = parse_int(self._arg(request, "SPSessionID"))
        if host is None or sp is None:
            return "INVALID_PARAMETER"
        if sp < FIRST_TPER_SESSION_NUM:
            return "INVALID_PARAMETER"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}
        return {"status_codes": "SUCCESS"}

    def _extract_return_values(self, normalized_output: Dict[str, Any]) -> Dict[str, Any]:
        rv = normalized_output.get("return_values") or {}
        if isinstance(rv, dict) and ("required" in rv or "optional" in rv):
            values: Dict[str, Any] = {}
            values.update(rv.get("required") or {})
            values.update(rv.get("optional") or {})
            return values
        if isinstance(rv, dict):
            return rv
        return {}

    def _extract_ids(self, request: MethodInput, normalized_output: Dict[str, Any]) -> Tuple[Any, Any]:
        values = self._extract_return_values(normalized_output)
        return (
            values.get("HostSessionID", self._arg(request, "HostSessionID")),
            values.get("SPSessionID", self._arg(request, "SPSessionID")),
        )

    def _return_values_empty_or_ids_only(self, normalized_output: Dict[str, Any]) -> bool:
        rv = normalized_output.get("return_values")
        if rv in (None, [], {}):
            return True
        if isinstance(rv, dict) and ("required" in rv or "optional" in rv):
            if (rv.get("required") or {}) == {} and (rv.get("optional") or {}) == {}:
                return True
        values = self._extract_return_values(normalized_output)
        return bool(values) and set(values) <= EXPECTED_REQUIRED_ARGS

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
                errors.append("SyncSession output is missing status_codes")
            else:
                warnings.append("SyncSession output is missing status_codes")
        elif status != expected_status:
            errors.append(f"SyncSession status mismatch: expected {expected_status}, got {status}")

        actual_status = status or "SUCCESS"
        if actual_status != "SUCCESS":
            if not self._return_values_empty_or_ids_only(normalized_output):
                errors.append("SyncSession failure return_values must be empty or contain only session ids")
            return errors, warnings

        host_out, sp_out = self._extract_ids(request, normalized_output)
        host_in = self._arg(request, "HostSessionID")
        sp_in = self._arg(request, "SPSessionID")
        if host_out is not None and host_in is not None and not values_equal(host_in, host_out):
            errors.append("HostSessionID mismatch")
        if sp_out is not None and sp_in is not None and not values_equal(sp_in, sp_out):
            errors.append("SPSessionID mismatch")
        if parse_int(host_out) is None:
            errors.append("SyncSession missing HostSessionID")
        sp_val = parse_int(sp_out)
        if sp_val is None:
            errors.append("SyncSession missing SPSessionID")
        elif sp_val < FIRST_TPER_SESSION_NUM:
            errors.append("SPSessionID is below FIRST_TPER_SESSION_NUM")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # If this appears as an input step, keep session ids in sync for later checks.
        if self._input_status(request):
            state.session.clear()
            return
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS":
            state.session.clear()
            return

        host_raw, sp_raw = self._extract_ids(request, normalized_output)
        host = parse_int(host_raw)
        sp = parse_int(sp_raw)
        if host is not None:
            state.session.hsn = host
            state.session.host_session_id = host
        if sp is not None:
            state.session.tsn = sp
            state.session.sp_session_id = sp
            state.session.next_tsn = sp + 1
