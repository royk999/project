from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid, parse_int, values_equal
from ..uids import CommonUID, MethodUID


SESSION_MANAGER_UID = CommonUID.SMUID
SYNC_TRUSTED_SESSION_UID = MethodUID.SYNC_TRUSTED_SESSION
FAILURE_STATUSES = (
    "FAIL|INVALID_PARAMETER|NOT_AUTHORIZED|SP_BUSY|SP_FAILED|SP_DISABLED|"
    "SP_FROZEN|NO_SESSIONS_AVAILABLE|AUTHORITY_LOCKED_OUT"
)
EXPECTED_REQUIRED_ARGS = {"HostSessionID", "SPSessionID"}
EXPECTED_OPTIONAL_ARGS = {
    "SPResponse",
    "SPEncryptSessionKey",
    "SPIntegritySessionKey",
    "SignedHash",
}


class SyncTrustedSessionRule(MethodRule):
    name = "SyncTrustedSession"
    """
    Logic:
        required_output_schema():
            require return_values.required HostSessionID/SPSessionID.
            allow SPResponse, SPEncryptSessionKey, SPIntegritySessionKey, and SignedHash.
            allow SUCCESS plus failure/session/auth status alternatives.
        _expected_status():
            propagate non-SUCCESS input status.
            invoking_id.uid must be Session Manager UID 00000000000000FF.
            method.uid may be absent, but if present must be SyncTrustedSession UID 000000000000FF05.
            args may only contain the expected required and optional trusted-session fields.
            HostSessionID and SPSessionID must parse as integers.
            parsed IDs must match the current modeled session IDs, using numeric and hex-tolerant comparison.
            otherwise expect SUCCESS.
        expected_output():
            on non-SUCCESS expected status, expect empty return_values and that status.
            on SUCCESS, require only status_codes == SUCCESS and validate IDs separately.
        validate_output():
            missing status is an error when expected is not SUCCESS, otherwise a warning.
            present status must exactly equal expected status.
            if actual status is not SUCCESS, return_values must be empty or contain only HostSessionID/SPSessionID.
            on SUCCESS, extract IDs from nested or flat return_values.
            compare HostSessionID output to request HostSessionID with session-id tolerant equality.
            compare SPSessionID output to request SPSessionID the same way.
            HostSessionID and SPSessionID must both parse as integers.
        apply_input_and_output():
            if input status is failing, clear state.session and return.
            if output status is not SUCCESS, clear state.session and return.
            if request IDs do not match the active modeled session, do nothing.
            otherwise set state.session.authenticated = True.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {
                "required": {"HostSessionID": "uinteger", "SPSessionID": "uinteger"},
                "optional": {
                    "SPResponse": "bytes",
                    "SPEncryptSessionKey": "bytes",
                    "SPIntegritySessionKey": "bytes",
                    "SignedHash": "bytes",
                },
            },
            "status_codes": f"SUCCESS|{FAILURE_STATUSES}",
        }

    def _session_id_equal(self, expected: Any, actual: Any) -> bool:
        if values_equal(expected, actual):
            return True
        expected_int = parse_int(expected)
        actual_int = parse_int(actual)
        if expected_int is not None and isinstance(actual, str):
            actual_hex = parse_int("0x" + (normalize_uid(actual) or ""))
            if actual_hex == expected_int:
                return True
        if actual_int is not None and isinstance(expected, str):
            expected_hex = parse_int("0x" + (normalize_uid(expected) or ""))
            if expected_hex == actual_int:
                return True
        return False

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

    def _known_session_ids(self, state: OpalState) -> Tuple[Optional[int], Optional[int]]:
        host = state.session.host_session_id
        sp = state.session.sp_session_id
        if host is None:
            host = state.session.hsn
        if sp is None:
            sp = state.session.tsn
        return host, sp

    def _matches_active_session(self, request: MethodInput, state: OpalState) -> bool:
        host_in = self._arg(request, "HostSessionID")
        sp_in = self._arg(request, "SPSessionID")
        host, sp = self._known_session_ids(state)
        if parse_int(host_in) is None or parse_int(sp_in) is None or host is None or sp is None:
            return False
        return self._session_id_equal(host, host_in) and self._session_id_equal(sp, sp_in)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = self._input_status(request)
        if input_status:
            return input_status
        if normalize_uid(request.invoking_id.uid) != SESSION_MANAGER_UID:
            return "INVALID_PARAMETER"
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != SYNC_TRUSTED_SESSION_UID:
            return "INVALID_PARAMETER"
        if self._has_unknown_args(request):
            return "INVALID_PARAMETER"
        if parse_int(self._arg(request, "HostSessionID")) is None:
            return "INVALID_PARAMETER"
        if parse_int(self._arg(request, "SPSessionID")) is None:
            return "INVALID_PARAMETER"
        if not self._matches_active_session(request, state):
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
                errors.append("SyncTrustedSession output is missing status_codes")
            else:
                warnings.append("SyncTrustedSession output is missing status_codes")
        elif status != expected_status:
            errors.append(f"SyncTrustedSession status mismatch: expected {expected_status}, got {status}")

        actual_status = status or "SUCCESS"
        if actual_status != "SUCCESS":
            if not self._return_values_empty_or_ids_only(normalized_output):
                errors.append("SyncTrustedSession failure return_values must be empty or contain only session ids")
            return errors, warnings

        host_out, sp_out = self._extract_ids(request, normalized_output)
        host_in = self._arg(request, "HostSessionID")
        sp_in = self._arg(request, "SPSessionID")
        if host_out is not None and host_in is not None and not self._session_id_equal(host_in, host_out):
            errors.append("HostSessionID mismatch")
        if sp_out is not None and sp_in is not None and not self._session_id_equal(sp_in, sp_out):
            errors.append("SPSessionID mismatch")
        if parse_int(host_out) is None:
            errors.append("SyncTrustedSession missing HostSessionID")
        if parse_int(sp_out) is None:
            errors.append("SyncTrustedSession missing SPSessionID")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if self._input_status(request):
            state.session.clear()
            return
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS":
            state.session.clear()
            return
        if not self._matches_active_session(request, state):
            return
        state.session.authenticated = True
