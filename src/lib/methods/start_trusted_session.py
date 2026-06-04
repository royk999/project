from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .start_session import CHALLENGE_RESPONSE_OPERATIONS, StartSessionRule
from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import format_hex, normalize_status_code, normalize_uid, parse_int, values_equal
from ..uids import CommonUID, MethodUID


SESSION_MANAGER_UID = CommonUID.SMUID
START_TRUSTED_SESSION_UID = MethodUID.START_TRUSTED_SESSION
SYNC_TRUSTED_SESSION_UID = MethodUID.SYNC_TRUSTED_SESSION
SESSION_ID_HEX_CHARS = set("0123456789ABCDEF")
EXPECTED_REQUIRED_ARGS = {"HostSessionID", "SPSessionID"}
EXPECTED_OPTIONAL_ARGS = {
    "HostResponse",
    "HostEncryptSessionKey",
    "HostIntegritySessionKey",
    "SignedHash",
}


class StartTrustedSessionRule(MethodRule):
    name = "StartTrustedSession"
    """
    Logic:
        required_output_schema():
            expect a SyncTrustedSession method wrapper with UID 000000000000FF05.
            require HostSessionID/SPSessionID and allow SPResponse, SPEncryptSessionKey, SPIntegritySessionKey, SignedHash.
        _expected_status():
            propagate non-SUCCESS input status.
            invoking_id.uid must be Session Manager UID 00000000000000FF.
            method.uid may be absent, but if present must be StartTrustedSession UID 000000000000FF04.
            args may only contain HostSessionID, SPSessionID, HostResponse, HostEncryptSessionKey, HostIntegritySessionKey, SignedHash.
            HostSessionID and SPSessionID must parse as integers.
            parsed host/sp IDs must both match the active modeled session IDs, using host_session_id/sp_session_id with hsn/tsn fallback.
            if the session authority operation requires challenge response, HostResponse must be present.
            otherwise expect SUCCESS.
        expected_output():
            echo request HostSessionID/SPSessionID into a SyncTrustedSession response when they format as session IDs.
            use _expected_status() as the output status.
        validate_output():
            missing status is an error for non-SUCCESS expected status, otherwise a warning.
            present status must exactly equal expected status.
            output method name must be absent or SyncTrustedSession.
            output method UID must be absent or 000000000000FF05 after normalization.
            compare output HostSessionID with request HostSessionID using numeric/hex tolerant session-id comparison.
            compare output SPSessionID with request SPSessionID the same way.
            on SUCCESS, warn when either session id is missing.
            on failure, optional return data beyond session ids is an error, and parseable input IDs must be echoed.
        apply_input_and_output():
            if input status was failing, do nothing.
            if output status is not SUCCESS, clear state.session.
            if active-session IDs no longer match the request, do nothing.
            otherwise set state.session.authenticated = True.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "method": {
                "name": "SyncTrustedSession",
                "uid": SYNC_TRUSTED_SESSION_UID,
                "args": {
                    "required": {"HostSessionID": "uinteger", "SPSessionID": "uinteger"},
                    "optional": {
                        "SPResponse": "bytes",
                        "SPEncryptSessionKey": "bytes",
                        "SPIntegritySessionKey": "bytes",
                        "SignedHash": "bytes",
                    },
                },
            },
            "return_values": {
                "required": {"HostSessionID": "uinteger", "SPSessionID": "uinteger"},
                "optional": {
                    "SPResponse": "bytes",
                    "SPEncryptSessionKey": "bytes",
                    "SPIntegritySessionKey": "bytes",
                    "SignedHash": "bytes",
                },
            },
            "status_codes": "string",
        }

    def _format_session_id(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, str):
            normalized = normalize_uid(value)
            if normalized and all(char in SESSION_ID_HEX_CHARS for char in normalized):
                return normalized.rjust(8, "0")
        parsed = parse_int(value)
        if parsed is None:
            return None
        return format_hex(parsed, 8)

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

    def _sync_response(self, host: Any, sp: Any, status: str) -> Dict[str, Any]:
        required = {}
        host_hex = self._format_session_id(host)
        sp_hex = self._format_session_id(sp)
        if host_hex is not None and sp_hex is not None:
            required = {"HostSessionID": host_hex, "SPSessionID": sp_hex}
        return {
            "method": {
                "name": "SyncTrustedSession",
                "uid": SYNC_TRUSTED_SESSION_UID,
                "args": {"required": required, "optional": {}},
            },
            "return_values": {"required": required, "optional": {}},
            "status_codes": status,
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

    def _known_session_ids(self, state: OpalState) -> Tuple[Optional[int], Optional[int]]:
        host = state.session.host_session_id
        sp = state.session.sp_session_id
        if host is None:
            host = state.session.hsn
        if sp is None:
            sp = state.session.tsn
        return host, sp

    def _matches_active_session(self, request: MethodInput, state: OpalState) -> bool:
        host_in = parse_int(self._arg(request, "HostSessionID"))
        sp_in = parse_int(self._arg(request, "SPSessionID"))
        host, sp = self._known_session_ids(state)
        if host_in is None or sp_in is None or host is None or sp is None:
            return False
        return host_in == host and sp_in == sp

    def _host_response_required(self, state: OpalState) -> bool:
        authority = state.session.authority_uid
        if not authority:
            return False
        info = StartSessionRule()._authority_info(state, authority)
        return info.get("operation") in CHALLENGE_RESPONSE_OPERATIONS

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = self._input_status(request)
        if input_status:
            return input_status
        if normalize_uid(request.invoking_id.uid) != SESSION_MANAGER_UID:
            return "INVALID_PARAMETER"
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != START_TRUSTED_SESSION_UID:
            return "INVALID_PARAMETER"
        if self._has_unknown_args(request):
            return "INVALID_PARAMETER"
        if parse_int(self._arg(request, "HostSessionID")) is None:
            return "INVALID_PARAMETER"
        if parse_int(self._arg(request, "SPSessionID")) is None:
            return "INVALID_PARAMETER"
        if not self._matches_active_session(request, state):
            return "INVALID_PARAMETER"
        if self._host_response_required(state) and self._arg(request, "HostResponse") is None:
            return "INVALID_PARAMETER"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        host = self._arg(request, "HostSessionID")
        sp = self._arg(request, "SPSessionID")
        return self._sync_response(host, sp, self._expected_status(request, state))

    def _extract_ids(self, output: Dict[str, Any]) -> Tuple[Any, Any]:
        method = output.get("method") or {}
        method_args = (method.get("args") or {}).get("required") or {}
        rv = output.get("return_values") or {}
        if isinstance(rv, dict) and "required" in rv:
            return_values = rv.get("required") or {}
        elif isinstance(rv, dict):
            return_values = rv
        else:
            return_values = {}
        return (
            method_args.get("HostSessionID") or return_values.get("HostSessionID"),
            method_args.get("SPSessionID") or return_values.get("SPSessionID"),
        )

    def _extract_optional(self, output: Dict[str, Any]) -> Dict[str, Any]:
        method = output.get("method") or {}
        method_optional = (method.get("args") or {}).get("optional") or {}
        rv = output.get("return_values") or {}
        if isinstance(rv, dict) and "optional" in rv:
            rv_optional = rv.get("optional") or {}
        elif isinstance(rv, dict):
            rv_optional = {
                key: value
                for key, value in rv.items()
                if key not in {"HostSessionID", "SPSessionID", "required", "optional"}
            }
        else:
            rv_optional = {}
        combined = dict(rv_optional)
        combined.update(method_optional)
        return {key: value for key, value in combined.items() if value not in (None, {}, [])}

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
                errors.append("StartTrustedSession output is missing status_codes")
            else:
                warnings.append("StartTrustedSession output is missing status_codes")
        elif status != expected_status:
            errors.append(f"StartTrustedSession status mismatch: expected {expected_status}, got {status}")

        method = normalized_output.get("method") or {}
        if method and method.get("name") not in ("SyncTrustedSession", None):
            errors.append("StartTrustedSession output method is not SyncTrustedSession")
        method_uid = normalize_uid(method.get("uid"))
        if method_uid and method_uid != SYNC_TRUSTED_SESSION_UID:
            errors.append("StartTrustedSession SyncTrustedSession uid mismatch")

        host_out, sp_out = self._extract_ids(normalized_output)
        host_in = self._arg(request, "HostSessionID")
        sp_in = self._arg(request, "SPSessionID")
        if host_out is not None and host_in is not None and not self._session_id_equal(host_in, host_out):
            errors.append("HostSessionID mismatch")
        if sp_out is not None and sp_in is not None and not self._session_id_equal(sp_in, sp_out):
            errors.append("SPSessionID mismatch")

        actual_status = status or "SUCCESS"
        if actual_status == "SUCCESS":
            if host_out is None or sp_out is None:
                warnings.append("Missing session ids in SyncTrustedSession output")
        else:
            if self._extract_optional(normalized_output):
                errors.append("StartTrustedSession failure output must contain only session ids")
            if parse_int(host_in) is not None and host_out is None:
                errors.append("StartTrustedSession failure output is missing HostSessionID")
            if parse_int(sp_in) is not None and sp_out is None:
                errors.append("StartTrustedSession failure output is missing SPSessionID")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if self._input_status(request):
            return
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS":
            state.session.clear()
            return
        if not self._matches_active_session(request, state):
            return
        state.session.authenticated = True
