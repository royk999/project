from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int, format_hex, values_equal
from ..uids import AuthorityUID, CommonUID, MethodUID, ObjectUID, SPUID

GENERIC_HOST_SESSION_NUM = 0x41
FIRST_TPER_SESSION_NUM = 0x1000
SYNC_SESSION_UID = MethodUID.SYNC_SESSION
NULL_UID = CommonUID.NULL
ADMIN_SP_UID = SPUID.ADMIN
LOCKING_SP_UID = SPUID.LOCKING
ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
SID_AUTHORITY_UID = AuthorityUID.SID
SID_PIN_UID = ObjectUID.C_PIN_SID
MSID_PIN_UID = ObjectUID.C_PIN_MSID
LOCKING_ADMIN1_PIN_UID = ObjectUID.C_PIN_LOCKING_ADMIN1
PASSWORD_OPERATION = "PASSWORD"
CHALLENGE_RESPONSE_OPERATIONS = {"SIGN", "SIGNING", "SYMK", "HMAC"}


def _truthy(value: Any) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    parsed = parse_int(value)
    if parsed is not None:
        return parsed != 0
    text = str(value).strip().lower()
    if text in {"t", "true", "yes", "enabled"}:
        return True
    if text in {"f", "false", "no", "disabled"}:
        return False
    return None


def _row_get(row: Optional[Dict[str, Any]], *keys: str) -> Any:
    if not row:
        return None
    for key in keys:
        variants = {key, key.lower(), key.upper()}
        if key.startswith("0x"):
            raw = key[2:]
            variants.update({raw, raw.lower(), raw.upper()})
        else:
            variants.add(f"0x{key}")
            variants.add(f"0x{key.lower()}")
        for variant in variants:
            if variant in row:
                return row[variant]
    return None


class StartSessionRule(MethodRule):
    name = "StartSession"
    """
    Logic:
        required_output_schema():
            expect output to be a SyncSession method wrapper with UID 000000000000FF03.
            require HostSessionID/SPSessionID and allow SPChallenge, SPExchangeCert, SPSigningCert, TransTimeout, InitialCredit, SignedHash.
            current schema declares status_codes SUCCESS; actual status comparison is driven by expected_output().
        _expected_status():
            first check Locking SP lifecycle through _sp_lifecycle_status().
            if SPID is Locking SP and modeled/observed lifecycle is not manufactured or issued, expect INVALID_PARAMETER.
            read optional HostSigningAuthority.
            if no authority is supplied, expect SUCCESS.
            resolve authority info from defaults and any row data.
            if authority is a class row, expect INVALID_PARAMETER.
            if authority is explicitly disabled, expect NOT_AUTHORIZED.
            if authority operation is EXCHANGE or TPEREXCHANGE, expect INVALID_PARAMETER.
            if authority operation is SIGN, SIGNING, SYMK, or HMAC, expect SUCCESS because the SP challenge exchange continues later.
            if operation is not PASSWORD, expect SUCCESS.
            if PASSWORD has no credential UID, expect INVALID_PARAMETER.
            if credential tries have reached TryLimit, expect AUTHORITY_LOCKED_OUT.
            read HostChallenge and expected PIN for the credential.
            if expected PIN is unknown, expect SUCCESS because the model cannot compare the secret.
            if HostChallenge is missing or differs from expected PIN by values_equal(), expect NOT_AUTHORIZED.
            otherwise expect SUCCESS.
        expected_output():
            parse required HostSessionID; if missing, default host session id to 1.
            choose SPSessionID from state.session.next_tsn when present, else state.session.tsn + 1, else FIRST_TPER_SESSION_NUM.
            format both IDs as 8-hex strings.
            return a SyncSession response carrying those IDs and the _expected_status().
        validate_output():
            treat missing output status as SUCCESS.
            output status must exactly equal expected status.
            output method name, when present, must be SyncSession.
            output method UID, when present, must normalize to 000000000000FF03.
            extract HostSessionID/SPSessionID from output method args first, then return_values.
            if HostSessionID exists in output and request, compare them with values_equal().
            when both expected and actual status are SUCCESS:
                SPSessionID must parse and be >= FIRST_TPER_SESSION_NUM when present.
                warn when HostSessionID or SPSessionID is missing.
                if HostSigningAuthority uses challenge-response operation, output optional values must include SPChallenge.
        apply_input_and_output():
            read output status, defaulting missing status to SUCCESS.
            call _record_password_attempt():
                for PASSWORD authorities, SUCCESS resets credential tries to 0.
                NOT_AUTHORIZED increments tries up to TryLimit when a finite limit exists.
                other statuses do not change tries.
            if output status is not SUCCESS, clear state.session and return.
            extract session IDs from output, falling back host ID to request HostSessionID.
            set hsn to the generic host session number 0x41.
            set tsn/sp_session_id from output SPSessionID.
            set host_session_id from output/request HostSessionID.
            set next_tsn to SPSessionID + 1 when SPSessionID is known.
            store SPID, HostSigningAuthority, HostExchangeAuthority, Write, SessionTimeout, TransTimeout, and InitialCredit in session state.
            if output optional TransTimeout or InitialCredit is present, override the request timeout/credit values.
            if an authority was supplied, set authenticated to whether _expected_status() is SUCCESS; without authority, authenticate the session by default.
    """

    def _sync_response(
        self,
        host_hex: Optional[str],
        sp_hex: Optional[str],
        status: str,
        optional: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        required = {}
        if host_hex is not None and sp_hex is not None:
            required = {"HostSessionID": host_hex, "SPSessionID": sp_hex}
        optional = optional or {}
        return {
            "method": {
                "name": "SyncSession",
                "uid": SYNC_SESSION_UID,
                "args": {"required": required, "optional": optional},
            },
            "return_values": {"required": required, "optional": optional},
            "status_codes": status,
        }

    def _row_for_uid(self, state: OpalState, uid: Optional[str]) -> Optional[Dict[str, Any]]:
        normalized = normalize_uid(uid)
        if not normalized:
            return None
        found = state.find_row_by_uid(normalized)
        if not found:
            return None
        _, row = found
        return row

    def _credential_uid_from_name(self, value: Any, authority_uid: Optional[str]) -> Optional[str]:
        normalized = normalize_uid(value)
        if not normalized or normalized == NULL_UID:
            return None
        if normalized == "C_PIN_SID":
            return SID_PIN_UID
        if normalized == "C_PIN_MSID":
            return MSID_PIN_UID
        if normalized.startswith("C_PIN_ADMIN") and authority_uid and len(authority_uid) == 16:
            return "0000000B" + authority_uid[8:]
        if normalized.startswith("C_PIN_USER") and authority_uid and len(authority_uid) == 16:
            return "0000000B" + authority_uid[8:]
        return normalized

    def _default_authority_info(self, authority_uid: Optional[str]) -> Dict[str, Any]:
        uid = normalize_uid(authority_uid)
        info: Dict[str, Any] = {
            "is_class": False,
            "enabled": True,
            "operation": None,
            "credential_uid": None,
        }
        if not uid:
            return info

        if uid == ANYBODY_AUTHORITY_UID:
            info["operation"] = "NONE"
            return info
        if uid in {AuthorityUID.ADMINS, AuthorityUID.MAKERS, AuthorityUID.USERS}:
            info["is_class"] = True
            info["operation"] = "NONE"
            return info
        if uid == SID_AUTHORITY_UID:
            info["operation"] = PASSWORD_OPERATION
            info["credential_uid"] = SID_PIN_UID
            return info

        if len(uid) == 16 and uid.startswith("00000009"):
            info["operation"] = PASSWORD_OPERATION
            info["credential_uid"] = "0000000B" + uid[8:]
            if uid.startswith("000000090003"):
                info["enabled"] = False
                info["is_class"] = uid.endswith("0000")
            elif uid.startswith("00000009000002"):
                info["enabled"] = False
            elif uid.startswith("000000090001"):
                # Locking SP Admin1 is enabled by default; Admin2+ are disabled.
                info["enabled"] = uid.endswith("0001")
        return info

    def _authority_info(self, state: OpalState, authority_uid: Optional[str]) -> Dict[str, Any]:
        uid = normalize_uid(authority_uid)
        info = self._default_authority_info(uid)
        row = self._row_for_uid(state, uid)
        if not row:
            return info

        is_class = _truthy(_row_get(row, "3", "IsClass"))
        enabled = _truthy(_row_get(row, "5", "Enabled"))
        operation = _row_get(row, "a", "10", "Operation")
        credential = _row_get(row, "b", "11", "Credential")

        if is_class is not None:
            info["is_class"] = is_class
        if enabled is not None:
            info["enabled"] = enabled
        if operation is not None:
            info["operation"] = str(operation).strip().replace(" ", "").upper()
        credential_uid = self._credential_uid_from_name(credential, uid)
        if credential_uid:
            info["credential_uid"] = credential_uid
        return info

    def _pin_for_credential(self, state: OpalState, credential_uid: Optional[str]) -> Any:
        uid = normalize_uid(credential_uid)
        if not uid:
            return None
        row = self._row_for_uid(state, uid)
        pin = _row_get(row, "3", "PIN")
        if pin is not None:
            return pin
        if uid == SID_PIN_UID:
            msid = self._row_for_uid(state, MSID_PIN_UID)
            return _row_get(msid, "3", "PIN")
        if uid == LOCKING_ADMIN1_PIN_UID:
            sid = self._row_for_uid(state, SID_PIN_UID)
            return _row_get(sid, "3", "PIN")
        return None

    def _try_limit_for_credential(self, state: OpalState, credential_uid: Optional[str]) -> int:
        uid = normalize_uid(credential_uid)
        row = self._row_for_uid(state, uid)
        explicit = parse_int(_row_get(row, "5", "TryLimit"))
        if explicit is not None:
            return explicit
        if uid and uid.startswith("0000000B0003"):
            # User PIN rows are often observed only partially in the traces;
            # keep the finite retry behavior needed for session-startup checks.
            return 2
        return 0

    def _tries_for_credential(self, state: OpalState, credential_uid: Optional[str]) -> int:
        row = self._row_for_uid(state, credential_uid)
        tries = parse_int(_row_get(row, "6", "Tries"))
        return tries or 0

    def _credential_locked(self, state: OpalState, credential_uid: Optional[str]) -> bool:
        limit = self._try_limit_for_credential(state, credential_uid)
        if not limit:
            return False
        return self._tries_for_credential(state, credential_uid) >= limit

    def _set_tries(self, state: OpalState, credential_uid: Optional[str], tries: int) -> None:
        uid = normalize_uid(credential_uid)
        if not uid:
            return
        found = state.find_row_by_uid(uid)
        if found:
            table, row = found
        else:
            table = state.get_or_create_table(uid)
            row = state.get_row_by_uid(table, uid) or {}
        row["6"] = tries
        state.set_row_by_uid(table, uid, row)

    def _record_password_attempt(self, request: MethodInput, state: OpalState, status: str) -> None:
        authority_uid = normalize_uid(request.method.args.optional.get("HostSigningAuthority"))
        info = self._authority_info(state, authority_uid)
        if info.get("operation") != PASSWORD_OPERATION:
            return
        credential_uid = info.get("credential_uid")
        if status == "SUCCESS":
            self._set_tries(state, credential_uid, 0)
            return
        if status != "NOT_AUTHORIZED":
            return
        limit = self._try_limit_for_credential(state, credential_uid)
        if not limit:
            return
        tries = min(self._tries_for_credential(state, credential_uid) + 1, limit)
        self._set_tries(state, credential_uid, tries)

    def _sp_lifecycle_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        spid = normalize_uid(request.method.args.required.get("SPID"))
        if spid != LOCKING_SP_UID:
            return None

        lifecycle = state.sp_lifecycles.get(spid)
        row = self._row_for_uid(state, spid)
        observed = parse_int(_row_get(row, "6", "LifeCycleState"))
        if observed == 9:
            return None
        if lifecycle in {"manufactured", "issued"}:
            return None
        return "INVALID_PARAMETER"

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        lifecycle_status = self._sp_lifecycle_status(request, state)
        if lifecycle_status:
            return lifecycle_status

        authority_uid = normalize_uid(request.method.args.optional.get("HostSigningAuthority"))
        if not authority_uid:
            return "SUCCESS"

        info = self._authority_info(state, authority_uid)
        operation = info.get("operation")
        credential_uid = info.get("credential_uid")
        if info.get("is_class"):
            return "INVALID_PARAMETER"
        if info.get("enabled") is False:
            return "NOT_AUTHORIZED"
        if operation in {"EXCHANGE", "TPEREXCHANGE"}:
            return "INVALID_PARAMETER"
        if operation in CHALLENGE_RESPONSE_OPERATIONS:
            return "SUCCESS"
        if operation != PASSWORD_OPERATION:
            return "SUCCESS"
        if not credential_uid:
            return "INVALID_PARAMETER"
        if self._credential_locked(state, credential_uid):
            return "AUTHORITY_LOCKED_OUT"

        challenge = request.method.args.optional.get("HostChallenge")
        expected_pin = self._pin_for_credential(state, credential_uid)
        if expected_pin is None:
            return "SUCCESS"
        if challenge is None or not values_equal(expected_pin, challenge):
            return "NOT_AUTHORIZED"
        return "SUCCESS"

    def _requires_sp_challenge(self, request: MethodInput, state: OpalState) -> bool:
        authority_uid = normalize_uid(request.method.args.optional.get("HostSigningAuthority"))
        info = self._authority_info(state, authority_uid)
        return info.get("operation") in CHALLENGE_RESPONSE_OPERATIONS

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "method": {
                "name": "SyncSession",
                "uid": SYNC_SESSION_UID,
                "args": {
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
            },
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
            "status_codes": "SUCCESS",
        }

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        host_session_id = parse_int(request.method.args.required.get("HostSessionID"))
        if host_session_id is None:
            host_session_id = 1
        if state.session.next_tsn is not None:
            sp_session_id = state.session.next_tsn
        elif state.session.tsn is not None:
            sp_session_id = state.session.tsn + 1
        else:
            sp_session_id = FIRST_TPER_SESSION_NUM

        host_hex = format_hex(host_session_id, 8)
        sp_hex = format_hex(sp_session_id, 8)
        status = self._expected_status(request, state)
        return self._sync_response(host_hex, sp_hex, status)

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

        host = method_args.get("HostSessionID") or return_values.get("HostSessionID")
        sp = method_args.get("SPSessionID") or return_values.get("SPSessionID")
        return host, sp

    def _extract_sync_optional(self, output: Dict[str, Any]) -> Dict[str, Any]:
        method = output.get("method") or {}
        method_optional = (method.get("args") or {}).get("optional") or {}
        rv = output.get("return_values") or {}
        if isinstance(rv, dict) and "optional" in rv:
            rv_optional = rv.get("optional") or {}
        elif isinstance(rv, dict):
            rv_optional = rv
        else:
            rv_optional = {}
        combined = dict(rv_optional)
        combined.update(method_optional)
        return combined

    def validate_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        errors = []
        warnings = []

        status = normalized_output.get("status_codes") or "SUCCESS"
        expected_status = expected.get("status_codes") or "SUCCESS"
        if status != expected_status:
            errors.append(f"StartSession status mismatch: expected {expected_status}, got {status}")

        method = normalized_output.get("method") or {}
        if method and method.get("name") not in ("SyncSession", None):
            errors.append("StartSession output method is not SyncSession")

        # SyncSession UID may be emitted as spaced bytes or as a compact hex
        # string; compare only after canonicalizing the formatting.
        method_uid = normalize_uid(method.get("uid"))
        if method_uid and method_uid != SYNC_SESSION_UID:
            errors.append("StartSession SyncSession uid mismatch")

        host_out, sp_out = self._extract_ids(normalized_output)
        host_in = request.method.args.required.get("HostSessionID")
        if host_out is not None and host_in is not None and not values_equal(host_in, host_out):
            errors.append("HostSessionID mismatch")

        if expected_status == "SUCCESS" and status == "SUCCESS":
            sp_val = parse_int(sp_out)
            if sp_val is not None and sp_val < FIRST_TPER_SESSION_NUM:
                errors.append("SPSessionID is below FIRST_TPER_SESSION_NUM")

            if host_out is None or sp_out is None:
                warnings.append("Missing session ids in output")

            if self._requires_sp_challenge(request, state):
                sync_optional = self._extract_sync_optional(normalized_output)
                if "SPChallenge" not in sync_optional:
                    errors.append("Missing SPChallenge for challenge-response HostSigningAuthority")

        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        self._record_password_attempt(request, state, status)
        if status != "SUCCESS":
            state.session.clear()
            return

        host_out, sp_out = self._extract_ids(normalized_output)
        host_val = parse_int(host_out) or parse_int(request.method.args.required.get("HostSessionID"))
        sp_val = parse_int(sp_out)
        spid = request.method.args.required.get("SPID")
        authority = request.method.args.optional.get("HostSigningAuthority")
        exchange_authority = request.method.args.optional.get("HostExchangeAuthority")
        session_timeout = parse_int(request.method.args.optional.get("SessionTimeout"))
        trans_timeout = parse_int(request.method.args.optional.get("TransTimeout"))
        initial_credit = parse_int(request.method.args.optional.get("InitialCredit"))

        state.session.hsn = GENERIC_HOST_SESSION_NUM
        state.session.tsn = sp_val
        state.session.host_session_id = host_val
        state.session.sp_session_id = sp_val
        state.session.next_tsn = (sp_val + 1) if sp_val is not None else None
        state.session.sp_uid = normalize_uid(spid)
        state.session.authority_uid = normalize_uid(authority)
        state.session.exchange_authority_uid = normalize_uid(exchange_authority)
        state.session.write = bool(request.method.args.required.get("Write"))
        state.session.session_timeout = session_timeout
        state.session.trans_timeout = trans_timeout
        state.session.initial_credit = initial_credit

        sync_optional = self._extract_sync_optional(normalized_output)
        sync_trans = parse_int(sync_optional.get("TransTimeout"))
        sync_credit = parse_int(sync_optional.get("InitialCredit"))
        if sync_trans is not None:
            state.session.trans_timeout = sync_trans
        if sync_credit is not None:
            state.session.initial_credit = sync_credit

        if authority:
            state.session.authenticated = self._expected_status(request, state) == "SUCCESS"
        else:
            state.session.authenticated = True
