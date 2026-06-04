from __future__ import annotations

from typing import Dict, Tuple, Any

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int, values_equal
from ..uids import AuthorityUID, CommonUID, MethodUID, ObjectUID


THIS_SP_UID = CommonUID.THIS_SP
ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
SID_AUTHORITY_UID = AuthorityUID.SID
SID_PIN_UID = ObjectUID.C_PIN_SID
MSID_PIN_UID = ObjectUID.C_PIN_MSID
LOCKING_ADMIN1_PIN_UID = ObjectUID.C_PIN_LOCKING_ADMIN1
PASSWORD_OPERATION = "PASSWORD"
CHALLENGE_RESPONSE_OPERATIONS = {"SIGN", "SIGNING", "SYMK", "HMAC"}
UNAUTHENTICATABLE_OPERATIONS = {"EXCHANGE", "TPEREXCHANGE", "TPERSIGN"}


def _truthy(value: Any) -> bool | None:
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


def _row_get(row: Dict[str, Any] | None, *keys: str) -> Any:
    if not row:
        return None
    for key in keys:
        variants = {key, key.lower(), key.upper()}
        if key.startswith("0x"):
            raw = key[2:]
            variants.update({raw, raw.lower(), raw.upper()})
        else:
            variants.update({f"0x{key}", f"0x{key.lower()}"})
        for variant in variants:
            if variant in row:
                return row[variant]
    return None


class AuthenticateRule(MethodRule):
    name = "Authenticate"
    """
    Logic:
        required_output_schema():
            accept return_values containing Success boolean and/or Challenge bytes.
            allow status SUCCESS, NOT_AUTHORIZED, INVALID_PARAMETER, AUTHORITY_LOCKED_OUT, or FAIL.
        expected_output():
            invoking_id.uid must be ThisSP UID 0000000000000001, or if UID is absent invoking name must be THISSP/SP.
            if active session has no SP UID, expect NOT_AUTHORIZED with empty return_values.
            method.uid may be absent, but if present must be Authenticate UID 000000060000001C.
            only Authority and Proof args are allowed.
            Authority must normalize to a UID; otherwise INVALID_PARAMETER.
            resolve authority defaults, then overlay row fields IsClass, Enabled, Operation, Credential, Secure, Limit, Uses.
            if authority does not exist, expect INVALID_PARAMETER.
            if authority is a class row and there is no pending challenge for it, expect INVALID_PARAMETER.
            if Proof is supplied before a pending challenge and operation is not PASSWORD/NONE and authority is not Anybody, expect INVALID_PARAMETER.
            if authority use limit or credential TryLimit is exhausted, expect status AUTHORITY_LOCKED_OUT or SUCCESS with Success False.
            otherwise delegate to _expected_for_success_status().
        _expected_for_success_status():
            Anybody authority always expects Success True.
            if a pending challenge exists:
                if pending authority differs from requested Authority, expect Success False.
                if authority is class, disabled, or has unfulfilled Secure field, expect Success False.
                otherwise expect a boolean Success result because proof material cannot be fully predicted.
            if authority is disabled or Secure is unfulfilled, expect Success False.
            if operation is EXCHANGE, TPEREXCHANGE, or TPERSIGN, expect Success False.
            if operation is SIGN, SIGNING, SYMK, or HMAC, expect Challenge bytes.
            if operation is not PASSWORD, NONE, or absent, expect Success False.
            if operation is NONE or absent, expect Success True.
            if PASSWORD has no credential UID, expect Success False.
            if expected PIN is unknown, expect a boolean Success result.
            otherwise compare Proof with expected PIN using values_equal() and expect Success True or False.
        validate_output():
            missing status is an error when SUCCESS is not an allowed expected status, otherwise a warning.
            present status must match one of the expected status alternatives.
            if actual status is not SUCCESS, return_values must be empty.
            if expected does not constrain return_values, do not compare values.
            if expected Success is "boolean", actual return_values must contain a parseable boolean Success.
            if expected Success is True/False, actual Success must match exactly after truthy parsing.
            if expected Challenge is bytes, actual return_values must contain Challenge.
        apply_input_and_output():
            resolve output status, Authority, authority info, return_values, and credential UID.
            if status is not SUCCESS:
                if a pending challenge exists and status is INVALID_PARAMETER, append a history entry clearing pending challenge.
                then do not change authentication or tries.
            if return_values contains Challenge and Authority exists:
                append a history entry with pending_challenge_authority set to that Authority and return.
            parse Success from return_values.
            if Success is True:
                reset credential tries to 0 when a credential UID exists.
                set state.session.authenticated = True.
                set state.session.authority_uid to Authority when present, otherwise keep the existing authority.
                clear any pending challenge marker.
            if Success is False:
                for PASSWORD authorities with a credential and TryLimit, increment Tries by one up to TryLimit.
                clear any pending challenge marker.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {"Success": "boolean", "Challenge": "bytes"},
            "status_codes": "SUCCESS|NOT_AUTHORIZED|INVALID_PARAMETER|AUTHORITY_LOCKED_OUT|FAIL",
        }

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = name.lower()
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                if str(key).lower() == wanted:
                    return value
        return None

    def _all_arg_names(self, request: MethodInput) -> set[str]:
        return {str(key).lower() for key in request.method.args.required} | {
            str(key).lower() for key in request.method.args.optional
        }

    def _return_map(self, return_values: Any) -> Dict[str, Any]:
        if isinstance(return_values, dict):
            if "Result" in return_values:
                return self._return_map(return_values.get("Result"))
            return return_values
        if isinstance(return_values, list):
            merged: Dict[str, Any] = {}
            for item in return_values:
                if isinstance(item, dict):
                    merged.update(item)
            return merged
        return {}

    def _row_for_uid(self, state: OpalState, uid: Any) -> Dict[str, Any] | None:
        normalized = normalize_uid(uid)
        if not normalized:
            return None
        found = state.find_row_by_uid(normalized)
        if not found:
            return None
        _, row = found
        return row

    def _credential_uid_from_name(self, value: Any, authority_uid: str | None) -> str | None:
        normalized = normalize_uid(value)
        if not normalized or normalized in {"NULL", "NONE", "0000000000000000"}:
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

    def _default_authority_info(self, authority_uid: str | None) -> Dict[str, Any]:
        uid = normalize_uid(authority_uid)
        info: Dict[str, Any] = {
            "exists": False,
            "is_class": False,
            "enabled": True,
            "operation": None,
            "credential_uid": None,
        }
        if not uid:
            return info

        if uid == ANYBODY_AUTHORITY_UID:
            info.update({"exists": True, "operation": "NONE"})
            return info
        if uid in {AuthorityUID.ADMINS, AuthorityUID.MAKERS, AuthorityUID.USERS}:
            info.update({"exists": True, "is_class": True, "operation": "NONE"})
            return info
        if uid == SID_AUTHORITY_UID:
            info.update({"exists": True, "operation": PASSWORD_OPERATION, "credential_uid": SID_PIN_UID})
            return info
        if uid in {AuthorityUID.MAKER_SYMK, AuthorityUID.MAKER_PUK}:
            op = "SYMK" if uid.endswith("0004") else "SIGN"
            info.update({"exists": True, "operation": op})
            return info
        if uid in {AuthorityUID.TPER_SIGN, AuthorityUID.TPER_EXCH, AuthorityUID.ADMIN_EXCH}:
            op = "TPERSIGN" if uid.endswith("0007") else "TPEREXCHANGE" if uid.endswith("0008") else "EXCHANGE"
            info.update({"exists": True, "operation": op})
            return info

        if len(uid) == 16 and uid.startswith("00000009000002"):
            info.update({"exists": True, "enabled": False, "operation": PASSWORD_OPERATION})
            info["credential_uid"] = "0000000B" + uid[8:]
            return info
        if len(uid) == 16 and uid.startswith("000000090001"):
            info.update({"exists": True, "enabled": uid.endswith("0001"), "operation": PASSWORD_OPERATION})
            info["credential_uid"] = "0000000B" + uid[8:]
            return info
        if len(uid) == 16 and uid.startswith("000000090003"):
            info.update({
                "exists": True,
                "enabled": False,
                "is_class": uid.endswith("0000"),
                "operation": PASSWORD_OPERATION,
            })
            info["credential_uid"] = "0000000B" + uid[8:]
            return info

        return info

    def _authority_info(self, state: OpalState, authority_uid: Any) -> Dict[str, Any]:
        uid = normalize_uid(authority_uid)
        info = self._default_authority_info(uid)
        row = self._row_for_uid(state, uid)
        if not row:
            return info

        info["exists"] = True
        is_class = _truthy(_row_get(row, "3", "IsClass"))
        enabled = _truthy(_row_get(row, "5", "Enabled"))
        operation = _row_get(row, "a", "10", "Operation")
        credential = _row_get(row, "b", "11", "Credential")
        secure = _row_get(row, "6", "Secure")
        limit = parse_int(_row_get(row, "Limit"))
        uses = parse_int(_row_get(row, "Uses"))

        if is_class is not None:
            info["is_class"] = is_class
        if enabled is not None:
            info["enabled"] = enabled
        if operation is not None:
            info["operation"] = str(operation).strip().replace(" ", "").upper()
        credential_uid = self._credential_uid_from_name(credential, uid)
        if credential_uid:
            info["credential_uid"] = credential_uid
        if secure not in (None, "", "None", "NONE", 0, "0"):
            info["secure_unfulfilled"] = True
        if limit is not None:
            info["limit"] = limit
        if uses is not None:
            info["uses"] = uses
        return info

    def _pin_for_credential(self, state: OpalState, credential_uid: str | None) -> Any:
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

    def _try_limit_for_credential(self, state: OpalState, credential_uid: str | None) -> int:
        row = self._row_for_uid(state, credential_uid)
        limit = parse_int(_row_get(row, "5", "TryLimit"))
        return limit or 0

    def _tries_for_credential(self, state: OpalState, credential_uid: str | None) -> int:
        row = self._row_for_uid(state, credential_uid)
        tries = parse_int(_row_get(row, "6", "Tries"))
        return tries or 0

    def _credential_locked(self, state: OpalState, credential_uid: str | None) -> bool:
        limit = self._try_limit_for_credential(state, credential_uid)
        return bool(limit and self._tries_for_credential(state, credential_uid) >= limit)

    def _authority_locked(self, info: Dict[str, Any]) -> bool:
        limit = info.get("limit")
        uses = info.get("uses")
        return bool(limit and uses is not None and uses >= limit)

    def _set_tries(self, state: OpalState, credential_uid: str | None, tries: int) -> None:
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

    def _pending_challenge_authority(self, state: OpalState) -> str | None:
        for item in reversed(state.history):
            if item.get("method") == self.name and "pending_challenge_authority" in item:
                return item.get("pending_challenge_authority")
        return None

    def _clear_pending_challenge(self, state: OpalState) -> None:
        state.history.append({"method": self.name, "pending_challenge_authority": None})

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _success_result(self, success: bool) -> Dict[str, Any]:
        return {"return_values": {"Success": success}, "status_codes": "SUCCESS"}

    def _empty_result(self, status: str) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": status}

    def _expected_for_success_status(self, request: MethodInput, state: OpalState, info: Dict[str, Any]) -> Dict[str, Any]:
        authority_uid = normalize_uid(self._arg(request, "Authority"))
        operation = info.get("operation")
        credential_uid = info.get("credential_uid")
        proof = self._arg(request, "Proof")
        pending = self._pending_challenge_authority(state)

        if authority_uid == ANYBODY_AUTHORITY_UID:
            return self._success_result(True)
        if pending is not None:
            if pending != authority_uid:
                return self._success_result(False)
            if info.get("is_class") or info.get("enabled") is False or info.get("secure_unfulfilled"):
                return self._success_result(False)
            return {"return_values": {"Success": "boolean"}, "status_codes": "SUCCESS"}
        if info.get("enabled") is False or info.get("secure_unfulfilled"):
            return self._success_result(False)
        if operation in UNAUTHENTICATABLE_OPERATIONS:
            return self._success_result(False)
        if operation in CHALLENGE_RESPONSE_OPERATIONS:
            return {"return_values": {"Challenge": "bytes"}, "status_codes": "SUCCESS"}
        if operation not in (PASSWORD_OPERATION, "NONE", None):
            return self._success_result(False)
        if operation in ("NONE", None):
            return self._success_result(True)
        if not credential_uid:
            return self._success_result(False)

        expected_pin = self._pin_for_credential(state, credential_uid)
        if expected_pin is None:
            # The traces do not always reveal PIN material. In that case the
            # status and result shape are still checkable, but the boolean is not.
            return {"return_values": {"Success": "boolean"}, "status_codes": "SUCCESS"}
        return self._success_result(proof is not None and values_equal(expected_pin, proof))

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        invoking_name = (request.invoking_id.name or "").replace(" ", "").upper()
        if invoking_uid and invoking_uid != THIS_SP_UID:
            return self._empty_result("NOT_AUTHORIZED")
        if not invoking_uid and invoking_name not in {"THISSP", "SP"}:
            return self._empty_result("NOT_AUTHORIZED")
        if state.session.sp_uid is None:
            return self._empty_result("NOT_AUTHORIZED")

        if normalize_uid(request.method.uid) not in (None, MethodUID.AUTHENTICATE):
            return self._empty_result("INVALID_PARAMETER")

        allowed_args = {"authority", "proof"}
        if self._all_arg_names(request) - allowed_args:
            return self._empty_result("INVALID_PARAMETER")

        authority_uid = normalize_uid(self._arg(request, "Authority"))
        if not authority_uid:
            return self._empty_result("INVALID_PARAMETER")

        info = self._authority_info(state, authority_uid)
        pending = self._pending_challenge_authority(state)
        if not info.get("exists"):
            return self._empty_result("INVALID_PARAMETER")
        if info.get("is_class") and pending is None:
            return self._empty_result("INVALID_PARAMETER")
        if (
            pending is None
            and self._arg(request, "Proof") is not None
            and info.get("operation") not in {PASSWORD_OPERATION, "NONE", None}
            and authority_uid != ANYBODY_AUTHORITY_UID
        ):
            return self._empty_result("INVALID_PARAMETER")

        credential_uid = info.get("credential_uid")
        if self._authority_locked(info) or self._credential_locked(state, credential_uid):
            return {"return_values": {"Success": False}, "status_codes": "AUTHORITY_LOCKED_OUT|SUCCESS"}

        return self._expected_for_success_status(request, state, info)

    def _validate_return_values(
        self,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
    ) -> list:
        errors = []
        expected_status = expected.get("status_codes") or "SUCCESS"
        status = normalized_output.get("status_codes") or "SUCCESS"
        return_values = normalized_output.get("return_values")

        if status != "SUCCESS":
            if return_values not in (None, [], {}):
                errors.append("Authenticate failure return_values must be empty")
            return errors

        if not self._status_matches(status, expected_status):
            return errors

        expected_values = self._return_map(expected.get("return_values"))
        if not expected_values:
            return errors
        actual_values = self._return_map(return_values)

        expected_success = expected_values.get("Success")
        actual_success = _truthy(actual_values.get("Success"))
        if expected_success == "boolean":
            if "Success" not in actual_values or actual_success is None:
                errors.append("Authenticate missing boolean Success result")
        elif isinstance(expected_success, bool):
            if actual_success is not expected_success:
                errors.append(f"Authenticate Success mismatch: expected {expected_success}")

        if expected_values.get("Challenge") == "bytes" and "Challenge" not in actual_values:
            errors.append("Authenticate missing Challenge result")
        return errors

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
        expected_status = expected.get("status_codes") or "SUCCESS"
        if status is None:
            if not self._status_matches("SUCCESS", expected_status):
                errors.append("Authenticate output is missing status_codes")
            else:
                warnings.append("Authenticate output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Authenticate status mismatch: expected {expected_status}, got {status}")
        errors.extend(self._validate_return_values(normalized_output, expected))
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        authority_uid = normalize_uid(self._arg(request, "Authority"))
        info = self._authority_info(state, authority_uid)

        if status != "SUCCESS":
            if self._pending_challenge_authority(state) is not None and status == "INVALID_PARAMETER":
                self._clear_pending_challenge(state)
            return

        rv = normalized_output.get("return_values") or {}
        return_values = self._return_map(rv)
        credential_uid = info.get("credential_uid")

        if "Challenge" in return_values and authority_uid:
            state.history.append({"method": self.name, "pending_challenge_authority": authority_uid})
            return

        success = _truthy(return_values.get("Success"))
        if success is True:
            if credential_uid:
                self._set_tries(state, credential_uid, 0)
            state.session.authenticated = True
            state.session.authority_uid = authority_uid or state.session.authority_uid
            if self._pending_challenge_authority(state) is not None:
                self._clear_pending_challenge(state)
            return

        if success is False:
            if info.get("operation") == PASSWORD_OPERATION and credential_uid:
                limit = self._try_limit_for_credential(state, credential_uid)
                if limit:
                    tries = min(self._tries_for_credential(state, credential_uid) + 1, limit)
                    self._set_tries(state, credential_uid, tries)
            if self._pending_challenge_authority(state) is not None:
                self._clear_pending_challenge(state)
