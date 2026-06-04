from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from ..uids import ACE_DEFAULT_EXPRESSIONS as KNOWN_ACE_EXPRESSIONS, ACE_NAME_TO_UID, AuthorityUID, TableUID
from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int


class GetPackageRule(MethodRule):
    name = "GetPackage"
    """
    Logic:
    - Accept only Purpose, WrappingKey, SigningKey, Date, and Log arguments.
      - Purpose is required.
      - If another argument name is present or Purpose is missing, the expected status is INVALID_PARAMETER.
    - Validate Purpose.
      - Parse Purpose as an integer.
      - Require a value from 1 through 32.
      - If parsing fails or the value is outside that range, the expected status is INVALID_PARAMETER.
    - Normalize the invoking UID and require it to be a supported credential.
      - Supported prefixes are C_PIN, C_RSA, C_AES, C_EC, and C_HMAC.
      - If the UID is invalid or has another prefix, the expected status is FAIL.
      - If the target credential is marked deleted, the expected status is FAIL.
      - If the credential is not present in state and is not a plausible preconfigured credential, the expected status is FAIL.
    - Validate WrappingKey when it is supplied.
      - Resolve the reference to a normalized UID.
      - Require it to be an existing, non-deleted credential.
      - Require it to be a key-operation credential, so C_PIN is not accepted as a wrapping key.
      - If the reference cannot be resolved, the expected status is INVALID_PARAMETER.
      - If the referenced credential is missing, deleted, or not usable for key operations, the expected status is FAIL.
    - Validate SigningKey when it is supplied using the same credential reference rules as WrappingKey.
      - SigningKey must resolve, exist, be non-deleted, and be usable for key operations.
      - Invalid references produce INVALID_PARAMETER, while missing or unsuitable credentials produce FAIL.
    - Require an active session.
      - If no session is active, the expected status is INVALID_PARAMETER.
    - Require an authenticated session.
      - If the active session is not authenticated, the expected status is NOT_AUTHORIZED.
    - Check access control for the target credential.
      - Evaluate the target credential ACL for this method name, using the method UID from the request when present.
      - If the ACL is unsatisfied, the expected status is NOT_AUTHORIZED.
    - Check access control for optional helper keys.
      - If WrappingKey is supplied, evaluate that key ACL for Encrypt.
      - If SigningKey is supplied, evaluate that key ACL for Sign.
      - If either helper-key ACL is unsatisfied, the expected status is NOT_AUTHORIZED.
    - If every check above passes, the expected status is SUCCESS.
    - Build expected output from the status.
      - On SUCCESS, expect return_values.Result to contain a package object.
      - On failure, expect no return values.
    - During validation, compare actual status against the expected status set.
      - If status is missing, emit an error or warning according to the rule configuration.
      - If status differs, emit a STATUS_MISMATCH.
      - On failure statuses, require return_values to be empty.
      - On SUCCESS, require Result or package data to be present and non-empty when it is a dict or list.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    ALLOWED_ARGS = {"purpose", "wrappingkey", "signingkey", "date", "log"}
    REQUIRED_ARGS = {"purpose"}
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    SID_AUTHORITY_UID = AuthorityUID.SID
    ACCESS_CONTROL_TABLE_UIDS = {TableUID.ACCESS_CONTROL, TableUID.LOCAL_ACCESS_CONTROL}
    CREDENTIAL_PREFIXES = {
        "0000000B",  # C_PIN
        "0000000C",  # C_RSA_1024
        "0000000D",  # C_RSA_2048
        "0000000E",  # C_AES_128
        "0000000F",  # C_AES_256
        "00000010",  # C_EC_160
        "00000011",  # C_EC_192
        "00000012",  # C_EC_224
        "00000013",  # C_EC_256
        "00000014",  # C_EC_384
        "00000015",  # C_EC_521
        "00000016",  # C_EC_163
        "00000017",  # C_EC_233
        "00000018",  # C_EC_283
        "00000019",  # C_HMAC_160
        "0000001A",  # C_HMAC_256
        "0000001B",  # C_HMAC_384
        "0000001C",  # C_HMAC_512
    }
    KEY_OPERATION_PREFIXES = CREDENTIAL_PREFIXES - {"0000000B"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "package"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: Optional[str]) -> bool:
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

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = name.lower()
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                if str(key).lower() == wanted:
                    return value
        return None

    def _all_arg_names(self, request: MethodInput) -> Set[str]:
        return {str(key).lower() for key in request.method.args.required} | {
            str(key).lower() for key in request.method.args.optional
        }

    def _clean_text(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, dict):
            for key in ("uid", "UID", "Name", "name", "ACE", "MethodID", "InvokingID"):
                if key in value:
                    return self._clean_text(value.get(key))
            return None
        text = str(value).strip()
        if not text:
            return None
        for marker in ("*", "("):
            if marker in text:
                text = text.split(marker, 1)[0].strip()
        return text or None

    def _name_key(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        return text.replace(" ", "").replace("_", "").replace("-", "").upper()

    def _uidref(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        uid = normalize_uid(text)
        return uid if self._valid_uid(uid) else None

    def _row_get(self, row: Optional[Dict[str, Any]], *keys: str) -> Any:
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

    def _credential_prefix(self, uid: Optional[str]) -> Optional[str]:
        if not self._valid_uid(uid):
            return None
        prefix = uid[:8]
        return prefix if prefix in self.CREDENTIAL_PREFIXES else None

    def _is_deleted(self, uid: str, state: OpalState) -> bool:
        for item in reversed(state.history):
            if item.get("method") in {"Delete", "DeleteRow"} and normalize_uid(item.get("deleted")) == uid:
                return True
        return False

    def _plausible_preconfigured_credential(self, uid: str) -> bool:
        prefix = self._credential_prefix(uid)
        suffix = uid[8:]
        if prefix is None or suffix == "00000000":
            return False
        if prefix == "0000000B":
            return suffix in {"00000001", "00008402"} or suffix[:4] in {"0001", "0003"}
        return suffix[:4] in {"0000", "0001"}

    def _credential_exists(self, uid: str, state: OpalState, *, allow_preconfigured: bool = True) -> bool:
        if state.find_key_by_uid(uid) is not None or state.find_row_by_uid(uid) is not None:
            return True

        table_uid = f"{uid[:8]}00000000"
        if state.find_table_by_uid(table_uid) is not None:
            return False

        return allow_preconfigured and self._plausible_preconfigured_credential(uid)

    def _reference_credential_status(self, value: Any, state: OpalState, *, require_key_operation: bool) -> Optional[str]:
        if value in (None, "", [], {}):
            return None

        uid = self._uidref(value)
        if not uid:
            return "INVALID_PARAMETER"

        prefix = self._credential_prefix(uid)
        if prefix is None or (require_key_operation and prefix not in self.KEY_OPERATION_PREFIXES):
            return "FAIL"
        if self._is_deleted(uid, state) or not self._credential_exists(uid, state):
            return "FAIL"
        return None

    def _purpose_status(self, request: MethodInput) -> Optional[str]:
        arg_names = self._all_arg_names(request)
        if arg_names - self.ALLOWED_ARGS:
            return "INVALID_PARAMETER"
        if not self.REQUIRED_ARGS <= arg_names:
            return "INVALID_PARAMETER"

        purpose = parse_int(self._arg(request, "Purpose"))
        if purpose is None or purpose < 1 or purpose > 32:
            return "INVALID_PARAMETER"
        return None

    def _method_ref_matches(self, value: Any, method_name: str, request_method_uid: Optional[str] = None) -> bool:
        requested_uid = normalize_uid(request_method_uid)
        uid = self._uidref(value)
        if uid and requested_uid:
            return uid == requested_uid
        key = self._name_key(value)
        return key == self._name_key(method_name)

    def _matching_invoking_uid(self, value: Any, uid: str) -> bool:
        ref = self._uidref(value)
        if ref:
            return ref == uid
        return self._name_key(value) == self._name_key(uid)

    def _acl_entries(self, value: Any) -> List[str]:
        entries: List[str] = []
        if value in (None, "", []):
            return entries
        if isinstance(value, dict):
            active = value.get("Active", value.get("active", True))
            if active in (False, 0, "0", "false", "False"):
                return entries
            for key in ("ACE", "ace", "UID", "uid", "Name", "name"):
                ace = self._ace_ref(value.get(key))
                if ace:
                    return [ace]
            for item in value.values():
                entries.extend(self._acl_entries(item))
            return entries
        if isinstance(value, list):
            for item in value:
                entries.extend(self._acl_entries(item))
            return entries

        text = self._clean_text(value)
        if text is None:
            return entries
        ace = self._ace_ref(text)
        if ace:
            return [ace]
        if "," in text:
            for part in text.split(","):
                entries.extend(self._acl_entries(part))
            return entries
        key = self._name_key(text)
        if key:
            return [key]
        return entries

    def _ace_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if not key:
            return None
        return ACE_NAME_TO_UID.get(key)

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid) if state.session.authenticated else None
        normalized = self._uidref(token)
        if normalized:
            if normalized == self.ANYBODY_AUTHORITY_UID:
                return True
            if authority and normalized == authority:
                return True
            if normalized.endswith("0000") and authority:
                return authority.startswith(normalized[:-4])
            return False

        key = self._name_key(token)
        if key and key.startswith("ACE"):
            if "ANYBODY" in key:
                return True
            if "SID" in key:
                return authority == self.SID_AUTHORITY_UID
            if "ADMIN" in key:
                return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
            if "USER" in key:
                return bool(authority and authority.startswith("000000090003"))
        if key == "ANYBODY":
            return True
        if key == "SID":
            return authority == self.SID_AUTHORITY_UID
        if key in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
        if key and key.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
        return False

    def _evaluate_boolean_expression(self, expr: Any, state: OpalState) -> bool:
        if expr in (None, ""):
            return False
        if isinstance(expr, dict):
            return any(self._evaluate_boolean_expression(value, state) for value in expr.values())
        if isinstance(expr, list):
            stack: List[bool] = []
            for item in expr:
                token = self._clean_text(item)
                key = self._name_key(token)
                if key in {"AND", "0"} and len(stack) >= 2:
                    right = stack.pop()
                    left = stack.pop()
                    stack.append(left and right)
                elif key in {"OR", "1"} and len(stack) >= 2:
                    right = stack.pop()
                    left = stack.pop()
                    stack.append(left or right)
                else:
                    stack.append(self._authority_matches(token or "", state))
            return bool(stack and stack[-1])

        text = str(expr).strip()
        if not text:
            return False
        if "*" in text:
            text = text.split("*", 1)[0].strip()
        normalized = text.replace("(", " ").replace(")", " ")
        or_parts = [part.strip() for part in normalized.split(" OR ")]
        for or_part in or_parts:
            and_parts = [part.strip() for part in or_part.split(" AND ")]
            if and_parts and all(self._authority_matches(part, state) for part in and_parts):
                return True
        return False

    def _ace_authenticated(self, ace_uid: str, state: OpalState) -> bool:
        found = state.find_row_by_uid(ace_uid)
        row = found[1] if found else None
        expr = self._row_get(row, "3", "03", "0x03", "BooleanExpr") if row else None
        if expr is None:
            expr = KNOWN_ACE_EXPRESSIONS.get(ace_uid)
        return self._evaluate_boolean_expression(expr, state)

    def _acl_satisfied(self, acl_value: Any, state: OpalState) -> bool:
        entries = self._acl_entries(acl_value)
        if not entries:
            return False
        return any(self._authority_matches(entry, state) or self._ace_authenticated(entry, state) for entry in entries)

    def _access_control_status(
        self,
        uid: str,
        method_name: str,
        state: OpalState,
        request_method_uid: Optional[str] = None,
    ) -> Optional[str]:
        for table in state.tables.values():
            table_uid = normalize_uid(table.uid)
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "01", "0x01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "0x02", "MethodID")
                if row_invoking is None or row_method is None:
                    continue
                if table_uid not in self.ACCESS_CONTROL_TABLE_UIDS and not (
                    self._matching_invoking_uid(row_invoking, uid)
                    and self._method_ref_matches(row_method, method_name, request_method_uid)
                ):
                    continue
                if not self._matching_invoking_uid(row_invoking, uid):
                    continue
                if not self._method_ref_matches(row_method, method_name, request_method_uid):
                    continue
                if not self._acl_satisfied(self._row_get(row, "4", "04", "0x04", "ACL"), state):
                    return "NOT_AUTHORIZED"
                return None
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        purpose_status = self._purpose_status(request)
        if purpose_status:
            return purpose_status

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if not self._credential_prefix(invoking_uid):
            return "FAIL"
        if self._is_deleted(invoking_uid, state):
            return "FAIL"
        if not self._credential_exists(invoking_uid, state):
            return "FAIL"

        wrapping_status = self._reference_credential_status(
            self._arg(request, "WrappingKey"),
            state,
            require_key_operation=True,
        )
        if wrapping_status:
            return wrapping_status

        signing_status = self._reference_credential_status(
            self._arg(request, "SigningKey"),
            state,
            require_key_operation=True,
        )
        if signing_status:
            return signing_status

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.authenticated:
            return "NOT_AUTHORIZED"

        ac_status = self._access_control_status(
            invoking_uid,
            self.name,
            state,
            normalize_uid(request.method.uid),
        )
        if ac_status:
            return ac_status

        wrapping_key = self._uidref(self._arg(request, "WrappingKey"))
        if wrapping_key:
            ac_status = self._access_control_status(wrapping_key, "Encrypt", state)
            if ac_status:
                return ac_status

        signing_key = self._uidref(self._arg(request, "SigningKey"))
        if signing_key:
            ac_status = self._access_control_status(signing_key, "Sign", state)
            if ac_status:
                return ac_status

        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}
        return {"return_values": {"Result": "package"}, "status_codes": "SUCCESS"}

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict):
            if "Result" in return_values:
                return return_values.get("Result") in (None, "", [], {})
            required = return_values.get("required")
            optional = return_values.get("optional")
            return required in (None, [], {}) and optional in (None, [], {})
        return False

    def _has_result(self, return_values: Any) -> bool:
        if isinstance(return_values, dict):
            if "Result" in return_values:
                return return_values.get("Result") not in (None, "", [], {})
            return bool(return_values)
        if isinstance(return_values, list):
            return bool(return_values)
        return return_values is not None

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
                errors.append("GetPackage output is missing status_codes")
            else:
                warnings.append("GetPackage output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"GetPackage status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("GetPackage failure return_values must be empty")
            return errors, warnings

        if not self._has_result(return_values):
            errors.append("GetPackage missing Result package")
        return errors, warnings
