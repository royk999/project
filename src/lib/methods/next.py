from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState, TableState
from ..uids import (
    ACE_DEFAULT_EXPRESSIONS as KNOWN_ACE_EXPRESSIONS,
    ACE_NAME_TO_UID,
    KNOWN_TABLE_DESCRIPTOR_UIDS as REGISTRY_TABLE_DESCRIPTOR_UIDS,
    KNOWN_TABLE_UIDS as REGISTRY_TABLE_UIDS,
    AceUID,
    AuthorityUID,
    METHOD_NAME_TO_UID,
    MethodUID,
    TableUID,
)
from ..utils import normalize_status_code, normalize_uid, parse_int


class NextRule(MethodRule):
    name = "Next"
    """
    Logic:
        required_output_schema():
            accept return_values.Result as list and status SUCCESS or configured failure statuses.
        _expected_status():
            propagate non-SUCCESS input status from request.status_codes.
            method UID may be absent, but if present must be Next UID 0000000600000008.
            only Where and Count args are allowed.
            invoking UID must be a valid 16-hex UID.
            invoker must be a known/cached/plausible table or table descriptor; otherwise FAIL.
            byte tables MBR/DataStore are invalid for Next.
            Where, when present, must be a valid UID and must belong to the invoking table.
            Count, when present, must parse and be >= 0.
            an active session id must exist.
            if cached table exists and Where row is missing in that table, expect INVALID_PARAMETER.
            search AccessControl rows for matching InvokingID candidate and Next MethodID.
            if an ACL row is found but its ACE expression is not satisfied by current authority, expect NOT_AUTHORIZED.
            otherwise expect SUCCESS.
        expected_output():
            on non-SUCCESS, expect empty return_values and that status.
            if the table is not cached, expect only SUCCESS status.
            otherwise order cached row UIDs by table.rows order.
            start after Where when Where exists, or at the beginning otherwise.
            if Count is absent, expect all remaining UIDs; otherwise expect Count UIDs.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            failure return_values must be empty.
            on SUCCESS, return_values must contain Result.
            Result must be a list of uidrefs; invalid items cause an error.
            every returned UID must belong to the invoking table.
            if cached expected UIDs are known, compare length, then UID set, then ordering.
            ordering differences are warnings when the set and length match.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            extract returned UID list; if invalid, do nothing.
            resolve invoking table UID and cached table, creating the table if needed.
            for each returned UID, ensure a row exists with column "0" defaulting to that UID.
    """

    METHOD_UID = MethodUID.NEXT
    TABLE_DESCRIPTOR_PREFIX = "00000001"
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN|RESPONSE_OVERFLOW"
    UNKNOWN_STATUS = "UNKNOWN"
    BYTE_TABLE_UIDS = {TableUID.MBR, TableUID.DATASTORE}
    KNOWN_TABLE_DESCRIPTOR_UIDS = REGISTRY_TABLE_DESCRIPTOR_UIDS
    KNOWN_TABLE_UIDS = REGISTRY_TABLE_UIDS

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "list"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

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
        return text.replace(" ", "").upper()

    def _uidref(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        uid = normalize_uid(text)
        return uid if self._valid_uid(uid) else None

    def _method_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if not key:
            return None
        return METHOD_NAME_TO_UID.get(key)

    def _ace_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if not key:
            return None
        return ACE_NAME_TO_UID.get(key)

    def _matching_ref(self, left: Any, right: Any, *, method: bool = False) -> bool:
        if method:
            left_ref = self._method_ref(left)
            right_ref = self._method_ref(right)
        else:
            left_ref = self._uidref(left)
            right_ref = self._uidref(right)
        if left_ref and right_ref:
            return left_ref == right_ref
        left_name = self._name_key(left)
        right_name = self._name_key(right)
        return bool(left_name and right_name and left_name == right_name)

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

    def _descriptor_to_table_uid(self, uid: Optional[str]) -> Optional[str]:
        if not self._valid_uid(uid) or not uid.startswith(self.TABLE_DESCRIPTOR_PREFIX):
            return None
        if uid[8:] == "00000000":
            return None
        return f"{uid[8:]}00000000"

    def _descriptor_from_table_uid(self, uid: Optional[str]) -> Optional[str]:
        if not self._is_table_uid(uid):
            return None
        return f"{self.TABLE_DESCRIPTOR_PREFIX}{uid[:8]}"

    def _is_table_uid(self, uid: Optional[str]) -> bool:
        return bool(self._valid_uid(uid) and uid[:8] != "00000000" and uid[8:] == "00000000")

    def _row_belongs_to_table(self, row_uid: str, table_uid: Optional[str]) -> bool:
        if not self._valid_uid(row_uid) or not self._is_table_uid(table_uid):
            return False
        return f"{row_uid[:8]}00000000" == table_uid

    def _table_for_invoker(self, request: MethodInput, state: OpalState) -> Optional[TableState]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return None
        table = state.find_table_by_uid(invoking_uid)
        if table is not None:
            return table
        table_uid = self._descriptor_to_table_uid(invoking_uid)
        if table_uid:
            return state.find_table_by_uid(table_uid)
        return None

    def _table_uid_for_invoker(self, request: MethodInput, state: OpalState) -> Optional[str]:
        table = self._table_for_invoker(request, state)
        if table is not None:
            table_uid = normalize_uid(table.uid)
            return self._descriptor_to_table_uid(table_uid) or table_uid

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return None
        table_uid = self._descriptor_to_table_uid(invoking_uid)
        if table_uid:
            return table_uid
        if self._is_table_uid(invoking_uid):
            return invoking_uid
        return None

    def _known_table_object(self, request: MethodInput, state: OpalState) -> bool:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return False
        if self._table_for_invoker(request, state) is not None:
            return True
        if invoking_uid in self.KNOWN_TABLE_UIDS or invoking_uid in self.KNOWN_TABLE_DESCRIPTOR_UIDS:
            return True
        descriptor_uid = self._descriptor_from_table_uid(invoking_uid)
        return bool(descriptor_uid and descriptor_uid in self.KNOWN_TABLE_DESCRIPTOR_UIDS)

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
        for separator in (" OR ", ","):
            if separator in text:
                for part in text.split(separator):
                    entries.extend(self._acl_entries(part))
                return entries
        key = self._name_key(text)
        if key:
            return [key]
        return entries

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        normalized = self._uidref(token)
        authority = state.session.authority_uid if state.session.authenticated else None
        if normalized:
            if normalized == AuthorityUID.ANYBODY:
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
                return authority == AuthorityUID.SID
            if "ADMIN" in key:
                return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
            if "USER" in key:
                return bool(authority and authority.startswith("000000090003"))
        if key == "ANYBODY":
            return True
        if key == "SID":
            return authority == AuthorityUID.SID
        if key in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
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
        return any(self._ace_authenticated(ace_uid, state) for ace_uid in entries)

    def _access_control_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        table_uid = self._table_uid_for_invoker(request, state)
        descriptor_uid = self._descriptor_from_table_uid(table_uid)
        candidates = {uid for uid in (invoking_uid, table_uid, descriptor_uid) if uid}
        if not candidates:
            return None

        for table in state.tables.values():
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "01", "0x01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "0x02", "MethodID")
                if not any(self._matching_ref(row_invoking, candidate) for candidate in candidates):
                    continue
                if not self._matching_ref(row_method, self.METHOD_UID, method=True):
                    continue
                if not self._acl_satisfied(self._row_get(row, "4", "04", "0x04", "ACL"), state):
                    return "NOT_AUTHORIZED"
                return None
        return None

    def _where_uid(self, request: MethodInput) -> Optional[str]:
        if self._arg(request, "Where") is None:
            return None
        return normalize_uid(self._arg(request, "Where"))

    def _count(self, request: MethodInput) -> Optional[int]:
        if self._arg(request, "Count") is None:
            return None
        return parse_int(self._arg(request, "Count"))

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = normalize_status_code(request.status_codes)
        if input_status and input_status != "SUCCESS":
            return input_status

        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID:
            return "INVALID_PARAMETER"

        arg_names = self._all_arg_names(request)
        if arg_names - {"where", "count"}:
            return "INVALID_PARAMETER"

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if not self._known_table_object(request, state):
            return self.UNKNOWN_STATUS

        table_uid = self._table_uid_for_invoker(request, state)
        if table_uid in self.BYTE_TABLE_UIDS:
            return "INVALID_PARAMETER"

        where_value = self._arg(request, "Where")
        where_uid = self._where_uid(request)
        if where_value is not None and not self._valid_uid(where_uid):
            return "INVALID_PARAMETER"
        if where_uid and table_uid and not self._row_belongs_to_table(where_uid, table_uid):
            return "INVALID_PARAMETER"

        count_value = self._arg(request, "Count")
        count = self._count(request)
        if count_value is not None and (count is None or count < 0):
            return "INVALID_PARAMETER"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"

        table = self._table_for_invoker(request, state)
        if where_uid and table is not None and state.get_row_by_uid(table, where_uid) is None:
            return "INVALID_PARAMETER"

        access_status = self._access_control_status(request, state)
        if access_status:
            return access_status
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status == self.UNKNOWN_STATUS:
            return self.unknown_expected("invoking table is not known from cached state")
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}

        uids = self._expected_uids(request, state)
        if uids is None:
            return {"status_codes": "SUCCESS"}
        return {"return_values": {"Result": uids}, "status_codes": "SUCCESS"}

    def _ordered_row_uids(self, table: TableState) -> List[str]:
        return [uid for uid in (normalize_uid(value) for value in table.rows) if uid]

    def _expected_uids(self, request: MethodInput, state: OpalState) -> Optional[List[str]]:
        table = self._table_for_invoker(request, state)
        if table is None:
            return None

        uids = self._ordered_row_uids(table)
        where_uid = self._where_uid(request)
        if where_uid:
            try:
                start = uids.index(where_uid) + 1
            except ValueError:
                start = len(uids)
        else:
            start = 0

        count = self._count(request)
        if count is None:
            return uids[start:]
        return uids[start : start + count]

    def _extract_uid_list(self, return_values: Any) -> Tuple[bool, List[str], bool]:
        result = None
        has_result = False
        if isinstance(return_values, dict):
            if "Result" in return_values:
                result = return_values.get("Result")
                has_result = True
            elif "required" in return_values or "optional" in return_values:
                for source in (return_values.get("required") or {}, return_values.get("optional") or {}):
                    if isinstance(source, dict) and "Result" in source:
                        result = source.get("Result")
                        has_result = True
                        break
            elif not return_values:
                return True, [], True
        elif isinstance(return_values, list):
            result = return_values
            has_result = True

        if not has_result:
            return False, [], False
        if result in (None, {}, []):
            return True, [], result in ({}, [])
        if not isinstance(result, list):
            return True, [], False

        uids: List[str] = []
        valid = True
        for item in result:
            uid = self._uidref(item)
            if uid:
                uids.append(uid)
            else:
                valid = False
        return True, uids, valid

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict) and set(return_values) == {"Result"}:
            return return_values.get("Result") in (None, [], {})
        return False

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
                errors.append("Next output is missing status_codes")
            else:
                warnings.append("Next output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Next status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("Next failure return_values must be empty")
            return errors, warnings

        has_result, actual_uids, result_valid = self._extract_uid_list(return_values)
        if not has_result:
            errors.append("Next missing Result")
            return errors, warnings
        if not result_valid:
            errors.append("Next Result must be a list of uidrefs")
            return errors, warnings
        table_uid = self._table_uid_for_invoker(request, state)
        if table_uid and any(not self._row_belongs_to_table(uid, table_uid) for uid in actual_uids):
            errors.append("Next Result contains UID outside invoking table")
            return errors, warnings

        expected_has_result, expected_uids, expected_valid = self._extract_uid_list(expected.get("return_values"))
        if expected_has_result and expected_valid:
            if len(actual_uids) != len(expected_uids):
                errors.append(f"Next Result length mismatch: expected {len(expected_uids)}, got {len(actual_uids)}")
            elif set(actual_uids) != set(expected_uids):
                errors.append("Next Result UID set mismatch")
            elif actual_uids != expected_uids:
                warnings.append("Next Result ordering differs from cached table order")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        _, uids, result_valid = self._extract_uid_list(normalized_output.get("return_values"))
        if not result_valid:
            return

        table_uid = self._table_uid_for_invoker(request, state)
        if not table_uid:
            return
        table = self._table_for_invoker(request, state) or state.get_or_create_table(table_uid)
        for uid in uids:
            row = state.get_row_by_uid(table, uid) or {}
            row.setdefault("0", uid)
            state.set_row_by_uid(table, uid, row)
