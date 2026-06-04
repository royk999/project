from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from ..uids import ACE_DEFAULT_EXPRESSIONS as KNOWN_ACE_EXPRESSIONS, ACE_NAME_TO_UID, KNOWN_TABLE_DESCRIPTOR_UIDS as REGISTRY_TABLE_DESCRIPTOR_UIDS, AuthorityUID, MethodUID, TableUID
from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState, TableState
from ..utils import normalize_status_code, normalize_uid, parse_int, values_equal


class GetFreeRowsRule(MethodRule):
    name = "GetFreeRows"
    """
    Logic:
        required_output_schema():
            require FreeRows uinteger plus SUCCESS or configured failure statuses.
        _expected_status():
            propagate non-SUCCESS input status from request.status_codes.
            method.uid may be absent, but if present must be GetFreeRows UID 0000000600000013.
            no method args are allowed.
            invoking_id.uid must be a valid UID.
            an active session id must exist.
            invoker must be a known/cached/plausible table or table descriptor; otherwise FAIL.
            AccessControl rows matching invoking table/descriptor and GetFreeRows must have satisfied ACL when present.
            otherwise expect SUCCESS.
        expected_output():
            on failure, expect empty return_values and failure status.
            on SUCCESS, if free rows are computable from cached table capacity or descriptor RowsFree, expect that FreeRows.
            if free rows are unknown, require only SUCCESS status.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            failure return_values must be empty.
            on SUCCESS, FreeRows must be present, parse, and be >= 0.
            if expected FreeRows is known, actual must values_equal() it.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            parse FreeRows; if missing or negative, do nothing.
            resolve table UID and descriptor UID for invoker.
            if table UID exists, create/get the table and set meta.rows = len(table.rows) + FreeRows.
            if descriptor UID exists, create/update Table descriptor row columns 0 and 8, and column 7 with table.meta.rows when known.
    """

    METHOD_UID = MethodUID.GET_FREE_ROWS
    TABLE_TABLE_UID = TableUID.TABLE
    TABLE_DESCRIPTOR_PREFIX = "00000001"
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    UNKNOWN_STATUS = "UNKNOWN"
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    SID_AUTHORITY_UID = AuthorityUID.SID
    KNOWN_TABLE_DESCRIPTOR_UIDS = REGISTRY_TABLE_DESCRIPTOR_UIDS

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"FreeRows": "uinteger"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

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

    def _all_arg_names(self, request: MethodInput) -> Set[str]:
        return {str(key).lower() for key in request.method.args.required} | {
            str(key).lower() for key in request.method.args.optional
        }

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
        if not self._valid_uid(uid) or uid[8:] != "00000000" or uid[:8] == "00000000":
            return None
        return f"{self.TABLE_DESCRIPTOR_PREFIX}{uid[:8]}"

    def _is_table_uid(self, uid: Optional[str]) -> bool:
        return bool(self._valid_uid(uid) and uid[:8] != "00000000" and uid[8:] == "00000000")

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
            return normalize_uid(table.uid)

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return None
        return self._descriptor_to_table_uid(invoking_uid) or (invoking_uid if self._is_table_uid(invoking_uid) else None)

    def _descriptor_uid_for_invoker(self, request: MethodInput, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return None
        if self._descriptor_to_table_uid(invoking_uid):
            return invoking_uid

        table_uid = self._table_uid_for_invoker(request, state)
        return self._descriptor_from_table_uid(table_uid)

    def _descriptor_row_for_invoker(self, request: MethodInput, state: OpalState) -> Optional[Dict[str, Any]]:
        descriptor_uid = self._descriptor_uid_for_invoker(request, state)
        if not descriptor_uid:
            return None
        found = state.find_row_by_uid(descriptor_uid)
        if found:
            _, row = found
            return row
        return None

    def _known_table_object(self, request: MethodInput, state: OpalState) -> bool:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return False
        if self._table_for_invoker(request, state) is not None:
            return True
        if self._descriptor_row_for_invoker(request, state) is not None:
            return True
        if invoking_uid in self.KNOWN_TABLE_DESCRIPTOR_UIDS:
            return True
        descriptor_uid = self._descriptor_from_table_uid(invoking_uid)
        return bool(descriptor_uid and descriptor_uid in self.KNOWN_TABLE_DESCRIPTOR_UIDS)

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

    def _method_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if key == "GETFREEROWS":
            return self.METHOD_UID
        return None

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
        return [key] if key else entries

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        normalized = self._uidref(token)
        authority = state.session.authority_uid if state.session.authenticated else None
        if normalized:
            if normalized == self.ANYBODY_AUTHORITY_UID:
                return True
            if authority and normalized == authority:
                return True
            if normalized.endswith("0000") and authority:
                return authority.startswith(normalized[:-4])
            return False

        key = self._name_key(token)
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
        return any(self._ace_authenticated(ace_uid, state) for ace_uid in entries)

    def _access_control_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        table_uid = self._table_uid_for_invoker(request, state)
        descriptor_uid = self._descriptor_uid_for_invoker(request, state)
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

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = normalize_status_code(request.status_codes)
        if input_status and input_status != "SUCCESS":
            return input_status

        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID:
            return "INVALID_PARAMETER"
        if self._all_arg_names(request):
            return "INVALID_PARAMETER"

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not self._known_table_object(request, state):
            return self.UNKNOWN_STATUS

        access_status = self._access_control_status(request, state)
        if access_status:
            return access_status
        return "SUCCESS"

    def _free_rows(self, request: MethodInput, state: OpalState) -> Optional[int]:
        table = self._table_for_invoker(request, state)
        if table is not None and table.meta.rows is not None:
            return max(table.meta.rows - len(table.rows), 0)

        descriptor = self._descriptor_row_for_invoker(request, state)
        free_rows = parse_int(self._row_get(descriptor, "8", "08", "0x08", "RowsFree"))
        if free_rows is not None:
            return max(free_rows, 0)

        rows = parse_int(self._row_get(descriptor, "7", "07", "0x07", "Rows"))
        if rows is not None and table is not None:
            return max(rows - len(table.rows), 0)
        return None

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status == self.UNKNOWN_STATUS:
            return self.unknown_expected("invoking table is not known from cached state")
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}

        free_rows = self._free_rows(request, state)
        if free_rows is None:
            return {"status_codes": "SUCCESS"}
        return {"return_values": {"FreeRows": free_rows}, "status_codes": "SUCCESS"}

    def _extract_free_rows(self, return_values: Any) -> Optional[int]:
        if isinstance(return_values, dict):
            if "FreeRows" in return_values:
                return parse_int(return_values.get("FreeRows"))
            if "required" in return_values or "optional" in return_values:
                for source in (return_values.get("required") or {}, return_values.get("optional") or {}):
                    if isinstance(source, dict) and "FreeRows" in source:
                        return parse_int(source.get("FreeRows"))
            for value in return_values.values():
                parsed = self._extract_free_rows(value)
                if parsed is not None:
                    return parsed
        if isinstance(return_values, list):
            for item in return_values:
                parsed = self._extract_free_rows(item)
                if parsed is not None:
                    return parsed
        return None

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict) and set(return_values) == {"FreeRows"}:
            return return_values.get("FreeRows") in (None, [], {})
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
                errors.append("GetFreeRows output is missing status_codes")
            else:
                warnings.append("GetFreeRows output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"GetFreeRows status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("GetFreeRows failure return_values must be empty")
            return errors, warnings

        actual_free_rows = self._extract_free_rows(return_values)
        if actual_free_rows is None or actual_free_rows < 0:
            errors.append("GetFreeRows missing valid FreeRows")
            return errors, warnings

        expected_free_rows = self._extract_free_rows(expected.get("return_values"))
        if expected_free_rows is not None and not values_equal(expected_free_rows, actual_free_rows):
            errors.append(f"GetFreeRows FreeRows mismatch: expected {expected_free_rows}, got {actual_free_rows}")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        free_rows = self._extract_free_rows(normalized_output.get("return_values"))
        if free_rows is None or free_rows < 0:
            return

        table_uid = self._table_uid_for_invoker(request, state)
        descriptor_uid = self._descriptor_uid_for_invoker(request, state)
        table = state.get_or_create_table(table_uid) if table_uid else None
        if table is not None:
            table.meta.rows = len(table.rows) + free_rows

        if not descriptor_uid:
            return
        table_table = state.get_or_create_table(self.TABLE_TABLE_UID)
        row = state.get_row_by_uid(table_table, descriptor_uid) or {}
        row["0"] = descriptor_uid
        row["8"] = free_rows
        if table is not None and table.meta.rows is not None:
            row["7"] = table.meta.rows
        state.set_row_by_uid(table_table, descriptor_uid, row)
