from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from ..uids import ACE_DEFAULT_EXPRESSIONS as KNOWN_ACE_EXPRESSIONS, ACE_NAME_TO_UID, AuthorityUID, CommonUID, MethodUID, ObjectUID, TableUID
from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid, parse_int, values_equal


class GetFreeSpaceRule(MethodRule):
    name = "GetFreeSpace"
    """
    Logic:
        required_output_schema():
            require FreeSpace and TableRows shapes plus SUCCESS or configured failure statuses.
        _expected_status():
            propagate non-SUCCESS input status from request.status_codes.
            method.uid may be absent, but if present must be GetFreeSpace UID 0000000600000012.
            no method args are allowed.
            invoking_id.uid must be a valid UID and must equal ThisSP UID 0000000000000001.
            an active session id must exist.
            AccessControl rows matching ThisSP/current SP/invoker and GetFreeSpace must have satisfied ACL when present.
            otherwise expect SUCCESS.
        expected_output():
            on failure, expect empty return_values and failure status.
            on SUCCESS, include expected FreeSpace when SPInfo Size and SizeInUse are cached.
            include expected TableRows from Table descriptor RowsFree values and cached table capacities when available.
            if no cached values are known, require only SUCCESS status.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            failure return_values must be empty.
            on SUCCESS, FreeSpace must parse and be >= 0.
            TableRows must be present.
            non-empty TableRows must contain table/descriptor UIDs with non-negative row counts.
            if expected FreeSpace is known, actual FreeSpace must values_equal() it.
            for each expected TableRows entry, warn if omitted and error if count differs.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            if FreeSpace parses, append GetFreeSpace history with that value.
            parse TableRows into descriptor UID -> free rows.
            for each entry, create/update Table table descriptor row columns 0 and 8.
            if the corresponding table is cached, set table.meta.rows = len(table.rows) + free_rows.
    """

    METHOD_UID = MethodUID.GET_FREE_SPACE
    THIS_SP_UID = CommonUID.THIS_SP
    TABLE_TABLE_UID = TableUID.TABLE
    TABLE_DESCRIPTOR_PREFIX = "00000001"
    SPINFO_TABLE_UID = TableUID.SP_INFO
    SPINFO_ROW_UID = ObjectUID.SP_INFO
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    SID_AUTHORITY_UID = AuthorityUID.SID
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {"FreeSpace": "uinteger", "TableRows": "table_sizes"},
            "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}",
        }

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
        if key == "GETFREESPACE":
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
        candidates = {self.THIS_SP_UID}
        session_sp = normalize_uid(state.session.sp_uid)
        if session_sp:
            candidates.add(session_sp)
        if invoking_uid:
            candidates.add(invoking_uid)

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
        if invoking_uid != self.THIS_SP_UID:
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"

        access_status = self._access_control_status(request, state)
        if access_status:
            return access_status
        return "SUCCESS"

    def _extract_values(self, return_values: Any) -> Dict[str, Any]:
        if isinstance(return_values, dict):
            if "required" in return_values or "optional" in return_values:
                values: Dict[str, Any] = {}
                values.update(return_values.get("required") or {})
                values.update(return_values.get("optional") or {})
                return values
            return return_values
        if isinstance(return_values, list):
            values: Dict[str, Any] = {}
            for item in return_values:
                if isinstance(item, dict):
                    values.update(item)
            if values:
                return values
            if len(return_values) >= 2:
                return {"FreeSpace": return_values[0], "TableRows": return_values[1]}
        return {}

    def _extract_free_space(self, return_values: Any) -> Optional[int]:
        values = self._extract_values(return_values)
        return parse_int(values.get("FreeSpace"))

    def _table_rows_value(self, return_values: Any) -> Any:
        values = self._extract_values(return_values)
        return values.get("TableRows")

    def _extract_table_rows(self, value: Any) -> Dict[str, int]:
        rows: Dict[str, int] = {}

        def uid_from(item: Any) -> Optional[str]:
            uid = normalize_uid(item)
            if self._valid_uid(uid):
                return uid
            if isinstance(item, dict):
                for key in ("UID", "uid", "Table", "table", "TableUID", "table_uid", "Descriptor", "descriptor"):
                    if key in item:
                        uid = normalize_uid(item.get(key))
                        if self._valid_uid(uid):
                            return uid
            return None

        def count_from(item: Any) -> Optional[int]:
            count = parse_int(item)
            if count is not None:
                return count
            if isinstance(item, dict):
                for key in ("Rows", "rows", "FreeRows", "free_rows", "RowsFree", "rows_free", "Count", "count"):
                    if key in item:
                        return parse_int(item.get(key))
            return None

        def add(uid_value: Any, row_value: Any) -> None:
            uid = normalize_uid(uid_value)
            count = parse_int(row_value)
            if self._valid_uid(uid) and count is not None and count >= 0:
                rows[uid] = count

        def walk(item: Any) -> None:
            if item in (None, ""):
                return
            if isinstance(item, dict):
                if "required" in item or "optional" in item:
                    walk(item.get("required") or {})
                    walk(item.get("optional") or {})
                    return
                if "TableRows" in item:
                    walk(item.get("TableRows"))
                    return

                uid_value = None
                row_value = None
                for key in ("UID", "uid", "Table", "table", "TableUID", "table_uid", "Descriptor", "descriptor"):
                    if key in item:
                        uid_value = item.get(key)
                        break
                for key in ("Rows", "rows", "FreeRows", "free_rows", "RowsFree", "rows_free", "Count", "count"):
                    if key in item:
                        row_value = item.get(key)
                        break
                if uid_value is not None and row_value is not None:
                    add(uid_value, row_value)
                    return

                for key, nested in item.items():
                    if self._valid_uid(normalize_uid(key)) and not isinstance(nested, (dict, list)):
                        add(key, nested)
                    else:
                        walk(nested)
                return
            if isinstance(item, list):
                if len(item) == 2:
                    uid = uid_from(item[0]) or uid_from(item[1])
                    count = count_from(item[1])
                    if count is None or uid == uid_from(item[1]):
                        count = count_from(item[0])
                    if uid is not None and count is not None and count >= 0:
                        rows[uid] = count
                        return
                for nested in item:
                    walk(nested)

        walk(value)
        return rows

    def _is_table_uid(self, uid: Optional[str]) -> bool:
        return bool(self._valid_uid(uid) and uid[:8] != "00000000" and uid[8:] == "00000000")

    def _descriptor_from_table_uid(self, table_uid: Optional[str]) -> Optional[str]:
        if not self._is_table_uid(table_uid):
            return None
        return f"{self.TABLE_DESCRIPTOR_PREFIX}{table_uid[:8]}"

    def _descriptor_to_table_uid(self, descriptor_uid: Optional[str]) -> Optional[str]:
        if not self._valid_uid(descriptor_uid) or not descriptor_uid.startswith(self.TABLE_DESCRIPTOR_PREFIX):
            return None
        if descriptor_uid[8:] == "00000000":
            return None
        return f"{descriptor_uid[8:]}00000000"

    def _expected_table_rows(self, state: OpalState) -> Dict[str, int]:
        rows: Dict[str, int] = {}

        table_table = state.find_table_by_uid(self.TABLE_TABLE_UID)
        if table_table is not None:
            for row_uid, row in table_table.rows.items():
                if not isinstance(row, dict):
                    continue
                descriptor_uid = normalize_uid(self._row_get(row, "0", "00", "0x00", "UID") or row_uid)
                free_rows = parse_int(self._row_get(row, "8", "08", "0x08", "RowsFree"))
                if self._valid_uid(descriptor_uid) and free_rows is not None and free_rows >= 0:
                    rows[descriptor_uid] = free_rows

        for table in state.tables.values():
            table_uid = normalize_uid(table.uid)
            descriptor_uid = self._descriptor_from_table_uid(table_uid)
            if descriptor_uid is None or table.meta.rows is None:
                continue
            rows[descriptor_uid] = max(table.meta.rows - len(table.rows), 0)

        return rows

    def _expected_free_space(self, state: OpalState) -> Optional[int]:
        for table in state.tables.values():
            table_uid = normalize_uid(table.uid)
            for row_uid, row in table.rows.items():
                if not isinstance(row, dict):
                    continue
                name = self._name_key(self._row_get(row, "2", "02", "0x02", "Name"))
                if table_uid != self.SPINFO_TABLE_UID and normalize_uid(row_uid) != self.SPINFO_ROW_UID and name != "SPINFO":
                    continue
                size = parse_int(self._row_get(row, "3", "03", "0x03", "Size"))
                size_in_use = parse_int(self._row_get(row, "4", "04", "0x04", "SizeInUse"))
                if size is not None and size_in_use is not None and size >= size_in_use:
                    return size - size_in_use
        return None

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}

        return_values: Dict[str, Any] = {}
        free_space = self._expected_free_space(state)
        if free_space is not None:
            return_values["FreeSpace"] = free_space
        table_rows = self._expected_table_rows(state)
        if table_rows:
            return_values["TableRows"] = table_rows
        if return_values:
            return {"return_values": return_values, "status_codes": "SUCCESS"}
        return {"status_codes": "SUCCESS"}

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict):
            return all(value in (None, [], {}) for value in return_values.values())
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
                errors.append("GetFreeSpace output is missing status_codes")
            else:
                warnings.append("GetFreeSpace output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"GetFreeSpace status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("GetFreeSpace failure return_values must be empty")
            return errors, warnings

        actual_free_space = self._extract_free_space(return_values)
        if actual_free_space is None or actual_free_space < 0:
            errors.append("GetFreeSpace missing valid FreeSpace")

        table_rows_value = self._table_rows_value(return_values)
        if table_rows_value is None:
            errors.append("GetFreeSpace missing TableRows")
            return errors, warnings

        actual_table_rows = self._extract_table_rows(table_rows_value)
        if table_rows_value not in ([], {}) and not actual_table_rows:
            errors.append("GetFreeSpace TableRows must contain table UID row counts")

        expected_free_space = self._extract_free_space(expected.get("return_values"))
        if expected_free_space is not None and actual_free_space is not None:
            if not values_equal(expected_free_space, actual_free_space):
                errors.append(f"GetFreeSpace FreeSpace mismatch: expected {expected_free_space}, got {actual_free_space}")

        expected_table_rows = self._extract_table_rows(self._table_rows_value(expected.get("return_values")))
        for uid, expected_rows in expected_table_rows.items():
            if uid not in actual_table_rows:
                warnings.append(f"GetFreeSpace omitted TableRows entry {uid}")
                continue
            if not values_equal(expected_rows, actual_table_rows[uid]):
                errors.append(f"GetFreeSpace TableRows mismatch for {uid}")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        free_space = self._extract_free_space(normalized_output.get("return_values"))
        table_rows = self._extract_table_rows(self._table_rows_value(normalized_output.get("return_values")))
        if free_space is not None:
            state.history.append({"method": "GetFreeSpace", "FreeSpace": free_space})

        if not table_rows:
            return
        table_table = state.get_or_create_table(self.TABLE_TABLE_UID)
        for descriptor_uid, free_rows in table_rows.items():
            row = state.get_row_by_uid(table_table, descriptor_uid) or {}
            row["0"] = descriptor_uid
            row["8"] = free_rows
            state.set_row_by_uid(table_table, descriptor_uid, row)

            table_uid = self._descriptor_to_table_uid(descriptor_uid)
            table = state.find_table_by_uid(table_uid) if table_uid else None
            if table is not None:
                table.meta.rows = len(table.rows) + free_rows
