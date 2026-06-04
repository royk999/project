from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState, LockingRangeState
from ..uids import AceUID, AuthorityUID, MethodUID, TableUID
from ..utils import normalize_uid, parse_int, column_key, values_equal


class GetRule(MethodRule):
    name = "Get"
    """
    Logic:
        required_output_schema():
            accept return_values.Result as typeOr and status SUCCESS or configured failure statuses.
        _expected_status():
            invoking_id.uid must normalize to a 16-hex UID; otherwise INVALID_PARAMETER.
            at least one active session id field must exist; otherwise INVALID_PARAMETER.
            classify byte tables by UID DataStore/MBR, invoking name DataStore/MBR, or invoking type ByteTable.
            _cellblock_status() then validates method UID and CellBlock shape.
            for byte tables:
                method UID may be absent, but if present must be Get UID 0000000600000016.
                CellBlock must not contain startColumn/endColumn.
                startRow/endRow, when present, must parse and be non-negative.
                endRow must not be less than startRow.
            for object rows:
                CellBlock must not contain Table/startRow/endRow.
                startColumn/endColumn, when both present, must not be reversed.
                startColumn/endColumn must not be negative.
                if cached table column count is known, requested columns must be within 0 <= col < columns.
            if target is DataStore, ACE 000000080003FC00 must be satisfied or status is NOT_AUTHORIZED.
            if target row is not cached:
                LockingInfo unauthenticated special case ending 0001 is INVALID_PARAMETER, other LockingInfo rows are NOT_AUTHORIZED.
                known prefixes 00000802/00000803/0000000B/00000205/00000009 are accepted as SUCCESS.
                otherwise expect FAIL.
            cached rows otherwise expect SUCCESS.
        expected_output():
            on non-SUCCESS status, expect empty return_values and that status.
            if UID is absent after normalization, expect empty Result.
            for byte tables, return cached row Bytes when present; otherwise empty Result.
            for object rows, derive requested columns from CellBlock.
            if no columns were requested, use all numeric cached row keys sorted by column id.
            if no cached row/columns exist, expect empty Result.
            otherwise expect Result.RowValues as column-key dictionaries using cached row values.
        validate_output():
            missing status is an error when SUCCESS is not allowed, otherwise a warning.
            present status must match one expected alternative.
            if actual status is not SUCCESS, return_values must be empty or Result empty.
            if expected Bytes is present, actual output must contain matching Bytes.
            if output returns Bytes while expected column values exist, warn and skip column validation.
            when expected column values exist, RowValues items must be dictionaries.
            for each expected column, warn if omitted and error if present but values_equal() differs.
            when no cached expectation exists, warn that no cached table state can validate output.
        apply_input_and_output():
            only run when output status is SUCCESS or missing.
            if invoking UID is missing, do nothing.
            for byte tables, extract Bytes; if absent do nothing, else cache row["bytes"] under the byte-table UID.
            for object rows, normalize returned RowValues to lower-case column keys.
            if no values are returned, do nothing.
            find or create the row for invoking UID, merge returned values into it, and save it.
            if invoking UID is a Locking row, sync RangeStart, RangeLength, RLE, WLE, RL, WL, and ActiveKey into state.locking.ranges.
    """
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN|RESPONSE_OVERFLOW"
    UNKNOWN_STATUS = "UNKNOWN"
    GET_METHOD_UID = MethodUID.GET
    DATASTORE_UID = TableUID.DATASTORE
    DATASTORE_GET_ACE_UID = AceUID.DATASTORE_GET_ALL
    MBR_UID = TableUID.MBR
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    SID_AUTHORITY_UID = AuthorityUID.SID

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "typeOr"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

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

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = name.lower()
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                if str(key).lower() == wanted:
                    return value
        return None

    def _cellblock_entries(self, request: MethodInput) -> List[Dict[str, Any]]:
        cellblock = self._arg(request, "Cellblock")
        if isinstance(cellblock, list):
            return [entry for entry in cellblock if isinstance(entry, dict)]
        if isinstance(cellblock, dict):
            return [cellblock]
        return []

    def _cellblock_value(self, request: MethodInput, *names: str) -> Any:
        wanted = {name.lower() for name in names}
        for entry in self._cellblock_entries(request):
            for key, value in entry.items():
                if str(key).lower() in wanted:
                    return value
        return None

    def _has_cellblock_value(self, request: MethodInput, *names: str) -> bool:
        return self._cellblock_value(request, *names) is not None or any(
            str(key).lower() in {name.lower() for name in names}
            for entry in self._cellblock_entries(request)
            for key in entry
        )

    def _extract_columns(self, request: MethodInput) -> List[int]:
        start_col = None
        end_col = None
        for entry in self._cellblock_entries(request):
            for key, value in entry.items():
                lowered = str(key).lower()
                if lowered in {"startcolumn", "0x03", "3"}:
                    start_col = parse_int(value)
                if lowered in {"endcolumn", "0x04", "4"}:
                    end_col = parse_int(value)
        if start_col is None or end_col is None:
            return []
        if end_col < start_col:
            return []
        return list(range(start_col, end_col + 1))

    def _extract_byte_range(self, request: MethodInput) -> Tuple[Optional[int], Optional[int]]:
        start_row = parse_int(self._cellblock_value(request, "startRow", "0x01", "1"))
        end_row = parse_int(self._cellblock_value(request, "endRow", "0x02", "2"))
        return start_row, end_row

    def _is_byte_table(self, request: MethodInput, uid: str) -> bool:
        name = str(request.invoking_id.name or "").replace(" ", "").replace("_", "").lower()
        inv_type = str(request.invoking_id.type or "").replace(" ", "").replace("_", "").lower()
        return uid in {self.DATASTORE_UID, self.MBR_UID} or name in {"datastore", "mbr"} or inv_type == "bytetable"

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

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid)
        text = str(token or "").strip().replace(" ", "").replace("_", "").replace("-", "").upper()
        normalized = normalize_uid(token)

        if normalized:
            if normalized in {self.ANYBODY_AUTHORITY_UID, AceUID.ANYBODY, AceUID.ANYBODY_GET_COMMONNAME}:
                return True
            if authority and normalized == authority:
                return True
            if normalized in {AceUID.ADMIN, AceUID.ADMINS_SET_COMMONNAME}:
                return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
            if normalized.startswith("000000080003"):
                return bool(authority and authority.startswith("000000090003"))
            return False

        if text == "ANYBODY":
            return True
        if text == "SID":
            return authority == self.SID_AUTHORITY_UID
        if text in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
        if text.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
        return False

    def _acl_entries(self, value: Any) -> List[Any]:
        if value in (None, "", []):
            return []
        if isinstance(value, dict):
            entries: List[Any] = []
            for item in value.values():
                entries.extend(self._acl_entries(item))
            return entries
        if isinstance(value, list):
            entries = []
            for item in value:
                entries.extend(self._acl_entries(item))
            return entries
        text = str(value)
        if " OR " in text.upper():
            return [part.strip() for part in text.replace(" or ", " OR ").split(" OR ") if part.strip()]
        return [part.strip() for part in text.split(",") if part.strip()]

    def _ace_satisfied(self, ace_uid: str, state: OpalState) -> bool:
        found = state.find_row_by_uid(ace_uid)
        if not found:
            return self._authority_matches("Admins", state)
        _, row = found
        entries = self._acl_entries(self._row_get(row, "3", "BooleanExpr", "booleanexpr"))
        if not entries:
            return False
        return any(self._authority_matches(entry, state) for entry in entries)

    def _cellblock_status(self, request: MethodInput, state: OpalState, invoking_uid: str, is_byte_table: bool) -> Optional[str]:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.GET_METHOD_UID:
            return "INVALID_PARAMETER"

        if is_byte_table:
            if self._has_cellblock_value(request, "startColumn", "endColumn", "0x03", "0x04", "3", "4"):
                return "INVALID_PARAMETER"
            start_row, end_row = self._extract_byte_range(request)
            if start_row is not None and start_row < 0:
                return "INVALID_PARAMETER"
            if end_row is not None and end_row < 0:
                return "INVALID_PARAMETER"
            if start_row is not None and end_row is not None and end_row < start_row:
                return "INVALID_PARAMETER"
            return None

        if self._has_cellblock_value(request, "Table", "startRow", "endRow", "0x00", "0x01", "0x02", "0", "1", "2"):
            return "INVALID_PARAMETER"

        columns = self._extract_columns(request)
        if not columns:
            start_col = parse_int(self._cellblock_value(request, "startColumn", "0x03", "3"))
            end_col = parse_int(self._cellblock_value(request, "endColumn", "0x04", "4"))
            if start_col is not None and end_col is not None and end_col < start_col:
                return "INVALID_PARAMETER"
            if (start_col is not None and start_col < 0) or (end_col is not None and end_col < 0):
                return "INVALID_PARAMETER"
            return None

        found = state.find_row_by_uid(invoking_uid)
        table = found[0] if found else None
        if table is not None and table.meta.columns is not None:
            if any(col < 0 or col >= table.meta.columns for col in columns):
                return "INVALID_PARAMETER"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"

        is_byte_table = self._is_byte_table(request, invoking_uid)
        cellblock_status = self._cellblock_status(request, state, invoking_uid, is_byte_table)
        if cellblock_status:
            return cellblock_status

        if invoking_uid == self.DATASTORE_UID:
            if not self._ace_satisfied(self.DATASTORE_GET_ACE_UID, state):
                return "NOT_AUTHORIZED"
            return "SUCCESS"

        found = state.find_row_by_uid(invoking_uid)
        if not found:
            if invoking_uid.startswith("00000801") and state.session.authenticated is False:
                return "INVALID_PARAMETER" if invoking_uid.endswith("0001") else "NOT_AUTHORIZED"
            if invoking_uid.startswith(("00000802", "00000803", "0000000B", "00000205", "00000009")):
                return "SUCCESS"
            return self.UNKNOWN_STATUS
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status == self.UNKNOWN_STATUS:
            return self.unknown_expected("target row is not cached and is not a built-in object prefix")
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}

        columns = self._extract_columns(request)
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return {"return_values": {"Result": {}}, "status_codes": "SUCCESS"}

        if self._is_byte_table(request, invoking_uid):
            found = state.find_row_by_uid(invoking_uid)
            bytes_value = self._row_get(found[1] if found else None, "bytes", "Bytes")
            if bytes_value is not None:
                return {"return_values": {"Result": {"Bytes": bytes_value}}, "status_codes": "SUCCESS"}
            return {"return_values": {"Result": {}}, "status_codes": "SUCCESS"}

        if not columns:
            found = state.find_row_by_uid(invoking_uid)
            if found:
                _, row = found
                columns = sorted(
                    parsed
                    for key in row
                    for parsed in [parse_int(str(key)[2:] if str(key).lower().startswith("0x") else key)]
                    if parsed is not None
                )
            if not columns:
                return {"return_values": {"Result": {}}, "status_codes": "SUCCESS"}

        found = state.find_row_by_uid(invoking_uid)
        if not found:
            return {"return_values": {"Result": {}}, "status_codes": "SUCCESS"}

        _, row = found
        row_values = []
        for col_id in columns:
            key = column_key(col_id)
            row_values.append({key: row.get(key)})

        return {"return_values": {"Result": {"RowValues": row_values}}, "status_codes": "SUCCESS"}

    def _extract_result(self, return_values: Any) -> Dict[str, Any]:
        if isinstance(return_values, dict) and "Result" in return_values:
            return return_values.get("Result") or {}
        if isinstance(return_values, list) and return_values:
            first = return_values[0]
            if isinstance(first, dict) and "Result" in first:
                return first.get("Result") or {}
            if isinstance(first, list):
                return {"RowValues": first}
        return {}

    def _normalize_return_values(self, return_values: Any) -> Dict[str, Any]:
        result = {}
        payload = self._extract_result(return_values)
        row_values = payload.get("RowValues") if isinstance(payload, dict) else None
        if not isinstance(row_values, list):
            if isinstance(return_values, list) and return_values and isinstance(return_values[0], list):
                row_values = return_values[0]
        if not isinstance(row_values, list):
            return result
        for item in row_values:
            if isinstance(item, dict):
                for k, v in item.items():
                    result[str(k).lower()] = v
        return result

    def _extract_bytes(self, return_values: Any) -> Any:
        payload = self._extract_result(return_values)
        if isinstance(payload, dict) and "Bytes" in payload:
            return payload.get("Bytes")
        if isinstance(return_values, list) and return_values:
            first = return_values[0]
            if isinstance(first, list) and first and not isinstance(first[0], dict):
                return first[0]
        return None

    def _has_invalid_row_value_items(self, return_values: Any) -> bool:
        payload = self._extract_result(return_values)
        row_values = payload.get("RowValues") if isinstance(payload, dict) else None
        if not isinstance(row_values, list):
            return False
        return any(not isinstance(item, dict) for item in row_values)

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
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
                errors.append("Get output is missing status_codes")
            else:
                warnings.append("Get output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Get status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        if status != "SUCCESS":
            if not self._return_values_empty(normalized_output.get("return_values")):
                errors.append("Get failure return_values must be empty")
            return errors, warnings

        expected_values = self._normalize_return_values(expected.get("return_values"))
        actual_values = self._normalize_return_values(normalized_output.get("return_values"))
        expected_bytes = self._extract_bytes(expected.get("return_values"))
        actual_bytes = self._extract_bytes(normalized_output.get("return_values"))

        if expected_bytes is not None:
            if actual_bytes is None:
                errors.append("Get missing Bytes result")
            elif not values_equal(expected_bytes, actual_bytes):
                errors.append("Get Bytes mismatch")
            return errors, warnings

        actual_payload = self._extract_result(normalized_output.get("return_values"))
        if isinstance(actual_payload, dict) and "Bytes" in actual_payload and expected_values:
            warnings.append("Get returned Bytes; column validation skipped")
            return errors, warnings

        if expected_values:
            if self._has_invalid_row_value_items(normalized_output.get("return_values")):
                errors.append("Get RowValues must be column/value dictionaries")
                return errors, warnings
            for key, exp_val in expected_values.items():
                if key not in actual_values:
                    warnings.append(f"Get omitted column {key}")
                    continue
                if not values_equal(exp_val, actual_values[key]):
                    errors.append(f"Get value mismatch for column {key}")
        else:
            warnings.append("No cached table state to validate Get output")

        return errors, warnings

    def _range_id_from_uid(self, uid: str) -> int | None:
        if not uid or len(uid) < 2:
            return None
        try:
            return int(uid[-2:], 16)
        except ValueError:
            return None

    def _sync_locking_range(self, uid: str, values: Dict[str, Any], state: OpalState) -> None:
        if not uid.startswith("00000802"):
            return
        lr_id = self._range_id_from_uid(uid)
        if lr_id is None:
            return

        lr = state.locking.ranges.get(lr_id) or LockingRangeState(lr_id=lr_id)
        if "3" in values or "0x03" in values:
            parsed = parse_int(values.get("3") or values.get("0x03"))
            if parsed is not None:
                lr.start_lba = parsed
        if "4" in values or "0x04" in values:
            parsed = parse_int(values.get("4") or values.get("0x04"))
            if parsed is not None:
                lr.length_lba = parsed
        if "5" in values or "0x05" in values:
            parsed = parse_int(values.get("5") or values.get("0x05"))
            if parsed is not None:
                lr.rle = parsed
        if "6" in values or "0x06" in values:
            parsed = parse_int(values.get("6") or values.get("0x06"))
            if parsed is not None:
                lr.wle = parsed
        if "7" in values or "0x07" in values:
            parsed = parse_int(values.get("7") or values.get("0x07"))
            if parsed is not None:
                lr.rl = parsed
        if "8" in values or "0x08" in values:
            parsed = parse_int(values.get("8") or values.get("0x08"))
            if parsed is not None:
                lr.wl = parsed
        if "a" in values or "0x0a" in values:
            active_key_uid = normalize_uid(values.get("a") or values.get("0x0a"))
            if active_key_uid:
                lr.active_key_uid = active_key_uid

        state.locking.ranges[lr_id] = lr

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return

        if self._is_byte_table(request, invoking_uid):
            bytes_value = self._extract_bytes(normalized_output.get("return_values"))
            if bytes_value is None:
                return
            table = state.get_or_create_table(invoking_uid)
            row = state.get_row_by_uid(table, invoking_uid) or {}
            row["bytes"] = bytes_value
            state.set_row_by_uid(table, invoking_uid, row)
            return

        values = self._normalize_return_values(normalized_output.get("return_values"))
        if not values:
            return

        found = state.find_row_by_uid(invoking_uid)
        if found:
            table, row = found
        else:
            table = state.get_or_create_table(invoking_uid)
            row = state.get_row_by_uid(table, invoking_uid) or {}

        for key, value in values.items():
            row[key] = value
        state.set_row_by_uid(table, invoking_uid, row)
        self._sync_locking_range(invoking_uid, values, state)
