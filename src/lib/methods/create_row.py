from __future__ import annotations

from typing import Any, Dict, Optional, Set, Tuple, List

from .base import MethodRule
from ..models import MethodInput
from ..state import LockingRangeState, OpalState, TableState
from ..uids import DescriptorUID, TableUID
from ..utils import normalize_uid, parse_int, values_equal


class CreateRowRule(MethodRule):
    name = "CreateRow"
    """
    Logic:
        required_output_schema():
            accept return_values.Result as a list of created row UIDs and SUCCESS or row-creation failure statuses.
        _expected_status():
            invoking_id.uid must exist.
            invoker must be a cached, table-UID, descriptor-with-name, or type-marked object table; otherwise FAIL.
            the only allowed arg is Row; any missing/extra arg gives INVALID_PARAMETER.
            normalize Row from RowValues, dict, or list into lower-case column keys.
            disallow known protected/core/byte/log/access-control/table names and UIDs.
            normalized row must be non-empty.
            if cached table schema/column count is known, numeric columns must be > 0 and < table.meta.columns; unknown non-schema names are invalid.
            for Locking table rows:
                RangeStart and RangeLength must parse and be non-negative.
                if device alignment granularity > 1, RangeStart must align relative to lowest_aligned_lba and RangeLength must align unless zero.
                nonzero ranges must not overlap existing non-global ranges.
            if cached table row capacity is full, return INSUFFICIENT_SPACE.
            if row values collide with existing rows on Name/CommonName/UID candidate sets, return UNIQUENESS_CONFLICT.
            an active session id must exist.
            session.write must be true, otherwise NOT_AUTHORIZED.
            otherwise expect SUCCESS.
        expected_output():
            on SUCCESS, require only status_codes SUCCESS and validate created UID Result from actual output.
            on failure, expect empty return_values and the failure status.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            failure return_values must be empty.
            on SUCCESS, output must include at least one created row UID in Result.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            resolve invoking table; if descriptor was used or table is missing, create/get the table UID.
            normalize request Row again.
            for each returned created UID, insert a copy of normalized row or fallback {"row_data": raw Row}.
            if created UID is a Locking range row, sync columns 3/4/5/6/7/8/a into state.locking.ranges.
    """

    FAILURE_STATUSES = (
        "NOT_AUTHORIZED|INVALID_PARAMETER|UNIQUENESS_CONFLICT|"
        "INSUFFICIENT_SPACE|INSUFFICIENT_ROWS|FAIL"
    )
    UNKNOWN_STATUS = "UNKNOWN"
    LOCKING_TABLE_UID = TableUID.LOCKING
    LOCKING_TABLE_DESCRIPTOR_UID = DescriptorUID.LOCKING
    DISALLOWED_TABLE_NAMES = {
        "table",
        "column",
        "methodid",
        "accesscontrol",
        "log",
        "loglist",
        "mbr",
        "datastore",
    }
    DISALLOWED_TABLE_UIDS = {
        TableUID.TABLE,  # Table
        TableUID.COLUMN,  # Column
        TableUID.METHOD_ID,  # MethodID
        TableUID.ACCESS_CONTROL,  # AccessControl
        TableUID.LOG,  # Log
        TableUID.LOG_LIST,  # LogList
        TableUID.MBR,  # MBR byte table
        TableUID.DATASTORE,  # DataStore byte table
        DescriptorUID.TABLE,  # Table descriptor row
        DescriptorUID.COLUMN,  # Column descriptor row in the core template
        DescriptorUID.METHOD_ID,  # MethodID descriptor row
        DescriptorUID.ACCESS_CONTROL,  # AccessControl descriptor row
        DescriptorUID.MBR,  # MBR descriptor row
        DescriptorUID.DATASTORE,  # DataStore descriptor row
    }

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "list"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _clean_name(self, value: Any) -> str:
        return str(value or "").replace(" ", "").replace("_", "").lower()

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

    def _row_get(self, row: Dict[str, Any] | None, *keys: str) -> Any:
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

    def _is_table_uid(self, uid: Optional[str]) -> bool:
        if not uid or len(uid) != 16:
            return False
        if any(ch not in "0123456789ABCDEF" for ch in uid):
            return False
        return uid[:8] != "00000000" and uid[8:] == "00000000"

    def _descriptor_to_table_uid(self, uid: Optional[str]) -> Optional[str]:
        if not uid or len(uid) != 16 or not uid.startswith("00000001"):
            return None
        return f"{uid[8:]}00000000"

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

    def _known_or_plausible_table(self, request: MethodInput, state: OpalState) -> bool:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid or len(invoking_uid) != 16:
            return False
        if self._table_for_invoker(request, state) is not None:
            return True
        if self._is_table_uid(invoking_uid):
            return True
        if self._descriptor_to_table_uid(invoking_uid) and self._clean_name(request.invoking_id.name):
            return True
        inv_type = self._clean_name(request.invoking_id.type)
        return inv_type in {"table", "objecttable"}

    def _unsupported_table_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        table = self._table_for_invoker(request, state)
        inv_name = self._clean_name(request.invoking_id.name)
        if inv_name in self.DISALLOWED_TABLE_NAMES:
            return "INVALID_PARAMETER"
        if invoking_uid in self.DISALLOWED_TABLE_UIDS:
            return "INVALID_PARAMETER"

        descriptor_uid = self._descriptor_to_table_uid(invoking_uid)
        if descriptor_uid in self.DISALLOWED_TABLE_UIDS:
            return "INVALID_PARAMETER"

        table_name = self._clean_name(self._row_get(next(iter(table.rows.values()), None), "1", "Name")) if table and table.rows else ""
        if table_name in self.DISALLOWED_TABLE_NAMES:
            return "INVALID_PARAMETER"

        inv_type = self._clean_name(request.invoking_id.type)
        if inv_type == "bytetable":
            return "INVALID_PARAMETER"
        return None

    def _invalid_columns(self, row: Dict[str, Any], table: Optional[TableState]) -> bool:
        if not row:
            return True

        allowed_schema = set(table.schema) if table is not None else set()
        numeric_keys = []
        for key in row:
            text = str(key).strip().lower()
            if text.startswith("0x"):
                text = text[2:]
            parsed = parse_int(text)
            if parsed is not None and text and all(ch in "0123456789abcdef" for ch in text):
                numeric_keys.append(parsed)
                continue
            if allowed_schema and text not in {schema_key.lower() for schema_key in allowed_schema}:
                return True

        if table is not None and table.meta.columns is not None:
            for col in numeric_keys:
                if col <= 0 or col >= table.meta.columns:
                    return True

        return False

    def _unique_conflict(self, row: Dict[str, Any], table: Optional[TableState]) -> bool:
        if table is None:
            return False

        candidate_sets = [
            ("1", "2", "3"),
            ("1", "2"),
            ("Name", "CommonName"),
            ("Name",),
        ]
        for existing in table.rows.values():
            for keys in candidate_sets:
                new_values = [self._row_get(row, key) for key in keys]
                if any(value is None for value in new_values):
                    continue
                old_values = [self._row_get(existing, key) for key in keys]
                if any(value is None for value in old_values):
                    continue
                if all(values_equal(new_value, old_value) for new_value, old_value in zip(new_values, old_values)):
                    return True
        return False

    def _table_full(self, table: Optional[TableState]) -> bool:
        if table is None:
            return False
        capacity = table.meta.rows
        return capacity is not None and capacity > 0 and len(table.rows) >= capacity

    def _is_locking_table_invoker(self, request: MethodInput, state: OpalState) -> bool:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if invoking_uid in {self.LOCKING_TABLE_UID, self.LOCKING_TABLE_DESCRIPTOR_UID}:
            return True
        if self._clean_name(request.invoking_id.name) == "locking" and self._known_or_plausible_table(request, state):
            return True
        table = self._table_for_invoker(request, state)
        return table is not None and table.uid == self.LOCKING_TABLE_UID

    def _ranges_overlap(self, start: int, length: int, existing: LockingRangeState) -> bool:
        if length == 0 or existing.length_lba == 0:
            return False
        end = start + length
        existing_end = existing.start_lba + existing.length_lba
        return start < existing_end and end > existing.start_lba

    def _locking_status(self, request: MethodInput, row: Dict[str, Any], state: OpalState) -> Optional[str]:
        if not self._is_locking_table_invoker(request, state):
            return None

        range_start = parse_int(self._row_get(row, "3", "03", "RangeStart"))
        range_length = parse_int(self._row_get(row, "4", "04", "RangeLength"))
        if range_start is None or range_length is None or range_start < 0 or range_length < 0:
            return "INVALID_PARAMETER"

        granularity = state.device.geometry.alignment_granularity
        lowest = state.device.geometry.lowest_aligned_lba
        if granularity and granularity > 1:
            if (range_start - lowest) % granularity != 0:
                return "INVALID_PARAMETER"
            if range_length and range_length % granularity != 0:
                return "INVALID_PARAMETER"

        if range_length:
            for lr_id, existing in state.locking.ranges.items():
                if lr_id == 1:
                    continue
                if self._ranges_overlap(range_start, range_length, existing):
                    return "INVALID_PARAMETER"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return "INVALID_PARAMETER"
        if not self._known_or_plausible_table(request, state):
            return self.UNKNOWN_STATUS

        arg_names = self._all_arg_names(request)
        if arg_names != {"row"}:
            return "INVALID_PARAMETER"

        row_data = self._arg(request, "Row")
        normalized_row = self._normalize_row_data(row_data)
        table = self._table_for_invoker(request, state)

        if self._unsupported_table_status(request, state):
            return "INVALID_PARAMETER"
        if self._invalid_columns(normalized_row, table):
            return "INVALID_PARAMETER"
        locking_status = self._locking_status(request, normalized_row, state)
        if locking_status:
            return locking_status
        if self._table_full(table):
            return "INSUFFICIENT_SPACE"
        if self._unique_conflict(normalized_row, table):
            return "UNIQUENESS_CONFLICT"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write:
            return "NOT_AUTHORIZED"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status == self.UNKNOWN_STATUS:
            return self.unknown_expected("invoking table is not known from cached state")
        if status == "SUCCESS":
            return {"status_codes": "SUCCESS"}
        return {"return_values": [], "status_codes": status}

    def _extract_uid_list(self, normalized_output: Dict[str, Any]) -> List[str]:
        rv = normalized_output.get("return_values")
        if isinstance(rv, dict):
            rv = rv.get("Result")
        if isinstance(rv, list) and rv and isinstance(rv[0], dict):
            for item in rv:
                if isinstance(item, dict) and "Result" in item:
                    result = item.get("Result")
                    if isinstance(result, list):
                        return [normalize_uid(v) for v in result if normalize_uid(v)]
        if isinstance(rv, list):
            # When the result is a list of uidref strings.
            return [normalize_uid(v) for v in rv if normalize_uid(v)]
        return []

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
                errors.append("CreateRow output is missing status_codes")
            else:
                warnings.append("CreateRow output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"CreateRow status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("CreateRow failure return_values must be empty")
            return errors, warnings

        if not self._extract_uid_list(normalized_output):
            errors.append("CreateRow missing created row UID Result")
        return errors, warnings

    def _normalize_row_data(self, row_data: Any) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        if isinstance(row_data, dict):
            row_values = row_data.get("RowValues")
            if isinstance(row_values, list):
                for item in row_values:
                    if isinstance(item, dict):
                        for key, value in item.items():
                            result[str(key).lower()] = value
                return result
            for key, value in row_data.items():
                result[str(key).lower()] = value
            return result
        if isinstance(row_data, list):
            for item in row_data:
                if isinstance(item, dict):
                    for key, value in item.items():
                        result[str(key).lower()] = value
        return result

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        table_uid = normalize_uid(request.invoking_id.uid)
        if not table_uid:
            return
        table = self._table_for_invoker(request, state)
        if table is None:
            table_uid = self._descriptor_to_table_uid(table_uid) or table_uid
            table = state.get_or_create_table(table_uid)
        created = self._extract_uid_list(normalized_output)
        row_data = self._arg(request, "Row")
        normalized_row = self._normalize_row_data(row_data)
        for uid in created:
            row = dict(normalized_row) if normalized_row else {"row_data": row_data}
            state.set_row_by_uid(table, uid, row)
            self._sync_locking_range(uid, row, state)

    def _range_id_from_uid(self, uid: str) -> Optional[int]:
        if not uid or len(uid) < 2:
            return None
        try:
            return int(uid[-2:], 16)
        except ValueError:
            return None

    def _sync_locking_range(self, uid: str, row: Dict[str, Any], state: OpalState) -> None:
        if not uid.startswith("00000802"):
            return

        lr_id = self._range_id_from_uid(uid)
        if lr_id is None:
            return

        lr = state.locking.ranges.get(lr_id) or LockingRangeState(lr_id=lr_id)
        parsed = parse_int(self._row_get(row, "3", "03", "RangeStart"))
        if parsed is not None:
            lr.start_lba = parsed
        parsed = parse_int(self._row_get(row, "4", "04", "RangeLength"))
        if parsed is not None:
            lr.length_lba = parsed
        parsed = parse_int(self._row_get(row, "5", "05", "ReadLockEnabled"))
        if parsed is not None:
            lr.rle = parsed
        parsed = parse_int(self._row_get(row, "6", "06", "WriteLockEnabled"))
        if parsed is not None:
            lr.wle = parsed
        parsed = parse_int(self._row_get(row, "7", "07", "ReadLocked"))
        if parsed is not None:
            lr.rl = parsed
        parsed = parse_int(self._row_get(row, "8", "08", "WriteLocked"))
        if parsed is not None:
            lr.wl = parsed
        active_key_uid = normalize_uid(self._row_get(row, "a", "0a", "ActiveKey"))
        if active_key_uid:
            lr.active_key_uid = active_key_uid

        state.locking.ranges[lr_id] = lr
