from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState, LockingRangeState
from ..utils import normalize_uid, parse_int, column_key, values_equal


class GetRule(MethodRule):
    name = "Get"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "typeOr"}, "status_codes": "SUCCESS"}

    def _extract_columns(self, request: MethodInput) -> List[int]:
        cellblock = request.method.args.required.get("Cellblock") or []
        start_col = None
        end_col = None
        for entry in cellblock:
            if "startColumn" in entry:
                start_col = parse_int(entry.get("startColumn"))
            if "endColumn" in entry:
                end_col = parse_int(entry.get("endColumn"))
        if start_col is None or end_col is None:
            return []
        if end_col < start_col:
            return []
        return list(range(start_col, end_col + 1))

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        columns = self._extract_columns(request)
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not columns or not invoking_uid:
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
        if status and status != "SUCCESS":
            errors.append(f"Get failed: status {status}")

        expected_values = self._normalize_return_values(expected.get("return_values"))
        actual_values = self._normalize_return_values(normalized_output.get("return_values"))

        actual_payload = self._extract_result(normalized_output.get("return_values"))
        if isinstance(actual_payload, dict) and "Bytes" in actual_payload and expected_values:
            warnings.append("Get returned Bytes; column validation skipped")
            return errors, warnings

        if expected_values:
            for key, exp_val in expected_values.items():
                if key not in actual_values:
                    errors.append(f"Get missing column {key}")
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
        if normalized_output.get("status_codes") not in (None, "SUCCESS"):
            return

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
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
