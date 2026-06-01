from __future__ import annotations

from typing import Any, Dict, Tuple, Optional

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState, LockingRangeState
from ..utils import normalize_uid, parse_int


class SetRule(MethodRule):
    name = "Set"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS"}

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS"}

    def _extract_values(self, request: MethodInput) -> Dict[str, Any]:
        values = request.method.args.optional.get("Values")
        if values is None:
            values = request.method.args.required.get("Values")
        result = {}
        if isinstance(values, dict):
            if "RowValues" in values and isinstance(values.get("RowValues"), list):
                for item in values.get("RowValues"):
                    if isinstance(item, dict):
                        for k, v in item.items():
                            result[str(k).lower()] = v
                return result
            if "Bytes" in values:
                result["bytes"] = values.get("Bytes")
                return result
        if isinstance(values, list):
            for item in values:
                if isinstance(item, dict):
                    for k, v in item.items():
                        result[str(k).lower()] = v
        return result

    def _extract_where_uid(self, request: MethodInput) -> Optional[str]:
        where = request.method.args.optional.get("Where")
        if where is None:
            where = request.method.args.required.get("Where")
        if isinstance(where, str):
            return normalize_uid(where)
        return None

    def _range_id_from_uid(self, uid: str) -> Optional[int]:
        if not uid or len(uid) < 2:
            return None
        try:
            return int(uid[-2:], 16)
        except ValueError:
            return None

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
            errors.append(f"Set failed: status {status}")
        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            warnings.append("Set return_values should be empty")
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if invoking_uid and not state.find_row_by_uid(invoking_uid):
            warnings.append("Set target row is not cached in state")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return
        target_uid = self._extract_where_uid(request)
        if target_uid:
            table = state.get_or_create_table(invoking_uid)
            row = state.get_row_by_uid(table, target_uid) or {}
        else:
            found = state.find_row_by_uid(invoking_uid)
            if found:
                table, row = found
                target_uid = invoking_uid
            else:
                table = state.get_or_create_table(invoking_uid)
                row = state.get_row_by_uid(table, invoking_uid) or {}
                target_uid = invoking_uid
        values = self._extract_values(request)
        if target_uid and target_uid.startswith("0000000B") and ("3" in values or "0x03" in values):
            # Updating a C_PIN PIN resets the credential's failed-attempt counter.
            values["6"] = 0
        for key, value in values.items():
            row[key] = value
        state.set_row_by_uid(table, target_uid, row)

        range_uid = target_uid or invoking_uid
        if not range_uid.startswith("00000802"):
            return
        lr_id = self._range_id_from_uid(range_uid)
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
            # ActiveKey is a uidref. Store it canonically so later Read/Write
            # lookups match keys generated with either spaced or compact UIDs.
            active_key_uid = normalize_uid(values.get("a") or values.get("0x0a"))
            if active_key_uid:
                lr.active_key_uid = active_key_uid

        state.locking.ranges[lr_id] = lr
