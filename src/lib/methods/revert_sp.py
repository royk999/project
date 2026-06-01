from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int


class RevertSPRule(MethodRule):
    name = "RevertSP"

    ADMIN_SP_UID = "0000020500000001"
    LOCKING_SP_UID = "0000020500000002"
    GLOBAL_LOCKING_RANGE_UID = "0000080200000001"
    GLOBAL_RANGE_KEY_UIDS = {"0000080500000001", "0000080600000001"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS|NOT_AUTHORIZED|INVALID_PARAMETER|FAIL"}

    def _truthy(self, value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.strip().lower() in {"true", "t", "1", "yes", "y"}
        parsed = parse_int(value)
        return parsed == 1

    def _keep_global_range_key(self, request: MethodInput) -> bool:
        args = request.method.args
        value = args.optional.get("KeepGlobalRangeKey")
        if value is None:
            value = args.required.get("KeepGlobalRangeKey")
        return self._truthy(value)

    def _target_sp(self, request: MethodInput, state: OpalState) -> str | None:
        # RevertSP is an SP method. In traces the SP may appear either as the
        # invoking id or as the currently open session SPID.
        return normalize_uid(request.invoking_id.uid) or normalize_uid(state.session.sp_uid)

    def _lock_bit(self, value: Any) -> int:
        parsed = parse_int(value)
        if parsed is not None:
            return 1 if parsed else 0
        if isinstance(value, str) and value.strip().lower() in {"true", "t", "yes", "y"}:
            return 1
        return 0

    def _global_range_locked(self, state: OpalState) -> bool:
        # Opal says KeepGlobalRangeKey=True must fail only when the Global Range
        # itself is both read locked and write locked. Prefer the cached row for
        # Locking_GlobalRange so Range1 does not get mistaken for GlobalRange.
        found = state.find_row_by_uid(self.GLOBAL_LOCKING_RANGE_UID)
        if found:
            _, row = found
            read_locked = self._lock_bit(row.get("7") or row.get("07") or row.get("0x07"))
            write_locked = self._lock_bit(row.get("8") or row.get("08") or row.get("0x08"))
            return read_locked == 1 and write_locked == 1

        # Some callers may seed the state directly instead of using Set. Treat
        # id 0 as an explicit Global Range convention; avoid id 1 here because
        # Opal Range1 also ends in 0001 and is ambiguous without the row UID.
        lr = state.locking.ranges.get(0)
        return bool(lr and lr.rl == 1 and lr.wl == 1)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        if not state.session.write:
            return "NOT_AUTHORIZED"
        target_sp = self._target_sp(request, state)
        if not target_sp:
            return "INVALID_PARAMETER"
        keep_global = self._keep_global_range_key(request)
        if keep_global and target_sp != self.LOCKING_SP_UID:
            return "INVALID_PARAMETER"
        if keep_global and self._global_range_locked(state):
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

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
            if expected_status != "SUCCESS":
                errors.append("RevertSP output is missing status_codes")
            else:
                warnings.append("RevertSP output is missing status_codes")
        elif status != expected_status:
            errors.append(f"RevertSP status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("RevertSP return_values must be empty")
        return errors, warnings

    def _erase_media_keys(self, state: OpalState, keep_global_range_key: bool) -> None:
        if not keep_global_range_key:
            state.keys.clear()
            return

        # Keep only the Global Range media key objects named by Opal. Other cached
        # credentials/media keys are personalization and are erased on success.
        state.keys = {
            uid: key for uid, key in state.keys.items() if normalize_uid(uid) in self.GLOBAL_RANGE_KEY_UIDS
        }

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if normalized_output.get("status_codes") not in (None, "SUCCESS"):
            return

        keep_global = self._keep_global_range_key(request)
        target_sp = self._target_sp(request, state)
        self._erase_media_keys(state, keep_global)
        if not keep_global:
            state.media.segments.clear()

        # Returning to Original Factory State removes cached locking/log/stream
        # personalization. With KeepGlobalRangeKey=True, cached media contents are
        # preserved because the model cannot reliably partition the global range.
        state.locking.ranges.clear()
        state.logs.tables.clear()
        state.streams.encrypt.clear()
        state.streams.decrypt.clear()
        state.streams.hash.clear()
        state.streams.hmac.clear()

        if target_sp == self.ADMIN_SP_UID:
            state.sp_lifecycles[self.ADMIN_SP_UID] = "manufactured"
            state.device.lifecycle = "manufactured"
        else:
            state.sp_lifecycles[self.LOCKING_SP_UID] = "manufactured-inactive"
            state.device.lifecycle = "manufactured-inactive"

        state.session.clear()
        state.history.append(
            {"method": "RevertSP", "target": target_sp, "keep_global_range_key": keep_global}
        )
