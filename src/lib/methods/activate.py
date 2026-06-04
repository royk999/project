from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AuthorityUID, MethodUID, ObjectUID, SPUID


class ActivateRule(MethodRule):
    name = "Activate"
    """
    Logic:
        required_output_schema():
            require empty return_values and status SUCCESS, NOT_AUTHORIZED, INVALID_PARAMETER, or FAIL.
        _expected_status():
            method.uid may be absent, but if present must be Activate UID 0000000600000203.
            current session must be write session on Admin SP; otherwise NOT_AUTHORIZED.
            current session authority must be SID UID 0000000900000006; otherwise NOT_AUTHORIZED.
            invoking_id.uid must be present.
            invoking UID must be a known SP object: Admin/Locking built-in, lifecycle entry, or cached row.
            unknown SP object returns NOT_AUTHORIZED|INVALID_PARAMETER.
            if lifecycle is issued/numeric 0..4, expect NOT_AUTHORIZED|INVALID_PARAMETER|FAIL.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty.
        apply_input_and_output():
            only run when output status is SUCCESS and SUCCESS matches current expected status.
            if invoking SP is no longer known, do nothing.
            read lifecycle; only manufactured-inactive actually changes modeled state.
            set SP lifecycle to manufactured, set row column 6 to 9, and update device.lifecycle for built-in SPs.
            if activating Locking SP, copy SID PIN column 3 to Locking Admin1 PIN row column 3 and reset column 6 tries to 0.
    """
    METHOD_UID = MethodUID.ACTIVATE
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_SP_UID = SPUID.LOCKING
    SP_TABLE_PREFIX = "00000205"
    SID_AUTHORITY_UID = AuthorityUID.SID
    SID_PIN_UID = ObjectUID.C_PIN_SID
    LOCKING_ADMIN1_PIN_UID = ObjectUID.C_PIN_LOCKING_ADMIN1

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS|NOT_AUTHORIZED|INVALID_PARAMETER|FAIL"}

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

    def _known_sp_object(self, invoking_uid: str | None, state: OpalState) -> bool:
        if not invoking_uid or not invoking_uid.startswith(self.SP_TABLE_PREFIX):
            return False
        if invoking_uid in {self.ADMIN_SP_UID, self.LOCKING_SP_UID}:
            return True
        if invoking_uid in state.sp_lifecycles:
            return True
        return state.find_row_by_uid(invoking_uid) is not None

    def _sp_lifecycle(self, invoking_uid: str | None, state: OpalState) -> Any:
        if not invoking_uid:
            return None
        if invoking_uid in state.sp_lifecycles:
            return state.sp_lifecycles[invoking_uid]

        found = state.find_row_by_uid(invoking_uid)
        if found:
            _, row = found
            lifecycle = self._row_get(row, "6", "LifeCycle", "LifeCycleState")
            if lifecycle is not None:
                return lifecycle

        if invoking_uid == self.ADMIN_SP_UID:
            return "manufactured"
        if invoking_uid == self.LOCKING_SP_UID:
            return "manufactured-inactive"
        return None

    def _is_manufactured_inactive(self, lifecycle: Any) -> bool:
        parsed = parse_int(lifecycle)
        if parsed is not None:
            return parsed == 8
        text = str(lifecycle or "").strip().replace("_", "-").lower()
        return text in {"manufactured-inactive", "manufacturedinactive"}

    def _is_issued(self, lifecycle: Any) -> bool:
        parsed = parse_int(lifecycle)
        if parsed is not None:
            return 0 <= parsed <= 4
        return str(lifecycle or "").strip().lower().startswith("issued")

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        if actual is None:
            actual = "SUCCESS"
        if expected is None:
            expected = "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID:
            return "INVALID_PARAMETER"

        session_sp = normalize_uid(state.session.sp_uid)
        if not state.session.write or session_sp != self.ADMIN_SP_UID:
            return "NOT_AUTHORIZED"
        if normalize_uid(state.session.authority_uid) != self.SID_AUTHORITY_UID:
            return "NOT_AUTHORIZED"

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return "INVALID_PARAMETER"
        if not self._known_sp_object(invoking_uid, state):
            return "NOT_AUTHORIZED|INVALID_PARAMETER"

        lifecycle = self._sp_lifecycle(invoking_uid, state)
        if self._is_issued(lifecycle):
            return "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL"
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
            if not self._status_matches("SUCCESS", expected_status):
                errors.append("Activate output is missing status_codes")
            else:
                warnings.append("Activate output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Activate status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("Activate return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or not self._status_matches("SUCCESS", self._expected_status(request, state)):
            return

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._known_sp_object(invoking_uid, state):
            return

        # Activate is meaningful only for manufactured SPs in Manufactured-Inactive;
        # other life-cycle states still return SUCCESS but do not change state.
        lifecycle = self._sp_lifecycle(invoking_uid, state)
        if self._is_manufactured_inactive(lifecycle):
            self._set_sp_lifecycle_manufactured(invoking_uid, state)
            if invoking_uid == self.LOCKING_SP_UID:
                self._copy_sid_pin_to_locking_admin1(state)

    def _set_sp_lifecycle_manufactured(self, invoking_uid: str, state: OpalState) -> None:
        state.sp_lifecycles[invoking_uid] = "manufactured"
        if invoking_uid in {self.ADMIN_SP_UID, self.LOCKING_SP_UID}:
            state.device.lifecycle = "manufactured"

        found = state.find_row_by_uid(invoking_uid)
        if found:
            table, row = found
        else:
            table = state.get_or_create_table(invoking_uid)
            row = state.get_row_by_uid(table, invoking_uid) or {}
        row["6"] = 9
        state.set_row_by_uid(table, invoking_uid, row)

    def _copy_sid_pin_to_locking_admin1(self, state: OpalState) -> None:
        sid = state.find_row_by_uid(self.SID_PIN_UID)
        if not sid:
            return
        _, sid_row = sid
        pin = self._row_get(sid_row, "3", "PIN")
        if pin is None:
            return
        table = state.get_or_create_table(self.LOCKING_ADMIN1_PIN_UID)
        row = state.get_row_by_uid(table, self.LOCKING_ADMIN1_PIN_UID) or {}
        row["3"] = pin
        row["6"] = 0
        state.set_row_by_uid(table, self.LOCKING_ADMIN1_PIN_UID, row)
