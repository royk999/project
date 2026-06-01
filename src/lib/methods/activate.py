from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class ActivateRule(MethodRule):
    name = "Activate"
    ADMIN_SP_UID = "0000020500000001"
    LOCKING_SP_UID = "0000020500000002"
    SP_TABLE_PREFIX = "00000205"
    SID_PIN_UID = "0000000B00000001"
    LOCKING_ADMIN1_PIN_UID = "0000000B00010001"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS"}

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS"}

    def validate_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        errors = []
        status = normalized_output.get("status_codes")
        if status and status != "SUCCESS":
            errors.append(f"Activate failed: status {status}")
        if not state.session.write:
            errors.append("Activate requires a read-write session")
        if state.session.sp_uid and state.  session.sp_uid != self.ADMIN_SP_UID:
            errors.append("Activate requires an Admin SP session")
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if invoking_uid and not invoking_uid.startswith(self.SP_TABLE_PREFIX):
            errors.append("Activate target is not an SP object")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid or not invoking_uid.startswith(self.SP_TABLE_PREFIX):
            return

        # Activate is meaningful only for manufactured SPs in Manufactured-Inactive;
        # other life-cycle states still return SUCCESS but do not change state.
        lifecycle = state.sp_lifecycles.get(invoking_uid, state.device.lifecycle)
        if lifecycle in (None, "manufactured-inactive", "Manufactured-Inactive"):
            state.sp_lifecycles[invoking_uid] = "manufactured"
            state.device.lifecycle = "manufactured"
            if invoking_uid == self.LOCKING_SP_UID:
                self._copy_sid_pin_to_locking_admin1(state)

    def _copy_sid_pin_to_locking_admin1(self, state: OpalState) -> None:
        sid = state.find_row_by_uid(self.SID_PIN_UID)
        if not sid:
            return
        _, sid_row = sid
        pin = sid_row.get("3") or sid_row.get("0x03") or sid_row.get("PIN")
        if pin is None:
            return
        table = state.get_or_create_table(self.LOCKING_ADMIN1_PIN_UID)
        row = state.get_row_by_uid(table, self.LOCKING_ADMIN1_PIN_UID) or {}
        row.setdefault("3", pin)
        row["6"] = 0
        state.set_row_by_uid(table, self.LOCKING_ADMIN1_PIN_UID, row)
