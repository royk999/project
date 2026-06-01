from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class RevertRule(MethodRule):
    name = "Revert"

    # Opal 5.1.2 defines Revert as an Admin SP object method on rows in
    # the Admin SP SP table. These are the Opal preconfigured SP object UIDs.
    ADMIN_SP_UID = "0000020500000001"
    LOCKING_SP_UID = "0000020500000002"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS|NOT_AUTHORIZED|INVALID_PARAMETER|FAIL"}

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        session_sp = normalize_uid(state.session.sp_uid)

        # The spec requires a read-write session to the Admin SP.
        if not state.session.write:
            return "NOT_AUTHORIZED"
        if session_sp and session_sp != self.ADMIN_SP_UID:
            return "NOT_AUTHORIZED"
        if not invoking_uid:
            return "INVALID_PARAMETER"

        # Revert is permitted for manufactured SP objects. If a caller has
        # explicitly cached an issued SP state, do not permit the transition.
        lifecycle = state.sp_lifecycles.get(invoking_uid, "manufactured")
        if lifecycle.lower() == "issued":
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
                errors.append("Revert output is missing status_codes")
            else:
                warnings.append("Revert output is missing status_codes")
        elif status != expected_status:
            errors.append(f"Revert status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("Revert return_values must be empty")
        return errors, warnings

    def _reset_locking_personalization(self, state: OpalState) -> None:
        # Reverting a Locking SP erases locking personalization and media keys.
        # The model keeps only cached state, so clearing these collections is the
        # safest rule-based representation of returning to Original Factory State.
        state.locking.ranges.clear()
        state.keys.clear()
        state.media.segments.clear()
        state.streams.encrypt.clear()
        state.streams.decrypt.clear()
        state.streams.hash.clear()
        state.streams.hmac.clear()

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if normalized_output.get("status_codes") not in (None, "SUCCESS"):
            return

        invoking_uid = normalize_uid(request.invoking_id.uid)
        state.sp_lifecycles.setdefault(self.ADMIN_SP_UID, "manufactured")
        state.sp_lifecycles.setdefault(self.LOCKING_SP_UID, "manufactured-inactive")

        if invoking_uid == self.ADMIN_SP_UID:
            # Revert on the Admin SP object reverts the whole TPer, deletes issued
            # SPs, returns manufactured SPs to OFS, and aborts the session.
            self._reset_locking_personalization(state)
            state.tables.clear()
            state.logs.tables.clear()
            state.sp_lifecycles.clear()
            state.sp_lifecycles[self.ADMIN_SP_UID] = "manufactured"
            state.sp_lifecycles[self.LOCKING_SP_UID] = "manufactured-inactive"
            state.device.lifecycle = "manufactured"
            state.session.clear()
            state.history.append({"method": "Revert", "target": invoking_uid, "scope": "tper"})
            return

        if invoking_uid == self.LOCKING_SP_UID:
            current = state.sp_lifecycles.get(self.LOCKING_SP_UID, state.device.lifecycle)
            if current != "manufactured-inactive":
                self._reset_locking_personalization(state)
            state.sp_lifecycles[self.LOCKING_SP_UID] = "manufactured-inactive"
            state.device.lifecycle = "manufactured-inactive"
            state.history.append({"method": "Revert", "target": invoking_uid, "scope": "sp"})
            return

        state.history.append({"method": "Revert", "target": invoking_uid, "scope": "unknown-sp"})
