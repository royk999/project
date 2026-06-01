from __future__ import annotations

from typing import Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class AddLogRule(MethodRule):
    name = "AddLog"
    """AddLog appends an entry to the invoking log table."""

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
            errors.append(f"AddLog failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # Add a log entry to the cached log table.
        table_uid = normalize_uid(request.invoking_id.uid)
        if not table_uid:
            return
        entry = {
            "LogEntryName": request.method.args.required.get("LogEntryName"),
            "Data": request.method.args.required.get("Data"),
        }
        state.logs.tables.setdefault(table_uid, []).append(entry)
