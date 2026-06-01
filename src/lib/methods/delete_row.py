from __future__ import annotations

from typing import Any, Dict, Tuple, List

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class DeleteRowRule(MethodRule):
    name = "DeleteRow"
    """DeleteRow removes rows from a table."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "boolean"}, "status_codes": "SUCCESS"}

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"status_codes": "SUCCESS"}

    def _rows_from_request(self, request: MethodInput) -> List[str]:
        rows = request.method.args.required.get("Rows") or []
        return [normalize_uid(row) for row in rows if normalize_uid(row)]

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
            errors.append(f"DeleteRow failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # Remove rows from the invoking table if the call succeeded.
        if normalized_output.get("status_codes") != "SUCCESS":
            return
        table_uid = normalize_uid(request.invoking_id.uid)
        if not table_uid:
            return
        table = state.find_table_by_uid(table_uid)
        if not table:
            return
        for row_uid in self._rows_from_request(request):
            state.pop_row_by_uid(table, row_uid)
