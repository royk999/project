from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int


class CreateTableRule(MethodRule):
    name = "CreateTable"
    """CreateTable creates a new table and returns its UID and row count."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"UID": "uid", "Rows": "uinteger"}, "status_codes": "SUCCESS"}

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"status_codes": "SUCCESS"}

    def _extract_values(self, normalized_output: Dict[str, Any]) -> Dict[str, Any]:
        rv = normalized_output.get("return_values") or {}
        if isinstance(rv, list) and rv:
            for item in rv:
                if isinstance(item, dict):
                    return item
        if isinstance(rv, dict):
            return rv
        return {}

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
            errors.append(f"CreateTable failed: status {status}")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        # Create a table entry using the returned UID and row count.
        values = self._extract_values(normalized_output)
        uid = normalize_uid(values.get("UID"))
        rows = parse_int(values.get("Rows"))
        if not uid:
            return
        table = state.get_or_create_table(uid)
        if rows is not None:
            table.meta.rows = rows
