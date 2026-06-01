from __future__ import annotations

from typing import Any, Dict, Tuple, List

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class CreateRowRule(MethodRule):
    name = "CreateRow"
    """CreateRow inserts one or more rows and returns their UIDs."""

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "list"}, "status_codes": "SUCCESS"}

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"status_codes": "SUCCESS"}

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
            errors.append(f"CreateRow failed: status {status}")
        return errors, []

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
        if normalized_output.get("status_codes") not in (None, "SUCCESS"):
            return

        table_uid = normalize_uid(request.invoking_id.uid)
        if not table_uid:
            return
        table = state.get_or_create_table(table_uid)
        created = self._extract_uid_list(normalized_output)
        row_data = request.method.args.required.get("Row")
        if row_data is None:
            row_data = request.method.args.optional.get("Row")
        normalized_row = self._normalize_row_data(row_data)
        for uid in created:
            row = dict(normalized_row) if normalized_row else {"row_data": row_data}
            state.set_row_by_uid(table, uid, row)
