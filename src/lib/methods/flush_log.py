from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid
from ..uids import ObjectUID


class FlushLogRule(MethodRule):
    name = "FlushLog"
    """
    Logic:
    - Normalize the invoking UID as the target log table UID.
      - The UID must be a 16-byte hex value.
      - If it is missing or malformed, the expected status is INVALID_PARAMETER.
    - Require the method to have no arguments.
      - If required or optional arguments are present, the expected status is INVALID_PARAMETER.
    - Validate that the invoking log table is known.
      - The default log table UID is always known.
      - A table already present in state.logs.tables is known.
      - A table referenced from any existing row column 3, 03, 0x03, Log, or log is known.
      - If the log table is not known, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - return_values must be empty for every status.
    - This method models no additional state mutation after validation; normal method history tracking still happens elsewhere.
    """

    DEFAULT_LOG_TABLE_UID = ObjectUID.DEFAULT_LOG

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS|FAIL|INVALID_PARAMETER"}

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: str | None) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _known_log_table(self, table_uid: str, state: OpalState) -> bool:
        if table_uid == self.DEFAULT_LOG_TABLE_UID:
            return True
        if table_uid in state.logs.tables:
            return True

        for table in state.tables.values():
            for row in table.rows.values():
                for key in ("3", "03", "0x03", "Log", "log"):
                    if normalize_uid(row.get(key)) == table_uid:
                        return True
        return False

    def _has_args(self, request: MethodInput) -> bool:
        return bool(request.method.args.required or request.method.args.optional)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        table_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(table_uid):
            return "INVALID_PARAMETER"
        if self._has_args(request):
            return "INVALID_PARAMETER"
        if not self._known_log_table(table_uid, state):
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
            if not self._status_matches("SUCCESS", expected_status):
                errors.append("FlushLog output is missing status_codes")
            else:
                warnings.append("FlushLog output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"FlushLog status mismatch: expected {expected_status}, got {status}")

        if normalized_output.get("return_values") not in (None, [], {}):
            errors.append("FlushLog return_values must be empty")
        return errors, warnings
