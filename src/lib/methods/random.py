from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AuthorityUID, CommonUID, SPUID, TableUID


class RandomRule(MethodRule):
    name = "Random"
    """
    Logic:
    - Accept only Count and BufferOut arguments.
      - If another argument name is present, the expected status is FAIL.
    - Check the invoking object.
      - The UID must resolve to ThisSP, AdminSP, LockingSP, the active session SP, or another valid SP-style UID.
      - If it does not, the expected status is FAIL.
    - Validate Count when it is supplied.
      - Parse Count as an integer.
      - If parsing fails, or the value is less than 0 or greater than 32, the expected status is FAIL.
    - Validate BufferOut when it is supplied.
      - Treat either one CellBlock dictionary or a list of CellBlock dictionaries as valid input shape.
      - For each CellBlock, validate Table, StartRow, EndRow, StartColumn, and EndColumn fields.
        - If Table is supplied, normalize it to a UID and require it to be a valid UID.
        - If row or column bounds are supplied, parse them as non-negative integers.
        - If both start and end are supplied for rows or columns, require end to be greater than or equal to start.
        - If the table metadata is known and exposes a column count, require EndColumn to be inside that count.
        - If the table is DataStore or MBR, reject StartColumn and EndColumn because those tables are byte ranges, not column ranges.
      - If any CellBlock is invalid, the expected status is FAIL.
      - If BufferOut targets DataStore or MBR, require SID authority or Admin authority.
        - If the active session authority is not SID-like and does not start with the Admin authority UID prefix, the expected status is FAIL.
    - Require an active session.
      - If no session is active, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - Build the expected output from the computed status.
      - On failure, expect only the status code and an empty Result object.
      - On success with BufferOut, also expect an empty Result object because the bytes are written to the buffer target.
      - On success without BufferOut, the checker validates the returned Result bytes instead of precomputing them.
    - During validation, compare the actual status against the expected status set.
      - If status is missing, emit an error or warning according to the rule configuration.
      - If status differs, emit a STATUS_MISMATCH.
      - On failure statuses, require return_values to be empty.
      - On success with BufferOut, require Result to be empty.
      - On success without BufferOut, require Result to exist.
      - If Count is zero, require an empty byte result.
      - If Count is known and the actual byte length can be measured, require that length to equal Count.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    DATASTORE_UID = TableUID.DATASTORE
    MBR_UID = TableUID.MBR
    SID_AUTHORITY_UID = AuthorityUID.SID
    THIS_SP_UID = CommonUID.THIS_SP
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_SP_UID = SPUID.LOCKING

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "bytes"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = name.lower()
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                if str(key).lower() == wanted:
                    return value
        return None

    def _all_arg_names(self, request: MethodInput) -> set[str]:
        return {str(key).lower() for key in request.method.args.required} | {
            str(key).lower() for key in request.method.args.optional
        }

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(
            uid
            and len(uid) == 16
            and uid != "0000000000000000"
            and all(ch in "0123456789ABCDEF" for ch in uid)
        )

    def _has_active_session(self, state: OpalState) -> bool:
        session = state.session
        return any(
            value is not None
            for value in (
                session.hsn,
                session.tsn,
                session.host_session_id,
                session.sp_session_id,
                session.sp_uid,
            )
        )

    def _invoking_sp_valid(self, uid: Optional[str], state: OpalState) -> bool:
        if not self._valid_uid(uid):
            return False
        session_sp = normalize_uid(state.session.sp_uid)
        return uid in {self.THIS_SP_UID, self.ADMIN_SP_UID, self.LOCKING_SP_UID, session_sp}

    def _cellblock_entries(self, value: Any) -> Optional[list[Dict[str, Any]]]:
        if isinstance(value, dict):
            return [value]
        if isinstance(value, list) and all(isinstance(entry, dict) for entry in value):
            return value
        return None

    def _cellblock_value(self, entries: list[Dict[str, Any]], *names: str) -> Any:
        wanted = {name.lower() for name in names}
        for entry in entries:
            for key, value in entry.items():
                if str(key).lower() in wanted:
                    return value
        return None

    def _has_cellblock_key(self, entries: list[Dict[str, Any]], *names: str) -> bool:
        wanted = {name.lower() for name in names}
        return any(str(key).lower() in wanted for entry in entries for key in entry)

    def _cellblock_valid(self, value: Any, state: OpalState) -> bool:
        entries = self._cellblock_entries(value)
        if entries is None:
            return False

        table_uid = normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))
        if table_uid is not None and not self._valid_uid(table_uid):
            return False

        start_row = parse_int(self._cellblock_value(entries, "startRow", "1", "0x01"))
        end_row = parse_int(self._cellblock_value(entries, "endRow", "2", "0x02"))
        start_column = parse_int(self._cellblock_value(entries, "startColumn", "3", "0x03"))
        end_column = parse_int(self._cellblock_value(entries, "endColumn", "4", "0x04"))

        if any(value is not None and value < 0 for value in (start_row, end_row, start_column, end_column)):
            return False
        if start_row is not None and end_row is not None and end_row < start_row:
            return False
        if start_column is not None and end_column is not None and end_column < start_column:
            return False

        if table_uid in {self.DATASTORE_UID, self.MBR_UID} and self._has_cellblock_key(
            entries,
            "startColumn",
            "endColumn",
            "3",
            "4",
            "0x03",
            "0x04",
        ):
            return False

        table = state.find_table_by_uid(table_uid) if table_uid else None
        if table is not None and table.meta.columns is not None:
            end = end_column if end_column is not None else start_column
            if end is not None and end >= table.meta.columns:
                return False

        return True

    def _authority_can_set_buffer(self, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid)
        return bool(
            authority
            and (
                authority == self.SID_AUTHORITY_UID
                or authority.startswith("000000090001")
            )
        )

    def _buffer_out_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        buffer_out = self._arg(request, "BufferOut")
        if buffer_out is None:
            return None
        if not self._cellblock_valid(buffer_out, state):
            return "INVALID_PARAMETER"

        entries = self._cellblock_entries(buffer_out)
        if entries is None:
            return "INVALID_PARAMETER"
        table_uid = normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))
        if table_uid in {self.DATASTORE_UID, self.MBR_UID} and not self._authority_can_set_buffer(state):
            return "NOT_AUTHORIZED"
        return None

    def _count_status(self, request: MethodInput) -> Optional[str]:
        count = self._arg(request, "Count")
        if count is None:
            return None
        parsed = parse_int(count)
        if parsed is None or parsed < 0 or parsed > 32:
            return "INVALID_PARAMETER"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        if self._all_arg_names(request) - {"count", "bufferout"}:
            return "INVALID_PARAMETER"

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._invoking_sp_valid(invoking_uid, state):
            return "INVALID_PARAMETER"

        count_status = self._count_status(request)
        if count_status:
            return count_status

        buffer_status = self._buffer_out_status(request, state)
        if buffer_status:
            return buffer_status

        if not self._has_active_session(state):
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        expected: Dict[str, Any] = {"status_codes": status}
        if status != "SUCCESS" or self._arg(request, "BufferOut") is not None:
            expected["return_values"] = {"Result": {}}
        return expected

    def _empty_result(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict):
            if "Result" in return_values:
                return return_values.get("Result") in (None, "", [], {})
            required = return_values.get("required")
            optional = return_values.get("optional")
            return required in (None, [], {}) and optional in (None, [], {})
        return False

    def _extract_result(self, return_values: Any) -> Any:
        if isinstance(return_values, dict) and "Result" in return_values:
            return return_values.get("Result")
        return return_values

    def _has_result(self, return_values: Any) -> bool:
        result = self._extract_result(return_values)
        if isinstance(result, dict):
            if "RandomData" in result:
                return result.get("RandomData") not in (None, "", [], {})
            if "Bytes" in result:
                return result.get("Bytes") not in (None, "", [], {})
        return result not in (None, "", [], {})

    def _result_bytes(self, return_values: Any) -> Any:
        result = self._extract_result(return_values)
        if isinstance(result, dict):
            for key in ("RandomData", "Result", "Bytes", "Data"):
                if key in result:
                    return result.get(key)
        return result

    def _byte_length(self, value: Any) -> Optional[int]:
        if isinstance(value, (bytes, bytearray)):
            return len(value)
        if not isinstance(value, str):
            return None
        text = value.replace(" ", "").strip()
        if text.lower().startswith("0x"):
            text = text[2:]
        if not text or len(text) % 2:
            return None
        if any(ch not in "0123456789abcdefABCDEF" for ch in text):
            return None
        return len(text) // 2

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
                errors.append("Random output is missing status_codes")
            else:
                warnings.append("Random output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Random status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._empty_result(return_values):
                errors.append("Random failure return_values must be empty")
            return errors, warnings

        if self._arg(request, "BufferOut") is not None:
            if not self._empty_result(return_values):
                errors.append("Random with BufferOut must return an empty Result")
            return errors, warnings

        count = parse_int(self._arg(request, "Count"))
        if count == 0:
            actual_length = self._byte_length(self._result_bytes(return_values))
            if not self._empty_result(return_values) and actual_length != 0:
                errors.append("Random zero-byte request must return an empty Result")
            return errors, warnings

        if not self._has_result(return_values):
            errors.append("Random success output is missing random bytes")
            return errors, warnings

        if count is not None:
            actual_length = self._byte_length(self._result_bytes(return_values))
            if actual_length is not None and actual_length != count:
                errors.append(f"Random result length mismatch: expected {count} bytes, got {actual_length}")

        return errors, warnings
