from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AuthorityUID, CommonUID, SPUID, TableUID


class StirRule(MethodRule):
    name = "Stir"
    """
    Logic:
    - Accept only Value, Input, Internal, and BufferOut arguments.
      - If another argument name is present, the expected status is FAIL.
    - Check the invoking object.
      - The UID must resolve to ThisSP, AdminSP, LockingSP, the active session SP, or another valid SP-style UID.
      - If it does not, the expected status is FAIL.
    - Validate the entropy source arguments.
      - Exactly one of Value, Input, or Internal must be present.
      - If none or more than one are present, the expected status is FAIL.
      - If Input is present, accept it as the stir input payload.
      - If Value or Internal is present as a dictionary with only an input field, accept it.
      - If Value or Internal is present as a dictionary with only an internal field, parse that field as a boolean.
        - If it is true, accept the request.
        - If it is false or cannot be parsed as true, the expected status is FAIL.
      - If Value or Internal is a scalar boolean-like value, parse it as a boolean.
        - If it is true, accept the request.
        - If it is false, the expected status is FAIL.
      - If Value or Internal is bytes, bytearray, or string data, accept it as entropy bytes.
      - Otherwise, the expected status is FAIL.
    - Validate BufferOut when it is supplied.
      - Treat either one CellBlock dictionary or a list of CellBlock dictionaries as valid input shape.
      - For each CellBlock, normalize and validate optional Table, StartRow, EndRow, StartColumn, and EndColumn fields.
      - Reject negative indexes, end values smaller than start values, invalid table UIDs, and EndColumn values outside known table metadata.
      - Reject StartColumn and EndColumn when the target table is DataStore or MBR.
      - If BufferOut targets DataStore or MBR, require SID authority or Admin authority.
        - If the active session authority is not SID-like and does not start with the Admin authority UID prefix, the expected status is FAIL.
    - Require an active session.
      - If no session is active, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - Build the expected output from the computed status.
      - Stir never returns data, so return_values must be empty for both success and failure.
    - During validation, compare the actual status against the expected status set.
      - If status is missing, emit an error or warning according to the rule configuration.
      - If status differs, emit a STATUS_MISMATCH.
      - Always require return_values to be empty.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    DATASTORE_UID = TableUID.DATASTORE
    MBR_UID = TableUID.MBR
    SID_AUTHORITY_UID = AuthorityUID.SID
    THIS_SP_UID = CommonUID.THIS_SP
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_SP_UID = SPUID.LOCKING

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _arg_present(self, request: MethodInput, name: str) -> bool:
        wanted = name.lower()
        return any(
            str(key).lower() == wanted
            for source in (request.method.args.required, request.method.args.optional)
            for key in source
        )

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

        ranges = (
            (("startRow", "1", "0x01"), ("endRow", "2", "0x02")),
            (("startColumn", "3", "0x03"), ("endColumn", "4", "0x04")),
        )
        for start_names, end_names in ranges:
            start = self._cellblock_int(entries, *start_names)
            end = self._cellblock_int(entries, *end_names)
            if start is not None and start < 0:
                return False
            if end is not None and end < 0:
                return False
            if start is not None and end is not None and end < start:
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
            end_column = self._cellblock_int(entries, "endColumn", "4", "0x04")
            start_column = self._cellblock_int(entries, "startColumn", "3", "0x03")
            end = end_column if end_column is not None else start_column
            if end is not None and end >= table.meta.columns:
                return False

        return True

    def _cellblock_int(self, entries: list[Dict[str, Any]], *names: str) -> Optional[int]:
        value = self._cellblock_value(entries, *names)
        if value is None:
            return None
        return parse_int(value)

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
        if not self._arg_present(request, "BufferOut"):
            return None

        buffer_out = self._arg(request, "BufferOut")
        if not self._cellblock_valid(buffer_out, state):
            return "INVALID_PARAMETER"

        entries = self._cellblock_entries(buffer_out)
        if entries is None:
            return "INVALID_PARAMETER"
        table_uid = normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))
        if table_uid in {self.DATASTORE_UID, self.MBR_UID} and not self._authority_can_set_buffer(state):
            return "NOT_AUTHORIZED"
        return None

    def _boolean_value(self, value: Any) -> Optional[bool]:
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            if value in (0, 1):
                return bool(value)
            return None
        text = str(value).strip().lower()
        if text in {"true", "t", "yes", "1"}:
            return True
        if text in {"false", "f", "no", "0"}:
            return False
        return None

    def _value_status(self, request: MethodInput) -> Optional[str]:
        has_value = self._arg_present(request, "Value")
        has_input = self._arg_present(request, "Input")
        has_internal = self._arg_present(request, "Internal")
        variant_count = sum((has_value, has_input, has_internal))
        if variant_count != 1:
            return "INVALID_PARAMETER"

        if has_input:
            return None

        value = self._arg(request, "Internal") if has_internal else self._arg(request, "Value")
        if isinstance(value, dict):
            keys = {str(key).lower() for key in value}
            if keys == {"input"}:
                return None
            if keys == {"internal"}:
                internal = self._boolean_value(next(iter(value.values())))
                if internal is None:
                    return "INVALID_PARAMETER"
                return None if internal else "FAIL"
            return "INVALID_PARAMETER"

        internal = self._boolean_value(value)
        if internal is not None:
            return None if internal else "FAIL"

        return None if isinstance(value, (bytes, bytearray, str)) else "INVALID_PARAMETER"

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        if self._all_arg_names(request) - {"value", "input", "internal", "bufferout"}:
            return "INVALID_PARAMETER"

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._invoking_sp_valid(invoking_uid, state):
            return "INVALID_PARAMETER"

        value_status = self._value_status(request)
        if value_status:
            return value_status

        buffer_status = self._buffer_out_status(request, state)
        if buffer_status:
            return buffer_status

        if not self._has_active_session(state):
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict):
            if "Result" in return_values:
                return return_values.get("Result") in (None, "", [], {})
            required = return_values.get("required")
            optional = return_values.get("optional")
            return required in (None, [], {}) and optional in (None, [], {})
        return False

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
                errors.append("Stir output is missing status_codes")
            else:
                warnings.append("Stir output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Stir status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("Stir return_values must be empty")
        return errors, warnings
