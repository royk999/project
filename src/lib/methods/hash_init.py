from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AuthorityUID, TableUID


class HashInitRule(MethodRule):
    name = "HashInit"
    """
    Logic:
    - Normalize the invoking UID and require a non-zero 16-byte hex UID.
      - If the UID is missing, malformed, or all zeroes, the expected status is INVALID_PARAMETER.
    - Accept only the optional BufferOut argument.
      - If any other argument name is present, the expected status is INVALID_PARAMETER.
    - Validate BufferOut when it is supplied.
      - BufferOut must be one CellBlock dictionary or a list of CellBlock dictionaries.
      - The optional Table field must normalize to a valid UID when present.
      - StartRow, EndRow, StartColumn, and EndColumn must parse as non-negative integers when present.
      - EndRow must not be less than StartRow, and EndColumn must not be less than StartColumn.
      - If the target table is DataStore or MBR, StartColumn and EndColumn are invalid.
      - If table metadata knows the column count, the requested end column must be inside that count.
      - If the CellBlock shape is invalid, the expected status is INVALID_PARAMETER.
      - If BufferOut targets DataStore or MBR, require SID authority or Admin authority.
        - If authority is insufficient, the expected status is NOT_AUTHORIZED.
    - Validate that the invoking object is a known hash object.
      - Table UIDs ending in 00000000 are rejected as hash objects.
      - If a row exists and its table prefix is one of the hash table prefixes, accept it.
      - If a row exists in another table, accept it only when the invoking name or type mentions hash.
      - If no row exists and the UID prefix is a hash prefix, accept it only when the corresponding table does not already exist.
      - If none of those cases match, the expected status is FAIL.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is FAIL.
    - Require that no hash stream is already open for this object UID.
      - If the UID is already in state.streams.hash, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - return_values must be empty, including nested required/optional or Result forms.
    - Apply state only after an actual SUCCESS when SUCCESS is also still expected.
      - Add the hash object UID to state.streams.hash.
      - If the hash prefix has a known digest size, find or create the row and set column 4 to zero bytes of that digest length.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    HASH_TABLE_PREFIXES = {"0000001D", "0000001E", "0000001F", "00000020"}
    HASH_RESULT_BYTES = {
        "0000001D": 20,
        "0000001E": 32,
        "0000001F": 48,
        "00000020": 64,
    }
    DATASTORE_UID = TableUID.DATASTORE
    MBR_UID = TableUID.MBR
    SID_AUTHORITY_UID = AuthorityUID.SID

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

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
            )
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

    def _buffer_access_status(self, value: Any, state: OpalState) -> Optional[str]:
        entries = self._cellblock_entries(value)
        if entries is None:
            return "INVALID_PARAMETER"

        table_uid = normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))
        if table_uid in {self.DATASTORE_UID, self.MBR_UID} and not self._authority_can_set_buffer(state):
            return "NOT_AUTHORIZED"
        return None

    def _buffer_out_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        buffer_out = self._arg(request, "BufferOut")
        if buffer_out is None:
            return None
        if not self._cellblock_valid(buffer_out, state):
            return "INVALID_PARAMETER"
        return self._buffer_access_status(buffer_out, state)

    def _clean_text(self, value: Any) -> str:
        return str(value or "").replace(" ", "").replace("_", "").replace("-", "").upper()

    def _invoker_mentions_hash(self, request: MethodInput) -> bool:
        text = f"{self._clean_text(request.invoking_id.name)} {self._clean_text(request.invoking_id.type)}"
        return "HSHA" in text or "HASH" in text

    def _hash_object_known(self, uid: str, request: MethodInput, state: OpalState) -> bool:
        if uid[8:] == "00000000":
            return False

        found = state.find_row_by_uid(uid)
        if found:
            table, _ = found
            table_uid = normalize_uid(table.uid)
            if table_uid and table_uid[:8] in self.HASH_TABLE_PREFIXES:
                return True
            return self._invoker_mentions_hash(request)

        table_uid = f"{uid[:8]}00000000"
        if uid[:8] in self.HASH_TABLE_PREFIXES:
            return state.find_table_by_uid(table_uid) is None

        return uid in state.streams.hash and self._invoker_mentions_hash(request)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(uid):
            return "INVALID_PARAMETER"
        if self._all_arg_names(request) - {"bufferout"}:
            return "INVALID_PARAMETER"

        buffer_status = self._buffer_out_status(request, state)
        if buffer_status:
            return buffer_status

        if not self._hash_object_known(uid, request, state):
            return "FAIL"
        if not self._has_active_session(state):
            return "FAIL"
        if uid in state.streams.hash:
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
                errors.append("HashInit output is missing status_codes")
            else:
                warnings.append("HashInit output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"HashInit status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("HashInit return_values must be empty")
        return errors, warnings

    def _zero_accumulator(self, uid: str, state: OpalState) -> None:
        digest_size = self.HASH_RESULT_BYTES.get(uid[:8])
        if digest_size is None:
            return

        found = state.find_row_by_uid(uid)
        if found:
            table, row = found
        else:
            table = state.get_or_create_table(f"{uid[:8]}00000000")
            row = state.get_row_by_uid(table, uid) or {}

        row["4"] = "00" * digest_size
        state.set_row_by_uid(table, uid, row)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or self._expected_status(request, state) != "SUCCESS":
            return

        # Track that a hash stream is open for this object.
        uid = normalize_uid(request.invoking_id.uid)
        if uid:
            state.streams.hash.add(uid)
            self._zero_accumulator(uid, state)
