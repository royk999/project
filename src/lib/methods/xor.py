from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid, parse_int, values_equal
from ..uids import AuthorityUID, CommonUID, SPUID, TableUID


class XORRule(MethodRule):
    name = "XOR"
    """
    Logic:
    - If the request itself carries a non-SUCCESS input status, preserve that status as the expected status before doing local checks.
    - Validate the invoking SP.
      - Normalize the invoking UID and require a non-zero 16-byte hex UID.
      - The UID must be ThisSP, AdminSP, LockingSP, or the active session SP.
      - If it is not one of those SP UIDs, the expected status is INVALID_PARAMETER.
    - Accept only PatternInput, DeletePattern, Input, Data, BufferIn, Buffer, and BufferOut arguments.
      - If another argument name is present, the expected status is INVALID_PARAMETER.
    - Validate PatternInput.
      - PatternInput is required.
      - Resolve it as a UID reference from scalar values, dict uid/value fields, or list entries.
      - The resolved UID must be valid.
      - The UID must identify a byte table.
        - DataStore and MBR are byte tables.
        - Otherwise the table descriptor Kind must be 2 when known.
        - Otherwise an existing table with exactly one column and a table UID ending in 00000000 is treated as a byte table.
      - If PatternInput is not a byte table, the expected status is FAIL.
      - If PatternInput is DataStore, require SID authority or Admin authority; otherwise the expected status is NOT_AUTHORIZED.
    - Validate DeletePattern.
      - DeletePattern is required.
      - It must parse as bool, integer 0 or 1, true/t/yes, or false/f/no.
      - If it cannot be parsed, the expected status is INVALID_PARAMETER.
      - If DeletePattern is true and the pattern table is DataStore or MBR, require SID authority or Admin authority; otherwise the expected status is NOT_AUTHORIZED.
    - Resolve and validate the XOR input.
      - Input cannot be combined with top-level Data, BufferIn, or Buffer.
      - Prefer Input when supplied; otherwise combine top-level Data and BufferIn or Buffer.
      - If no input exists, the expected status is INVALID_PARAMETER.
      - Scalar input is accepted directly as bytes-like data when it can later be decoded.
      - Dictionary input must contain only data or buffer fields, and exactly one of those categories.
      - Buffer input must pass full CellBlock validation.
        - Table must be a valid UID when present.
        - Row and column bounds must parse as integers.
        - Bounds must be non-negative and end bounds must not be smaller than start bounds.
        - Byte tables reject StartColumn and EndColumn.
        - Non-byte tables with known metadata must allow the requested column.
      - Buffer input targeting DataStore requires SID authority or Admin authority; otherwise the expected status is NOT_AUTHORIZED.
    - Validate BufferOut when it is supplied.
      - BufferOut must pass full CellBlock validation.
      - BufferOut targeting DataStore requires SID authority or Admin authority.
      - BufferOut targeting MBR also requires SID authority or Admin authority because it is a write.
      - Failed access checks return NOT_AUTHORIZED; malformed CellBlocks return INVALID_PARAMETER.
    - Check byte sizes when the rule can compute them.
      - Decode input bytes from bytes, bytearray, integer byte lists, nested Bytes/Data/Result dicts, or even-length hex strings.
      - For buffer input, read bytes from the target byte table row and slice by StartRow and EndRow.
      - Decode pattern bytes from the pattern byte table row.
      - If pattern length is known and is shorter than input length, the expected status is FAIL.
      - If BufferOut length is known and is shorter than input length, the expected status is FAIL.
    - Require an active session.
      - If no host/session/SP identifier is present in state.session, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - Build expected output from success mode.
      - On failure, return_values must be empty.
      - On success with BufferOut, expect an empty Result because output is written to the buffer target.
      - On success without BufferOut, compute Result when both input bytes and pattern bytes are known and the pattern is long enough.
        - The expected Result is bytewise input XOR pattern encoded as uppercase hex.
        - If bytes cannot be computed, expect a generic byte Result.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - On non-SUCCESS actual statuses, return_values must be empty.
      - On BufferOut success, Result must be empty.
      - On direct success with a computed expected Result, actual Result bytes must match it.
      - On direct success without a computed expected Result, require a Result unless input length is known to be zero.
    - Apply state only after an actual SUCCESS when SUCCESS is also still expected.
      - If Result bytes can be computed and BufferOut is supplied, write those bytes into the BufferOut byte table at StartRow, extending the table bytes with zeroes when needed.
      - If DeletePattern parses to true, read the pattern bytes and overwrite the pattern byte table with the same number of zero bytes.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    DATASTORE_UID = TableUID.DATASTORE
    MBR_UID = TableUID.MBR
    SID_AUTHORITY_UID = AuthorityUID.SID
    THIS_SP_UID = CommonUID.THIS_SP
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_SP_UID = SPUID.LOCKING
    TABLE_TABLE_UID = TableUID.TABLE
    TABLE_DESCRIPTOR_PREFIX = "00000001"
    ALLOWED_ARGS = {"patterninput", "deletepattern", "input", "data", "bufferin", "buffer", "bufferout"}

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

    def _arg_present(self, request: MethodInput, name: str) -> bool:
        wanted = name.lower()
        return any(
            str(key).lower() == wanted
            for source in (request.method.args.required, request.method.args.optional)
            for key in source
        )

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

    def _uidref(self, value: Any) -> Optional[str]:
        if isinstance(value, dict):
            for key in ("uid", "UID", "0", "00", "0x00", "Value", "value"):
                if key in value:
                    return self._uidref(value.get(key))
            return None
        if isinstance(value, list):
            for item in value:
                uid = self._uidref(item)
                if uid:
                    return uid
            return None
        return normalize_uid(value)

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

    def _row_get(self, row: Optional[Dict[str, Any]], *keys: str) -> Any:
        if not row:
            return None
        for key in keys:
            variants = {key, key.lower(), key.upper()}
            if key.startswith("0x"):
                raw = key[2:]
                variants.update({raw, raw.lower(), raw.upper()})
            else:
                variants.update({f"0x{key}", f"0x{key.lower()}"})
                parsed = parse_int(key)
                if parsed is not None:
                    variants.update({format(parsed, "x"), f"0x{parsed:02x}"})
            for variant in variants:
                if variant in row:
                    return row[variant]
        return None

    def _table_descriptor_uid(self, table_uid: str) -> Optional[str]:
        if not self._valid_uid(table_uid) or not table_uid.endswith("00000000"):
            return None
        return f"{self.TABLE_DESCRIPTOR_PREFIX}{table_uid[:8]}"

    def _table_kind(self, uid: str, state: OpalState) -> Optional[int]:
        descriptor_uid = self._table_descriptor_uid(uid)
        if not descriptor_uid:
            return None
        found = state.find_row_by_uid(descriptor_uid)
        if not found:
            table_table = state.find_table_by_uid(self.TABLE_TABLE_UID)
            row = state.get_row_by_uid(table_table, descriptor_uid) if table_table else None
        else:
            _, row = found
        return parse_int(self._row_get(row, "4", "04", "0x04", "Kind"))

    def _is_byte_table_uid(self, uid: Optional[str], state: OpalState) -> bool:
        if not self._valid_uid(uid):
            return False
        if uid in {self.DATASTORE_UID, self.MBR_UID}:
            return True

        kind = self._table_kind(uid, state)
        if kind is not None:
            return kind == 2

        table = state.find_table_by_uid(uid)
        return bool(table is not None and table.meta.columns == 1 and uid.endswith("00000000"))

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

    def _cellblock_int(self, entries: list[Dict[str, Any]], *names: str) -> Optional[int]:
        value = self._cellblock_value(entries, *names)
        if value is None:
            return None
        return parse_int(value)

    def _cellblock_int_valid(self, entries: list[Dict[str, Any]], *names: str) -> bool:
        return not self._has_cellblock_key(entries, *names) or self._cellblock_int(entries, *names) is not None

    def _cellblock_valid(self, value: Any, state: OpalState) -> bool:
        entries = self._cellblock_entries(value)
        if entries is None:
            return False

        table_uid = normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))
        if table_uid is not None and not self._valid_uid(table_uid):
            return False

        for names in (
            ("startRow", "1", "0x01"),
            ("endRow", "2", "0x02"),
            ("startColumn", "3", "0x03"),
            ("endColumn", "4", "0x04"),
        ):
            if not self._cellblock_int_valid(entries, *names):
                return False

        start_row = self._cellblock_int(entries, "startRow", "1", "0x01")
        end_row = self._cellblock_int(entries, "endRow", "2", "0x02")
        start_column = self._cellblock_int(entries, "startColumn", "3", "0x03")
        end_column = self._cellblock_int(entries, "endColumn", "4", "0x04")

        if any(value is not None and value < 0 for value in (start_row, end_row, start_column, end_column)):
            return False
        if start_row is not None and end_row is not None and end_row < start_row:
            return False
        if start_column is not None and end_column is not None and end_column < start_column:
            return False

        is_byte_table = self._is_byte_table_uid(table_uid, state) if table_uid else False
        if is_byte_table and self._has_cellblock_key(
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
        if not is_byte_table and table is not None and table.meta.columns is not None:
            end = end_column if end_column is not None else start_column
            if end is not None and end >= table.meta.columns:
                return False

        return True

    def _authority_can_access_private_byte_table(self, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid)
        return bool(
            authority
            and (
                authority == self.SID_AUTHORITY_UID
                or authority.startswith("000000090001")
            )
        )

    def _cellblock_table_uid(self, value: Any) -> Optional[str]:
        entries = self._cellblock_entries(value)
        if entries is None:
            return None
        return normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))

    def _buffer_access_status(self, value: Any, state: OpalState, *, write: bool) -> Optional[str]:
        if not self._cellblock_valid(value, state):
            return "INVALID_PARAMETER"

        table_uid = self._cellblock_table_uid(value)
        if table_uid == self.DATASTORE_UID:
            if not self._authority_can_access_private_byte_table(state):
                return "NOT_AUTHORIZED"
        if write and table_uid == self.MBR_UID:
            if not self._authority_can_access_private_byte_table(state):
                return "NOT_AUTHORIZED"
        return None

    def _boolean_value(self, value: Any) -> Optional[bool]:
        if isinstance(value, bool):
            return value
        parsed = parse_int(value)
        if parsed is not None:
            if parsed in (0, 1):
                return bool(parsed)
            return None
        text = str(value).strip().lower()
        if text in {"true", "t", "yes"}:
            return True
        if text in {"false", "f", "no"}:
            return False
        return None

    def _input_payload(self, request: MethodInput) -> Any:
        if self._arg_present(request, "Input"):
            return self._arg(request, "Input")

        data = self._arg(request, "Data")
        buffer_in = self._arg(request, "BufferIn")
        buffer = self._arg(request, "Buffer")
        payload = {}
        if data is not None:
            payload["Data"] = data
        if buffer_in is not None:
            payload["BufferIn"] = buffer_in
        if buffer is not None:
            payload["BufferIn"] = buffer
        return payload or None

    def _input_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        if self._all_arg_names(request) - self.ALLOWED_ARGS:
            return "INVALID_PARAMETER"

        has_input = self._arg_present(request, "Input")
        has_top_level_data = self._arg_present(request, "Data")
        has_top_level_buffer = self._arg_present(request, "BufferIn") or self._arg_present(request, "Buffer")
        if has_input and (has_top_level_data or has_top_level_buffer):
            return "INVALID_PARAMETER"

        payload = self._input_payload(request)
        if payload is None:
            return "INVALID_PARAMETER"
        if not isinstance(payload, dict):
            return None

        normalized = {str(key).lower(): value for key, value in payload.items()}
        has_data = "data" in normalized
        has_buffer = "bufferin" in normalized or "buffer" in normalized
        if len(normalized) != int(has_data) + int(has_buffer):
            return "INVALID_PARAMETER"
        if has_data == has_buffer:
            return "INVALID_PARAMETER"

        if has_buffer:
            buffer_value = normalized.get("bufferin", normalized.get("buffer"))
            return self._buffer_access_status(buffer_value, state, write=False)
        return None

    def _pattern_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        if not self._arg_present(request, "PatternInput"):
            return "INVALID_PARAMETER"
        pattern_uid = self._uidref(self._arg(request, "PatternInput"))
        if not self._valid_uid(pattern_uid):
            return "INVALID_PARAMETER"
        if not self._is_byte_table_uid(pattern_uid, state):
            return "FAIL"
        if pattern_uid == self.DATASTORE_UID and not self._authority_can_access_private_byte_table(state):
            return "NOT_AUTHORIZED"

        delete_pattern = self._boolean_value(self._arg(request, "DeletePattern"))
        if delete_pattern and pattern_uid in {self.DATASTORE_UID, self.MBR_UID}:
            if not self._authority_can_access_private_byte_table(state):
                return "NOT_AUTHORIZED"
        return None

    def _delete_pattern_status(self, request: MethodInput) -> Optional[str]:
        if not self._arg_present(request, "DeletePattern"):
            return "INVALID_PARAMETER"
        if self._boolean_value(self._arg(request, "DeletePattern")) is None:
            return "INVALID_PARAMETER"
        return None

    def _buffer_out_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        if not self._arg_present(request, "BufferOut"):
            return None
        return self._buffer_access_status(self._arg(request, "BufferOut"), state, write=True)

    def _bytes_from_value(self, value: Any) -> Optional[bytes]:
        if isinstance(value, bytes):
            return value
        if isinstance(value, bytearray):
            return bytes(value)
        if isinstance(value, list) and all(isinstance(item, int) and 0 <= item <= 255 for item in value):
            return bytes(value)
        if isinstance(value, dict):
            for key in ("Bytes", "bytes", "Data", "data", "Result", "result"):
                if key in value:
                    return self._bytes_from_value(value.get(key))
            return None
        if not isinstance(value, str):
            return None
        text = value.replace(" ", "").strip()
        if text.lower().startswith("0x"):
            text = text[2:]
        if len(text) % 2:
            return None
        if any(ch not in "0123456789abcdefABCDEF" for ch in text):
            return None
        return bytes.fromhex(text)

    def _byte_length(self, value: Any) -> Optional[int]:
        parsed = self._bytes_from_value(value)
        if parsed is None:
            return None
        return len(parsed)

    def _byte_table_bytes(self, uid: Optional[str], state: OpalState) -> Optional[bytes]:
        if not self._valid_uid(uid):
            return None
        found = state.find_row_by_uid(uid)
        row = found[1] if found else None
        return self._bytes_from_value(self._row_get(row, "bytes", "Bytes", "0", "00", "0x00"))

    def _input_bytes(self, request: MethodInput, state: OpalState) -> Optional[bytes]:
        payload = self._input_payload(request)
        if payload is None:
            return None
        if not isinstance(payload, dict):
            return self._bytes_from_value(payload)

        normalized = {str(key).lower(): value for key, value in payload.items()}
        if "data" in normalized:
            return self._bytes_from_value(normalized["data"])

        buffer_value = normalized.get("bufferin", normalized.get("buffer"))
        table_uid = self._cellblock_table_uid(buffer_value)
        table_bytes = self._byte_table_bytes(table_uid, state)
        if table_bytes is None:
            return None

        entries = self._cellblock_entries(buffer_value)
        if entries is None:
            return None
        start = self._cellblock_int(entries, "startRow", "1", "0x01") or 0
        end = self._cellblock_int(entries, "endRow", "2", "0x02")
        if end is None:
            return table_bytes[start:]
        return table_bytes[start : end + 1]

    def _input_length(self, request: MethodInput, state: OpalState) -> Optional[int]:
        input_bytes = self._input_bytes(request, state)
        if input_bytes is not None:
            return len(input_bytes)

        payload = self._input_payload(request)
        if isinstance(payload, dict):
            normalized = {str(key).lower(): value for key, value in payload.items()}
            buffer_value = normalized.get("bufferin", normalized.get("buffer"))
            if buffer_value is not None:
                return self._cellblock_length(buffer_value, state)
        return self._byte_length(payload)

    def _cellblock_length(self, value: Any, state: OpalState) -> Optional[int]:
        entries = self._cellblock_entries(value)
        if entries is None:
            return None
        start = self._cellblock_int(entries, "startRow", "1", "0x01")
        end = self._cellblock_int(entries, "endRow", "2", "0x02")
        if start is not None and end is not None:
            return end - start + 1 if end >= start else None

        table_uid = self._cellblock_table_uid(value)
        table_bytes = self._byte_table_bytes(table_uid, state)
        if table_bytes is None:
            return None
        if start is None:
            return len(table_bytes)
        return max(0, len(table_bytes) - start)

    def _computed_result(self, request: MethodInput, state: OpalState) -> Optional[bytes]:
        input_bytes = self._input_bytes(request, state)
        pattern_bytes = self._byte_table_bytes(self._uidref(self._arg(request, "PatternInput")), state)
        if input_bytes is None or pattern_bytes is None or len(pattern_bytes) < len(input_bytes):
            return None
        return bytes(left ^ right for left, right in zip(input_bytes, pattern_bytes))

    def _size_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        input_length = self._input_length(request, state)
        if input_length is None:
            return None

        pattern_length = self._byte_length(self._byte_table_bytes(self._uidref(self._arg(request, "PatternInput")), state))
        if pattern_length is not None and pattern_length < input_length:
            return "FAIL"

        if self._arg_present(request, "BufferOut"):
            buffer_length = self._cellblock_length(self._arg(request, "BufferOut"), state)
            if buffer_length is not None and buffer_length < input_length:
                return "FAIL"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = normalize_status_code(request.status_codes)
        if input_status and input_status != "SUCCESS":
            return input_status

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._invoking_sp_valid(invoking_uid, state):
            return "INVALID_PARAMETER"

        pattern_status = self._pattern_status(request, state)
        if pattern_status:
            return pattern_status

        delete_status = self._delete_pattern_status(request)
        if delete_status:
            return delete_status

        input_arg_status = self._input_status(request, state)
        if input_arg_status:
            return input_arg_status

        buffer_status = self._buffer_out_status(request, state)
        if buffer_status:
            return buffer_status

        size_status = self._size_status(request, state)
        if size_status:
            return size_status

        if not self._has_active_session(state):
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}

        if self._arg_present(request, "BufferOut"):
            return {"return_values": {"Result": {}}, "status_codes": "SUCCESS"}

        result = self._computed_result(request, state)
        if result is not None:
            return {"return_values": {"Result": result.hex().upper()}, "status_codes": "SUCCESS"}
        return {"return_values": {"Result": "bytes"}, "status_codes": "SUCCESS"}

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

    def _result_bytes(self, return_values: Any) -> Any:
        result = self._extract_result(return_values)
        if isinstance(result, dict):
            for key in ("Bytes", "Data", "Result"):
                if key in result:
                    return result.get(key)
        return result

    def _has_result(self, return_values: Any, *, allow_empty: bool = False) -> bool:
        if allow_empty and self._empty_result(return_values):
            return True
        return self._result_bytes(return_values) not in (None, "", [], {})

    def _result_matches(self, expected: Any, actual: Any) -> bool:
        expected_bytes = self._bytes_from_value(expected)
        actual_bytes = self._bytes_from_value(actual)
        if expected_bytes is not None and actual_bytes is not None:
            return expected_bytes == actual_bytes
        return values_equal(expected, actual)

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
                errors.append("XOR output is missing status_codes")
            else:
                warnings.append("XOR output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"XOR status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._empty_result(return_values):
                errors.append("XOR failure return_values must be empty")
            return errors, warnings

        if self._arg_present(request, "BufferOut"):
            if not self._empty_result(return_values):
                errors.append("XOR with BufferOut must return an empty Result")
            return errors, warnings

        expected_result = self._result_bytes(expected.get("return_values"))
        actual_result = self._result_bytes(return_values)
        if expected_result not in (None, "bytes", "", [], {}):
            if not self._result_matches(expected_result, actual_result):
                errors.append("XOR Result mismatch")
            return errors, warnings

        allow_empty = self._input_length(request, state) == 0
        if not self._has_result(return_values, allow_empty=allow_empty):
            errors.append("XOR success output is missing Result")
        return errors, warnings

    def _set_byte_table_bytes(self, uid: Optional[str], value: bytes, state: OpalState) -> None:
        if not self._valid_uid(uid):
            return
        table = state.get_or_create_table(uid)
        if table.meta.columns is None:
            table.meta.columns = 1
        row = state.get_row_by_uid(table, uid) or {}
        row["bytes"] = value.hex().upper()
        state.set_row_by_uid(table, uid, row)

    def _write_cellblock_bytes(self, cellblock: Any, value: bytes, state: OpalState) -> None:
        table_uid = self._cellblock_table_uid(cellblock)
        if not self._is_byte_table_uid(table_uid, state):
            return

        entries = self._cellblock_entries(cellblock)
        if entries is None:
            return
        start = self._cellblock_int(entries, "startRow", "1", "0x01") or 0
        current = bytearray(self._byte_table_bytes(table_uid, state) or b"")
        required_length = start + len(value)
        if len(current) < required_length:
            current.extend(b"\x00" * (required_length - len(current)))
        current[start:required_length] = value
        self._set_byte_table_bytes(table_uid, bytes(current), state)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or self._expected_status(request, state) != "SUCCESS":
            return

        result = self._computed_result(request, state)
        if result is not None and self._arg_present(request, "BufferOut"):
            self._write_cellblock_bytes(self._arg(request, "BufferOut"), result, state)

        delete_pattern = self._boolean_value(self._arg(request, "DeletePattern"))
        if not delete_pattern:
            return

        pattern_uid = self._uidref(self._arg(request, "PatternInput"))
        pattern_bytes = self._byte_table_bytes(pattern_uid, state)
        if pattern_bytes is not None:
            self._set_byte_table_bytes(pattern_uid, b"\x00" * len(pattern_bytes), state)
