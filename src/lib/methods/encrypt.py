from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int


class EncryptRule(MethodRule):
    name = "Encrypt"
    """
    Logic:
    - Normalize the invoking UID and require a non-zero 16-byte hex UID.
      - If the UID is missing, malformed, or all zeroes, the expected status is INVALID_PARAMETER.
    - Resolve the input payload.
      - Prefer the Input argument when it is supplied.
      - Otherwise wrap top-level Data as {Data: value}.
      - Otherwise wrap top-level Buffer as {Buffer: value}.
      - If no input source exists, the expected status is INVALID_PARAMETER.
    - Validate the input payload.
      - Scalar input is accepted directly.
      - Dictionary input must contain exactly one of Data or Buffer.
      - If both Data and Buffer are present, or neither is present, the expected status is INVALID_PARAMETER.
      - If Buffer is used, validate it as one CellBlock dictionary or a list of CellBlock dictionaries.
        - Every entry must be a dictionary.
        - StartColumn and EndColumn are parsed when present.
        - If both columns are present and EndColumn is less than StartColumn, the expected status is INVALID_PARAMETER.
    - Validate BufferOut when it is supplied.
      - BufferOut must pass the same CellBlock shape and column-order validation as Buffer input.
      - If it does not, the expected status is INVALID_PARAMETER.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is FAIL.
    - Require an open encrypt stream for this credential UID.
      - If the UID is not in state.streams.encrypt, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - Build expected output from BufferOut.
      - If BufferOut is supplied, expect an empty Result because output is written to the buffer target.
      - If BufferOut is absent, success must return a Result payload.
      - On failure, return_values must be empty.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - On failure statuses, require empty return_values.
      - On success with BufferOut, require empty return_values or empty Result.
      - On success without BufferOut, require a non-empty Result.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "bytes"}, "status_codes": "SUCCESS|FAIL|INVALID_PARAMETER"}

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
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

    def _valid_uid(self, uid: str | None) -> bool:
        return bool(
            uid
            and len(uid) == 16
            and uid != "0000000000000000"
            and all(ch in "0123456789ABCDEF" for ch in uid)
        )

    def _cellblock_valid(self, value: Any) -> bool:
        if isinstance(value, dict):
            entries = [value]
        elif isinstance(value, list):
            entries = value
        else:
            return False

        start_column = None
        end_column = None
        for entry in entries:
            if not isinstance(entry, dict):
                return False
            for key, item in entry.items():
                name = str(key).lower()
                if name in {"startcolumn", "3", "0x03"}:
                    start_column = parse_int(item)
                elif name in {"endcolumn", "4", "0x04"}:
                    end_column = parse_int(item)

        if start_column is not None and end_column is not None and end_column < start_column:
            return False
        return True

    def _input_payload(self, request: MethodInput) -> Any:
        value = self._arg(request, "Input")
        if value is not None:
            return value

        data = self._arg(request, "Data")
        if data is not None:
            return {"Data": data}

        buffer = self._arg(request, "Buffer")
        if buffer is not None:
            return {"Buffer": buffer}

        return None

    def _has_valid_input(self, request: MethodInput) -> bool:
        payload = self._input_payload(request)
        if payload is None:
            return False

        if not isinstance(payload, dict):
            return True

        normalized = {str(key).lower(): value for key, value in payload.items()}
        has_data = "data" in normalized
        has_buffer = "buffer" in normalized
        if has_data == has_buffer:
            return False
        if has_buffer and not self._cellblock_valid(normalized["buffer"]):
            return False
        return True

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(uid):
            return "INVALID_PARAMETER"
        if not self._has_valid_input(request):
            return "INVALID_PARAMETER"
        buffer_out = self._arg(request, "BufferOut")
        if buffer_out is not None and not self._cellblock_valid(buffer_out):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "FAIL"
        if uid not in state.streams.encrypt:
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        expected = {"status_codes": self._expected_status(request, state)}
        if self._arg(request, "BufferOut") is not None:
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
            if required in (None, [], {}) and optional in (None, [], {}):
                return True
        return False

    def _has_result(self, return_values: Any) -> bool:
        if isinstance(return_values, dict) and "Result" in return_values:
            return return_values.get("Result") not in (None, "", [], {})
        return return_values not in (None, [], {})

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
                errors.append("Encrypt output is missing status_codes")
            else:
                warnings.append("Encrypt output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Encrypt status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if expected_status != "SUCCESS":
            if not self._empty_result(return_values):
                errors.append("Encrypt failure return_values must be empty")
            return errors, warnings

        if self._arg(request, "BufferOut") is not None:
            if not self._empty_result(return_values):
                errors.append("Encrypt with BufferOut must return an empty Result")
        elif not self._has_result(return_values):
            errors.append("Encrypt success output is missing Result")

        return errors, warnings
