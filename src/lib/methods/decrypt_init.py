from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int


class DecryptInitRule(MethodRule):
    name = "DecryptInit"
    """
    Logic:
    - Normalize the invoking UID and require a non-zero 16-byte hex UID.
      - If the UID is missing, malformed, or all zeroes, the expected status is INVALID_PARAMETER.
    - Accept only the optional IV argument.
      - If any other argument name is present, the expected status is INVALID_PARAMETER.
    - Validate IV when it is supplied.
      - Empty values, empty strings, empty collections, dictionaries, and lists are invalid IV values.
      - Bytes, bytearray, non-empty strings, and scalar values are accepted as IV values.
      - Read the credential row Mode field from column 4 when the row is known.
      - If Mode parses to 0, 7, 8, 9, 10, or 11, IV is disallowed and the expected status is INVALID_PARAMETER.
      - If Mode text is ECB, XTS, LRW, EME, CMC, or XEX, IV is disallowed and the expected status is INVALID_PARAMETER.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is FAIL.
    - Require that no decrypt stream is already open for this credential UID.
      - If the UID is already in state.streams.decrypt, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - return_values must be empty, including nested required/optional or Result forms.
    - Apply state after an actual SUCCESS.
      - Normalize the invoking UID again.
      - If it is present, add it to state.streams.decrypt to mark the decrypt stream as open.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS|FAIL|INVALID_PARAMETER"}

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

    def _arg_present(self, request: MethodInput, name: str) -> bool:
        wanted = name.lower()
        return any(str(key).lower() == wanted for key in request.method.args.required) or any(
            str(key).lower() == wanted for key in request.method.args.optional
        )

    def _all_arg_names(self, request: MethodInput) -> set[str]:
        return {str(key).lower() for key in request.method.args.required} | {
            str(key).lower() for key in request.method.args.optional
        }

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

    def _row_get(self, row: Dict[str, Any] | None, *keys: str) -> Any:
        if not row:
            return None
        for key in keys:
            variants = {key, key.lower(), key.upper()}
            if key.startswith("0x"):
                raw = key[2:]
                variants.update({raw, raw.lower(), raw.upper()})
            else:
                variants.update({f"0x{key}", f"0x{key.lower()}"})
            for variant in variants:
                if variant in row:
                    return row[variant]
        return None

    def _iv_value_valid(self, value: Any) -> bool:
        if value in (None, "", [], {}):
            return False
        if isinstance(value, (bytes, bytearray)):
            return bool(value)
        if isinstance(value, str):
            return bool(value.strip())
        return not isinstance(value, (dict, list))

    def _mode_disallows_iv(self, mode: Any) -> bool:
        parsed = parse_int(mode)
        if parsed in {0, 7, 8, 9, 10, 11}:
            return True
        text = str(mode or "").replace(" ", "").replace("_", "").replace("-", "").upper()
        return text in {"ECB", "XTS", "LRW", "EME", "CMC", "XEX"}

    def _iv_allowed(self, request: MethodInput, state: OpalState) -> bool:
        if not self._arg_present(request, "IV"):
            return True
        if not self._iv_value_valid(self._arg(request, "IV")):
            return False

        uid = normalize_uid(request.invoking_id.uid)
        found = state.find_row_by_uid(uid) if uid else None
        row = found[1] if found else None
        mode = self._row_get(row, "4", "04", "Mode")
        return not self._mode_disallows_iv(mode)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(uid):
            return "INVALID_PARAMETER"
        if self._all_arg_names(request) - {"iv"}:
            return "INVALID_PARAMETER"
        if not self._iv_allowed(request, state):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "FAIL"
        if uid in state.streams.decrypt:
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
            if required in (None, [], {}) and optional in (None, [], {}):
                return True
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
                errors.append("DecryptInit output is missing status_codes")
            else:
                warnings.append("DecryptInit output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"DecryptInit status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("DecryptInit return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        # Track that a decrypt stream is open for this credential.
        uid = normalize_uid(request.invoking_id.uid)
        if uid:
            state.streams.decrypt.add(uid)
