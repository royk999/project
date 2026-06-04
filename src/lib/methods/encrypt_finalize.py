from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class EncryptFinalizeRule(MethodRule):
    name = "EncryptFinalize"
    """
    Logic:
    - Normalize the invoking UID and require a non-zero 16-byte hex UID.
      - If the UID is missing, malformed, or all zeroes, the expected status is INVALID_PARAMETER.
    - Require the method to have no arguments.
      - If required or optional arguments are present, the expected status is INVALID_PARAMETER.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is FAIL.
    - Require an open encrypt stream for this credential UID.
      - If the UID is not in state.streams.encrypt, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - On non-SUCCESS expected statuses, return_values must be empty.
      - On SUCCESS, this rule does not require a particular final Result shape.
    - Apply state only after an actual SUCCESS when SUCCESS is also still expected.
      - Normalize the invoking UID again.
      - Remove it from state.streams.encrypt to close the encrypt stream.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "bytes"}, "status_codes": "SUCCESS|FAIL|INVALID_PARAMETER"}

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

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

    def _has_args(self, request: MethodInput) -> bool:
        return bool(request.method.args.required or request.method.args.optional)

    def _valid_uid(self, uid: str | None) -> bool:
        return bool(
            uid
            and len(uid) == 16
            and uid != "0000000000000000"
            and all(ch in "0123456789ABCDEF" for ch in uid)
        )

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(uid):
            return "INVALID_PARAMETER"
        if self._has_args(request):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "FAIL"
        if uid not in state.streams.encrypt:
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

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
                errors.append("EncryptFinalize output is missing status_codes")
            else:
                warnings.append("EncryptFinalize output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"EncryptFinalize status mismatch: expected {expected_status}, got {status}")

        if expected_status != "SUCCESS" and not self._empty_result(normalized_output.get("return_values")):
            errors.append("EncryptFinalize failure return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or self._expected_status(request, state) != "SUCCESS":
            return

        # Close the encrypt stream for this credential.
        uid = normalize_uid(request.invoking_id.uid)
        if uid:
            state.streams.encrypt.discard(uid)
