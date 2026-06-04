from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


class HMACFinalizeRule(MethodRule):
    name = "HMACFinalize"
    """
    Logic:
    - Normalize the invoking UID and require a non-zero 16-byte hex UID.
      - If the UID is missing, malformed, or all zeroes, the expected status is INVALID_PARAMETER.
    - Require the method to have no arguments.
      - If required or optional arguments are present, the expected status is INVALID_PARAMETER.
    - Validate that the invoking object is a known hash/HMAC object.
      - Reject table UIDs ending in 00000000.
      - Accept rows in hash-prefix tables.
      - Accept rows in other tables only when the invoking name or type mentions hash.
      - Accept unknown hash-prefix rows only when the corresponding table does not already exist.
      - Accept an object already in state.streams.hmac when the invoking text mentions hash.
      - Otherwise the expected status is FAIL.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is FAIL.
    - Require an open HMAC stream for this object UID.
      - If the UID is not in state.streams.hmac, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - Build expected output from status.
      - On failure, return_values must be empty.
      - On success, this rule accepts the final result shape and does not enforce a specific Result value.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - On non-SUCCESS actual statuses, return_values must be empty.
    - Apply state only after an actual SUCCESS when SUCCESS is also still expected.
      - Remove the invoking UID from state.streams.hmac to close the HMAC stream.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    HASH_TABLE_PREFIXES = {"0000001D", "0000001E", "0000001F", "00000020"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "bytes"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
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

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(
            uid
            and len(uid) == 16
            and uid != "0000000000000000"
            and all(ch in "0123456789ABCDEF" for ch in uid)
        )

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

        return uid in state.streams.hmac and self._invoker_mentions_hash(request)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(uid):
            return "INVALID_PARAMETER"
        if self._has_args(request):
            return "INVALID_PARAMETER"
        if not self._hash_object_known(uid, request, state):
            return "FAIL"
        if not self._has_active_session(state):
            return "FAIL"
        if uid not in state.streams.hmac:
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}
        return {"status_codes": "SUCCESS"}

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
                errors.append("HMACFinalize output is missing status_codes")
            else:
                warnings.append("HMACFinalize output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"HMACFinalize status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        if status != "SUCCESS" and not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("HMACFinalize failure return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or self._expected_status(request, state) != "SUCCESS":
            return

        # Close the HMAC stream for this object.
        uid = normalize_uid(request.invoking_id.uid)
        if uid:
            state.streams.hmac.discard(uid)
