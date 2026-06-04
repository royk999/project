from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_status_code, normalize_uid, parse_int
from ..uids import ObjectUID


class SetLagHighRule(MethodRule):
    name = "SetLagHigh"
    """
    Logic:
        required_output_schema():
            require LowPreserved boolean in return_values and SUCCESS or clock failure statuses.
        _expected_status():
            propagate non-SUCCESS input status.
            invoking_id.uid must be valid and exactly ClockTime UID.
            only LagTime is allowed and it must be present.
            an active session id must exist.
            session.write must be true or status is NOT_AUTHORIZED.
            state.clock.trust_mode must exactly be "High"; otherwise expect FAIL.
            otherwise expect SUCCESS.
        expected_output():
            on failure, expect empty return_values and failure status.
            on SUCCESS, require only SUCCESS status and validate LowPreserved from actual output.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            failure return_values must be empty.
            on SUCCESS, LowPreserved must be present.
            LowPreserved must parse as boolean, accepting bool, 0/1, true/t/yes, false/f/no.
        apply_input_and_output():
            if input status was failing or output status is not SUCCESS, do nothing.
            copy request LagTime into state.clock.lag_time when present.
    """

    CLOCK_TIME_TABLE_UID = ObjectUID.CLOCK_TIME
    FAILURE_STATUSES = "NOT_AUTHORIZED|FAIL|INVALID_PARAMETER|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {"LowPreserved": "boolean"},
            "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}",
        }

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: str | None) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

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

    def _arg_names(self, request: MethodInput) -> set[str]:
        return {
            str(key).lower()
            for source in (request.method.args.required, request.method.args.optional)
            for key in source
        }

    def _boolean_value(self, value: Any) -> bool | None:
        if isinstance(value, bool):
            return value
        parsed = parse_int(value)
        if parsed in (0, 1):
            return bool(parsed)
        text = str(value).strip().lower()
        if text in {"true", "t", "yes"}:
            return True
        if text in {"false", "f", "no"}:
            return False
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        input_status = normalize_status_code(request.status_codes)
        if input_status and input_status != "SUCCESS":
            return input_status

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if invoking_uid != self.CLOCK_TIME_TABLE_UID:
            return "FAIL"
        if self._arg(request, "LagTime") is None or self._arg_names(request) != {"lagtime"}:
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write:
            return "NOT_AUTHORIZED"
        if state.clock.trust_mode != "High":
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}
        return {"status_codes": "SUCCESS"}

    def _extract_values(self, normalized_output: Dict[str, Any]) -> Dict[str, Any]:
        rv = normalized_output.get("return_values") or {}
        if isinstance(rv, list):
            merged: Dict[str, Any] = {}
            for item in rv:
                if isinstance(item, dict):
                    merged.update(item)
            if merged:
                return merged
            if rv:
                return {"LowPreserved": rv[0]}
            return {}
        if isinstance(rv, dict):
            if "required" in rv or "optional" in rv:
                values = {}
                values.update(rv.get("required") or {})
                values.update(rv.get("optional") or {})
                return values
            return rv
        return {}

    def _return_values_empty(self, return_values: Any) -> bool:
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        return return_values in (None, [], {})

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
                errors.append("SetLagHigh output is missing status_codes")
            else:
                warnings.append("SetLagHigh output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"SetLagHigh status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        if status != "SUCCESS":
            if not self._return_values_empty(normalized_output.get("return_values")):
                errors.append("SetLagHigh failure return_values must be empty")
            return errors, warnings

        values = self._extract_values(normalized_output)
        if "LowPreserved" not in values:
            errors.append("SetLagHigh missing LowPreserved")
        elif self._boolean_value(values.get("LowPreserved")) is None:
            errors.append("SetLagHigh LowPreserved must be boolean")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        input_status = normalize_status_code(request.status_codes)
        if input_status and input_status != "SUCCESS":
            return
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        # Store lag time from the request to mirror the update.
        lag = self._arg(request, "LagTime")
        if lag is not None:
            state.clock.lag_time = lag
