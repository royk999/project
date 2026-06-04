from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import ObjectUID


class CreateLogRule(MethodRule):
    name = "CreateLog"
    """
    Logic:
    - Normalize the invoking UID.
      - If the invoking UID cannot be normalized, the expected status is INVALID_PARAMETER.
    - Require the invoker to be a LogList object.
      - The default LogList UID and UIDs with the LogList prefix are accepted.
      - An existing table invoker is accepted only when the invoking name normalizes to LogList.
      - An existing row invoker is accepted when row column 1 Name or column 2 CommonName normalizes to LogList.
      - Otherwise the expected status is INVALID_PARAMETER.
    - Validate argument names and required arguments.
      - Required arguments are NewLogTableName, HighSecurity, and MinSize.
      - Optional supported arguments are MaxSize, HintSize, and CommonName.
      - If any unsupported argument is present, the expected status is INVALID_PARAMETER.
      - If any required argument is missing, the expected status is INVALID_PARAMETER.
    - Validate NewLogTableName.
      - The value must be present and not blank after string trimming.
      - If it is blank, the expected status is INVALID_PARAMETER.
    - Validate HighSecurity.
      - It must be bool, integer 0 or 1, true/false, t/f, or yes/no.
      - If it cannot be parsed as boolean, the expected status is INVALID_PARAMETER.
    - Validate MinSize.
      - It must parse as an integer greater than or equal to 0.
      - If parsing fails or it is negative, the expected status is INVALID_PARAMETER.
    - Validate MaxSize when supplied.
      - It must parse as an integer.
      - It must be greater than or equal to MinSize.
      - If either check fails, the expected status is INVALID_PARAMETER.
    - Validate HintSize when supplied.
      - It must parse as an integer greater than or equal to 0.
      - If parsing fails or it is negative, the expected status is INVALID_PARAMETER.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is INVALID_PARAMETER.
    - Require a writable session.
      - If state.session.write is false, the expected status is NOT_AUTHORIZED.
    - Check log-name uniqueness.
      - The literal name log conflicts with the built-in log.
      - Any existing row whose column 1 Name matches the new name case-insensitively is a conflict.
      - If a conflict exists, the expected status is UNIQUENESS_CONFLICT.
    - If every check above passes, the expected status is SUCCESS.
    - Build expected output from status.
      - On failure, return_values must be empty.
      - On success, the rule expects the device to provide LogListUID, LogTableUID, and Rows in return_values.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - On non-SUCCESS actual statuses, return_values must be empty.
      - On SUCCESS, LogListUID and LogTableUID must normalize to UIDs, and Rows must parse as a non-negative integer.
    - Apply state after an actual SUCCESS or omitted status.
      - Extract LogListUID, LogTableUID, and Rows from flat, required/optional, or list return_values.
      - Create state.logs.tables[LogTableUID] and the matching state table when LogTableUID is present.
      - If Rows is present, store it as table.meta.rows for the log table.
      - If LogListUID or LogTableUID is missing, stop after creating the table.
      - Determine the LogList table key from the invoking UID when it has the LogList prefix; otherwise use LogListUID.
      - Create or update the LogList row.
        - Column 1 stores NewLogTableName.
        - Column 2 stores CommonName when supplied.
        - Column 3 stores LogTableUID.
        - Column 5 stores HighSecurity.
    """

    DEFAULT_LOGLIST_UID = ObjectUID.DEFAULT_LOG_LIST
    LOGLIST_UID_PREFIX = "00000A02"
    REQUIRED_ARGS = {"newlogtablename", "highsecurity", "minsize"}
    ALLOWED_ARGS = REQUIRED_ARGS | {"maxsize", "hintsize", "commonname"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {"LogListUID": "uid", "LogTableUID": "uid", "Rows": "uinteger"},
            "status_codes": (
                "SUCCESS|NOT_AUTHORIZED|INVALID_PARAMETER|UNIQUENESS_CONFLICT|"
                "INSUFFICIENT_SPACE|INSUFFICIENT_ROWS|FAIL"
            ),
        }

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

    def _is_boolean(self, value: Any) -> bool:
        if isinstance(value, bool):
            return True
        parsed = parse_int(value)
        if parsed is not None:
            return parsed in (0, 1)
        text = str(value).strip().lower()
        return text in {"true", "false", "t", "f", "yes", "no"}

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

    def _is_loglist_invoker(self, request: MethodInput, state: OpalState) -> bool:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return False
        if invoking_uid == self.DEFAULT_LOGLIST_UID or invoking_uid.startswith(self.LOGLIST_UID_PREFIX):
            return True
        if state.find_table_by_uid(invoking_uid) is not None:
            name = (request.invoking_id.name or "").replace(" ", "").lower()
            return name == "loglist"
        found = state.find_row_by_uid(invoking_uid)
        if not found:
            return False
        _, row = found
        name = self._row_get(row, "1", "Name")
        common_name = self._row_get(row, "2", "CommonName")
        return str(name or common_name or "").replace(" ", "").lower() == "loglist"

    def _log_name_exists(self, name: Any, common_name: Any, state: OpalState) -> bool:
        text = str(name or "").strip().lower()
        if text == "log":
            return True

        for table in state.tables.values():
            for row in table.rows.values():
                row_name = str(self._row_get(row, "1", "Name") or "").strip().lower()
                if row_name == text:
                    return True
        return False

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return "INVALID_PARAMETER"
        if not self._is_loglist_invoker(request, state):
            return "INVALID_PARAMETER"

        arg_names = self._all_arg_names(request)
        if arg_names - self.ALLOWED_ARGS:
            return "INVALID_PARAMETER"
        if not self.REQUIRED_ARGS.issubset(arg_names):
            return "INVALID_PARAMETER"

        log_name = self._arg(request, "NewLogTableName")
        if log_name is None or str(log_name).strip() == "":
            return "INVALID_PARAMETER"

        if not self._is_boolean(self._arg(request, "HighSecurity")):
            return "INVALID_PARAMETER"

        min_size = parse_int(self._arg(request, "MinSize"))
        if min_size is None or min_size < 0:
            return "INVALID_PARAMETER"

        max_arg = self._arg(request, "MaxSize")
        max_size = parse_int(max_arg)
        if max_arg is not None and (max_size is None or max_size < min_size):
            return "INVALID_PARAMETER"

        hint_arg = self._arg(request, "HintSize")
        hint_size = parse_int(hint_arg)
        if hint_arg is not None and (hint_size is None or hint_size < 0):
            return "INVALID_PARAMETER"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write:
            return "NOT_AUTHORIZED"

        if self._log_name_exists(log_name, self._arg(request, "CommonName"), state):
            return "UNIQUENESS_CONFLICT"

        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status == "SUCCESS":
            return {"status_codes": "SUCCESS"}
        return {"return_values": [], "status_codes": status}

    def _extract_values(self, normalized_output: Dict[str, Any]) -> Dict[str, Any]:
        rv = normalized_output.get("return_values") or {}
        if isinstance(rv, dict) and ("required" in rv or "optional" in rv):
            values = {}
            values.update(rv.get("required") or {})
            values.update(rv.get("optional") or {})
            return values
        if isinstance(rv, list) and rv:
            for item in rv:
                if isinstance(item, dict):
                    return item
        if isinstance(rv, dict):
            return rv
        return {}

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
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
                errors.append("CreateLog output is missing status_codes")
            else:
                warnings.append("CreateLog output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"CreateLog status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("CreateLog failure return_values must be empty")
            return errors, warnings

        values = self._extract_values(normalized_output)
        if not normalize_uid(values.get("LogListUID")):
            errors.append("CreateLog missing LogListUID")
        if not normalize_uid(values.get("LogTableUID")):
            errors.append("CreateLog missing LogTableUID")
        rows = parse_int(values.get("Rows"))
        if rows is None or rows < 0:
            errors.append("CreateLog missing valid Rows")
        return errors, warnings

    def _loglist_table_key(self, request: MethodInput, loglist_uid: str) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if invoking_uid and invoking_uid.startswith(self.LOGLIST_UID_PREFIX):
            return invoking_uid
        return loglist_uid

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if normalized_output.get("status_codes") not in (None, "SUCCESS"):
            return

        values = self._extract_values(normalized_output)
        loglist_uid = normalize_uid(values.get("LogListUID"))
        table_uid = normalize_uid(values.get("LogTableUID"))
        rows = parse_int(values.get("Rows"))
        if table_uid:
            state.logs.tables.setdefault(table_uid, [])
            table = state.get_or_create_table(table_uid)
            if rows is not None:
                table.meta.rows = rows

        if not loglist_uid or not table_uid:
            return

        loglist_table = state.get_or_create_table(self._loglist_table_key(request, loglist_uid))
        row = state.get_row_by_uid(loglist_table, loglist_uid) or {}
        row["1"] = self._arg(request, "NewLogTableName")
        common_name = self._arg(request, "CommonName")
        if common_name is not None:
            row["2"] = common_name
        row["3"] = table_uid
        row["5"] = self._arg(request, "HighSecurity")
        state.set_row_by_uid(loglist_table, loglist_uid, row)
