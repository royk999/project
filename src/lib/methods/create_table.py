from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import CommonUID, SPUID, TableUID


class CreateTableRule(MethodRule):
    name = "CreateTable"
    """
    Logic:
        required_output_schema():
            accept return_values UID and Rows plus SUCCESS or table-creation failure statuses.
        _expected_status():
            invoking_id.uid must normalize to a UID.
            invoker must be ThisSP/AdminSP/LockingSP/current session SP, or name/type must identify an SP.
            args may only be NewTableName, Kind, GetSetACL, Columns, MinSize, MaxSize, HintSize, CommonName.
            NewTableName, Kind, GetSetACL, Columns, and MinSize are required.
            NewTableName must be non-empty after trimming.
            Kind must parse as 1/object/objecttable or 2/byte/bytetable.
            GetSetACL must be a list and every item must normalize to a UID.
            for object tables, Columns must be dict or list.
            for byte tables, Columns must describe zero columns.
            MinSize must parse and be >= 0.
            MaxSize, when present, must parse and be >= MinSize.
            HintSize, when present, must parse and be >= 0.
            an active session id must exist.
            session.write and session.authenticated must both be true; otherwise NOT_AUTHORIZED.
            table name/common name must not conflict with built-ins or cached table descriptor rows; conflicts return UNIQUENESS_CONFLICT.
            otherwise expect SUCCESS.
        expected_output():
            on SUCCESS, only require status_codes SUCCESS and validate UID/Rows from actual output.
            on failure, expect empty return_values and the failure status.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            failure return_values must be empty.
            on SUCCESS, extract UID/Rows from nested, flat, or list return_values.
            UID may be a table UID or descriptor UID, but must resolve to a valid table UID ending 00000000.
            Rows must parse and be >= 0.
        apply_input_and_output():
            only run when output status is SUCCESS or missing.
            resolve returned UID to table UID; if absent, do nothing.
            create/get the table and set table.meta.rows from returned Rows when present.
            for object table kind, set table.meta.columns to counted Columns + 1.
            for byte table kind, set table.meta.columns to 1.
            compute descriptor UID from table UID; if unavailable, stop.
            create/update the Table table descriptor row with UID, NewTableName, optional CommonName, Kind, column count, Rows/FreeRows, MinSize, and optional MaxSize.
    """

    THIS_SP_UID = CommonUID.THIS_SP
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_SP_UID = SPUID.LOCKING
    TABLE_TABLE_UID = TableUID.TABLE
    TABLE_DESCRIPTOR_PREFIX = "00000001"
    REQUIRED_ARGS = {"newtablename", "kind", "getsetacl", "columns", "minsize"}
    ALLOWED_ARGS = REQUIRED_ARGS | {"maxsize", "hintsize", "commonname"}
    FAILURE_STATUSES = (
        "NOT_AUTHORIZED|INVALID_PARAMETER|UNIQUENESS_CONFLICT|"
        "INSUFFICIENT_SPACE|INSUFFICIENT_ROWS|FAIL"
    )
    BUILTIN_TABLE_NAMES = {
        "accesscontrol",
        "ace",
        "authority",
        "certificates",
        "column",
        "cpin",
        "crypto",
        "cryptosuite",
        "datastore",
        "dataremovalmechanism",
        "kaes128",
        "kaes256",
        "locking",
        "lockinginfo",
        "log",
        "loglist",
        "mbr",
        "mbrcontrol",
        "methodid",
        "secretprotect",
        "sp",
        "spinfo",
        "sptemplates",
        "table",
        "template",
        "tperinfo",
        "type",
    }

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {"UID": "uid", "Rows": "uinteger"},
            "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}",
        }

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _clean_name(self, value: Any) -> str:
        return str(value or "").strip().replace(" ", "").replace("_", "").replace("-", "").lower()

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

    def _is_sp_invoker(self, request: MethodInput, state: OpalState) -> bool:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if invoking_uid in {
            self.THIS_SP_UID,
            self.ADMIN_SP_UID,
            self.LOCKING_SP_UID,
            normalize_uid(state.session.sp_uid),
        }:
            return True
        inv_name = self._clean_name(request.invoking_id.name)
        inv_type = self._clean_name(request.invoking_id.type)
        return inv_name in {"thissp", "sp", "adminsp", "lockingsp"} or inv_type == "sp"

    def _kind_value(self, value: Any) -> Optional[int]:
        parsed = parse_int(value)
        if parsed in (1, 2):
            return parsed
        text = self._clean_name(value)
        if text in {"object", "objecttable"}:
            return 1
        if text in {"byte", "bytetable"}:
            return 2
        return None

    def _count_column_group(self, value: Any) -> int:
        if value in (None, [], {}):
            return 0
        if isinstance(value, dict):
            total = 0
            for item in value.values():
                if isinstance(item, (list, dict)):
                    total += self._count_column_group(item)
                else:
                    total += 1
            return total
        if isinstance(value, list):
            total = 0
            for item in value:
                if isinstance(item, dict):
                    total += len(item)
                elif isinstance(item, list):
                    total += self._count_column_group(item)
                elif item is not None:
                    total += 1
            return total
        return 0

    def _column_count(self, columns: Any) -> int:
        if columns in (None, [], {}):
            return 0
        if isinstance(columns, dict):
            known_groups = (
                "0",
                "00",
                "0x00",
                "isunique",
                "unique",
                "1",
                "01",
                "0x01",
                "iscolumn",
                "columns",
            )
            lower_map = {str(key).lower(): value for key, value in columns.items()}
            if any(key in lower_map for key in known_groups):
                total = 0
                for key in known_groups:
                    if key in lower_map:
                        total += self._count_column_group(lower_map[key])
                return total
            return len(columns)
        if isinstance(columns, list):
            return self._count_column_group(columns)
        return 0

    def _columns_valid(self, kind: int, columns: Any) -> bool:
        if columns is None:
            return False
        if kind == 2:
            return self._column_count(columns) == 0
        return isinstance(columns, (dict, list))

    def _acl_valid(self, value: Any) -> bool:
        if isinstance(value, list):
            return all(normalize_uid(item) is not None for item in value)
        return False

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

    def _table_name_exists(self, name: Any, common_name: Any, state: OpalState) -> bool:
        wanted_name = self._clean_name(name)
        wanted_common = self._clean_name(common_name)
        if wanted_name in self.BUILTIN_TABLE_NAMES and not wanted_common:
            return True

        for table in state.tables.values():
            for row in table.rows.values():
                row_name = self._clean_name(self._row_get(row, "1", "Name"))
                if row_name != wanted_name:
                    continue
                row_common = self._clean_name(self._row_get(row, "2", "CommonName"))
                if not wanted_common or row_common == wanted_common:
                    return True
        return False

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        if not normalize_uid(request.invoking_id.uid):
            return "INVALID_PARAMETER"
        if not self._is_sp_invoker(request, state):
            return "INVALID_PARAMETER"

        arg_names = self._all_arg_names(request)
        if arg_names - self.ALLOWED_ARGS:
            return "INVALID_PARAMETER"
        if not self.REQUIRED_ARGS.issubset(arg_names):
            return "INVALID_PARAMETER"

        table_name = self._arg(request, "NewTableName")
        if table_name is None or str(table_name).strip() == "":
            return "INVALID_PARAMETER"

        kind = self._kind_value(self._arg(request, "Kind"))
        if kind is None:
            return "INVALID_PARAMETER"

        if not self._acl_valid(self._arg(request, "GetSetACL")):
            return "INVALID_PARAMETER"
        if not self._columns_valid(kind, self._arg(request, "Columns")):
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
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        if self._table_name_exists(table_name, self._arg(request, "CommonName"), state):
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

    def _is_hex_uid(self, uid: Optional[str]) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _table_uid_from_result_uid(self, uid: Optional[str]) -> Optional[str]:
        if not self._is_hex_uid(uid):
            return None
        if uid and uid.startswith(self.TABLE_DESCRIPTOR_PREFIX) and not uid.endswith("00000000"):
            return f"{uid[8:]}00000000"
        return uid

    def _descriptor_uid_from_table_uid(self, table_uid: Optional[str]) -> Optional[str]:
        if not self._is_hex_uid(table_uid):
            return None
        if not table_uid or not table_uid.endswith("00000000"):
            return None
        return f"{self.TABLE_DESCRIPTOR_PREFIX}{table_uid[:8]}"

    def _valid_result_table_uid(self, uid: Optional[str]) -> bool:
        table_uid = self._table_uid_from_result_uid(uid)
        return self._is_hex_uid(table_uid) and bool(table_uid and table_uid.endswith("00000000"))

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
                errors.append("CreateTable output is missing status_codes")
            else:
                warnings.append("CreateTable output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"CreateTable status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("CreateTable failure return_values must be empty")
            return errors, warnings

        values = self._extract_values(normalized_output)
        if not self._valid_result_table_uid(normalize_uid(values.get("UID"))):
            errors.append("CreateTable missing valid table UID")
        rows = parse_int(values.get("Rows"))
        if rows is None or rows < 0:
            errors.append("CreateTable missing valid Rows")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if normalized_output.get("status_codes") not in (None, "SUCCESS"):
            return

        # Create a table entry using the returned UID and row count.
        values = self._extract_values(normalized_output)
        uid = self._table_uid_from_result_uid(normalize_uid(values.get("UID")))
        rows = parse_int(values.get("Rows"))
        if not uid:
            return
        table = state.get_or_create_table(uid)
        if rows is not None:
            table.meta.rows = rows

        kind = self._kind_value(self._arg(request, "Kind"))
        if kind == 1:
            table.meta.columns = self._column_count(self._arg(request, "Columns")) + 1
        elif kind == 2:
            table.meta.columns = 1

        descriptor_uid = self._descriptor_uid_from_table_uid(uid)
        if not descriptor_uid:
            return

        table_table = state.get_or_create_table(self.TABLE_TABLE_UID)
        row = state.get_row_by_uid(table_table, descriptor_uid) or {}
        row["0"] = descriptor_uid
        row["1"] = self._arg(request, "NewTableName")
        common_name = self._arg(request, "CommonName")
        if common_name is not None:
            row["2"] = common_name
        if kind is not None:
            row["4"] = kind
        if table.meta.columns is not None:
            row["6"] = table.meta.columns
        if rows is not None:
            row["7"] = rows
            row["8"] = rows
        min_size = parse_int(self._arg(request, "MinSize"))
        if min_size is not None:
            row["b"] = min_size
        max_size = parse_int(self._arg(request, "MaxSize"))
        if max_size is not None:
            row["c"] = max_size
        state.set_row_by_uid(table_table, descriptor_uid, row)
