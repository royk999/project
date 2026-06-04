from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AuthorityUID, CommonUID, MethodUID, ObjectUID, SPUID, TableUID


class IssueSPRule(MethodRule):
    name = "IssueSP"
    """
    Logic:
        required_output_schema():
            accept UID and Size in return_values plus SUCCESS or SP issue failure statuses.
        _expected_status():
            method.uid may be absent, but if present must be IssueSP UID 0000000600000201 or name ISSUESP.
            invoking_id.uid may be absent, symbolic ThisSP/SP/AdminSP, or valid UID; invalid non-symbolic UID gives INVALID_PARAMETER.
            arg names must be exactly SPName, Size, Templates, AdminExch, and Enabled.
            SPName must be non-empty.
            Size must parse and be > 0.
            Enabled must parse as boolean-like value.
            Templates must be a list; each item must resolve to a UID/name/known template and must not duplicate another template.
            Admin template is not allowed in Templates.
            AdminExch must be AES128/AES256, 16/32/128/256, valid hex of 16/32 bytes, or a one-entry AES dict with matching byte length.
            an active session must exist.
            invocation must be from Admin SP context: current session SP must be Admin SP and invoker must be ThisSP/AdminSP/session SP.
            session.write and session.authenticated must both be true.
            AccessControl rows matching ThisSP/AdminSP/session SP and IssueSP must either be absent or have a satisfied ACL; unsatisfied ACL returns NOT_AUTHORIZED.
            SPName must not already exist in SP rows; duplicate returns UNIQUENESS_CONFLICT|FAIL.
            template Instances must be below MaxInstances when MaxInstances is set; otherwise INSUFFICIENT_ROWS|FAIL.
            if TPerInfo SpaceForIssuance is known and requested Size exceeds it, return INSUFFICIENT_SPACE|FAIL.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            failure return_values must be empty.
            on SUCCESS, UID must be a valid SP-table UID starting 00000205 and must not be Admin SP.
            output Size must parse and be > 0.
            if requested Size parsed, allocated Size must be >= requested Size.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            extract UID and Size; if UID is not valid, do nothing.
            lifecycle is issued when Enabled is truthy, else issued-disabled.
            store lifecycle in state.sp_lifecycles.
            create/update SP table row with UID, SPName, session authority as issuer, AdminExch, Size, lifecycle code, and Frozen default False.
            subtract Size from TPerInfo SpaceForIssuance when that row/value exists.
            increment Instances column for every template UID referenced by request.
            append IssueSP history with UID, Size, and lifecycle.
    """

    METHOD_UID = MethodUID.ISSUE_SP
    THIS_SP_UID = CommonUID.THIS_SP
    ADMIN_SP_UID = SPUID.ADMIN
    SP_TABLE_UID = TableUID.SP
    SP_TABLE_PREFIX = "00000205"
    TPERINFO_TABLE_UID = TableUID.TPER_INFO
    TPERINFO_ROW_UID = ObjectUID.TPER_INFO
    TEMPLATE_TABLE_UID = TableUID.TEMPLATE
    REQUIRED_ARGS = {"spname", "size", "templates", "adminexch", "enabled"}
    SYMBOLIC_THIS_SP = {"THISSP", "SP", "ADMINSP"}
    KNOWN_TEMPLATE_NAMES = {"BASE", "CLOCK", "CRYPTO", "LOCKING", "LOG"}
    FAILURE_STATUSES = (
        "NOT_AUTHORIZED|INVALID_PARAMETER|UNIQUENESS_CONFLICT|"
        "INSUFFICIENT_SPACE|INSUFFICIENT_ROWS|FAIL|"
        "SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    )

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {"UID": "uid", "Size": "uinteger"},
            "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}",
        }

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _clean_text(self, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, dict):
            for key in ("uid", "UID", "Name", "name", "MethodID", "InvokingID", "TemplateID", "TemplateObjectUID", "Value", "value"):
                if key in value:
                    return self._clean_text(value.get(key))
            return ""
        text = str(value).strip()
        for marker in ("*", "("):
            if marker in text:
                text = text.split(marker, 1)[0].strip()
        return text

    def _name_key(self, value: Any) -> str:
        return self._clean_text(value).replace(" ", "").replace("_", "").replace("-", "").upper()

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
            for variant in variants:
                if variant in row:
                    return row[variant]
        return None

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

    def _is_admin_sp_invocation(self, request: MethodInput, state: OpalState) -> bool:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        invoking_name = self._name_key(request.invoking_id.name)
        session_sp = normalize_uid(state.session.sp_uid)

        if invoking_uid:
            if invoking_uid in self.SYMBOLIC_THIS_SP:
                return session_sp == self.ADMIN_SP_UID
            return invoking_uid in {self.THIS_SP_UID, self.ADMIN_SP_UID, session_sp} and session_sp == self.ADMIN_SP_UID
        return session_sp == self.ADMIN_SP_UID and invoking_name in {"", *self.SYMBOLIC_THIS_SP}

    def _truthy(self, value: Any) -> Optional[bool]:
        if isinstance(value, bool):
            return value
        parsed = parse_int(value)
        if parsed is not None:
            return parsed != 0
        text = str(value or "").strip().lower()
        if text in {"true", "t", "yes", "y", "enabled"}:
            return True
        if text in {"false", "f", "no", "n", "disabled"}:
            return False
        return None

    def _hex_byte_length(self, value: Any) -> Optional[int]:
        if isinstance(value, (bytes, bytearray)):
            return len(value)
        if not isinstance(value, str):
            return None
        text = value.replace(" ", "").strip()
        if text.lower().startswith("0x"):
            text = text[2:]
        if not text or len(text) % 2:
            return None
        if any(ch not in "0123456789abcdefABCDEF" for ch in text):
            return None
        return len(text) // 2

    def _admin_exch_valid(self, value: Any) -> bool:
        parsed = parse_int(value)
        if parsed in {16, 32, 128, 256}:
            return True
        if self._name_key(value) in {"AES128", "AES256"}:
            return True
        if isinstance(value, dict):
            entries = [(self._name_key(key), val) for key, val in value.items() if val not in (None, "", [], {})]
            if len(entries) != 1:
                return False
            key, val = entries[0]
            size = self._hex_byte_length(val)
            if key in {"AES128", "AES_128"}:
                return size == 16
            if key in {"AES256", "AES_256"}:
                return size == 32
            return size in {16, 32}
        return self._hex_byte_length(value) in {16, 32}

    def _template_values(self, request: MethodInput) -> Optional[list[Any]]:
        templates = self._arg(request, "Templates")
        if not isinstance(templates, list):
            return None
        return templates

    def _template_uid(self, value: Any) -> Optional[str]:
        uid = normalize_uid(self._clean_text(value))
        return uid if self._valid_uid(uid) else None

    def _find_template_row_by_name(self, value: Any, state: OpalState) -> Optional[Dict[str, Any]]:
        wanted = self._name_key(value)
        if not wanted:
            return None
        template_table = state.find_table_by_uid(self.TEMPLATE_TABLE_UID)
        tables = [template_table] if template_table is not None else []
        tables.extend(table for table in state.tables.values() if table not in tables)
        for table in tables:
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_name = self._name_key(self._row_get(row, "1", "01", "Name"))
                if row_name == wanted:
                    return row
        return None

    def _template_is_admin(self, value: Any, state: OpalState) -> bool:
        if self._name_key(value) == "ADMIN":
            return True
        uid = self._template_uid(value)
        if not uid:
            return False
        found = state.find_row_by_uid(uid)
        row_name = self._name_key(self._row_get(found[1] if found else None, "1", "01", "Name"))
        return row_name == "ADMIN" or uid == ObjectUID.TEMPLATE_ADMIN

    def _template_row(self, value: Any, state: OpalState) -> Optional[Dict[str, Any]]:
        uid = self._template_uid(value)
        if uid:
            found = state.find_row_by_uid(uid)
            if found:
                return found[1]
        return self._find_template_row_by_name(value, state)

    def _templates_valid(self, request: MethodInput, state: OpalState) -> bool:
        templates = self._template_values(request)
        if templates is None:
            return False
        seen: set[str] = set()
        for item in templates:
            uid = self._template_uid(item)
            name = self._name_key(item)
            if not uid and not name:
                return False
            if not uid and name not in self.KNOWN_TEMPLATE_NAMES and self._find_template_row_by_name(item, state) is None:
                return False
            key = uid or name
            if key in seen:
                return False
            seen.add(key)
            if self._template_is_admin(item, state):
                return False
        return True

    def _template_instance_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        templates = self._template_values(request) or []
        for item in templates:
            row = self._template_row(item, state)
            if not row:
                continue
            instances = parse_int(self._row_get(row, "3", "03", "Instances"))
            max_instances = parse_int(self._row_get(row, "4", "04", "MaxInstances"))
            if max_instances is not None and max_instances > 0 and instances is not None and instances >= max_instances:
                return "INSUFFICIENT_ROWS|FAIL"
        return None

    def _sp_name_exists(self, sp_name: Any, state: OpalState) -> bool:
        wanted = self._name_key(sp_name)
        if not wanted:
            return False
        sp_table = state.find_table_by_uid(self.SP_TABLE_UID)
        tables = [sp_table] if sp_table is not None else []
        tables.extend(table for table in state.tables.values() if table not in tables)
        for table in tables:
            for row_uid, row in table.rows.items():
                if not isinstance(row, dict):
                    continue
                row_object_uid = normalize_uid(self._row_get(row, "0", "00", "UID") or row_uid)
                if not row_object_uid or not row_object_uid.startswith(self.SP_TABLE_PREFIX):
                    continue
                row_name = self._name_key(self._row_get(row, "1", "01", "Name"))
                if row_name == wanted:
                    return True
        return False

    def _space_for_issuance(self, state: OpalState) -> Optional[int]:
        found = state.find_row_by_uid(self.TPERINFO_ROW_UID)
        if found:
            space = parse_int(self._row_get(found[1], "6", "06", "SpaceForIssuance"))
            if space is not None:
                return space
        table = state.find_table_by_uid(self.TPERINFO_TABLE_UID)
        if table:
            for row in table.rows.values():
                space = parse_int(self._row_get(row, "6", "06", "SpaceForIssuance"))
                if space is not None:
                    return space
        return None

    def _method_ref_is_issue_sp(self, value: Any) -> bool:
        uid = normalize_uid(self._clean_text(value))
        if uid == self.METHOD_UID:
            return True
        return self._name_key(value) == "ISSUESP"

    def _uidref_matches(self, value: Any, candidates: set[str]) -> bool:
        uid = normalize_uid(self._clean_text(value))
        if uid and uid in candidates:
            return True
        name = self._name_key(value)
        return bool(name and name in {"THISSP", "SP", "ADMINSP"} and self.THIS_SP_UID in candidates)

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid) if state.session.authenticated else None
        exchange_authority = normalize_uid(state.session.exchange_authority_uid)
        text = self._name_key(token)
        uid = normalize_uid(self._clean_text(token))

        if text == "ANYBODY":
            return True
        if text in {"HOSTSIGNING", "HOSTSIGNINGAUTHORITY"}:
            return bool(authority)
        if text in {"HOSTEXCHANGE", "HOSTEXCHANGEAUTHORITY", "SPEXCHANGE", "SPEXCHANGEAUTHORITY"}:
            return bool(exchange_authority)
        if text in {"ISSUER", "ISSUERS", "MAKER", "MAKERS", "ORG"}:
            return bool(authority or exchange_authority)
        if text in {"SID", "ADMIN", "ADMINS"}:
            return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
        if text.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))

        if self._valid_uid(uid):
            if uid == AuthorityUID.ANYBODY:
                return True
            if uid in {authority, exchange_authority}:
                return True
            if uid.endswith("0000"):
                return bool((authority and authority.startswith(uid[:-4])) or (exchange_authority and exchange_authority.startswith(uid[:-4])))
        return False

    def _evaluate_boolean_expression(self, expr: Any, state: OpalState) -> bool:
        if expr in (None, "", []):
            return False
        if isinstance(expr, dict):
            return any(self._evaluate_boolean_expression(value, state) for value in expr.values())
        if isinstance(expr, list):
            stack: list[bool] = []
            for item in expr:
                key = self._name_key(item)
                if key in {"AND", "0"} and len(stack) >= 2:
                    right = stack.pop()
                    left = stack.pop()
                    stack.append(left and right)
                elif key in {"OR", "1"} and len(stack) >= 2:
                    right = stack.pop()
                    left = stack.pop()
                    stack.append(left or right)
                else:
                    stack.append(self._authority_matches(item, state))
            return bool(stack and stack[-1])

        text = str(expr).strip()
        if not text:
            return False
        text = text.replace("(", " ").replace(")", " ")
        or_parts = [part.strip() for part in text.replace(" or ", " OR ").split(" OR ")]
        for or_part in or_parts:
            and_parts = [part.strip() for part in or_part.replace(" and ", " AND ").split(" AND ")]
            if and_parts and all(self._authority_matches(part, state) for part in and_parts):
                return True
        return False

    def _acl_entries(self, value: Any) -> list[Any]:
        if value in (None, "", []):
            return []
        if isinstance(value, dict):
            active = value.get("Active", value.get("active", True))
            if active in (False, 0, "0", "false", "False"):
                return []
            for key in ("ACE", "ace", "UID", "uid", "Name", "name"):
                if key in value:
                    return self._acl_entries(value.get(key))
            entries: list[Any] = []
            for item in value.values():
                entries.extend(self._acl_entries(item))
            return entries
        if isinstance(value, list):
            entries = []
            for item in value:
                entries.extend(self._acl_entries(item))
            return entries
        text = self._clean_text(value)
        if " AND " in text.upper() or " OR " in text.upper():
            return [text]
        return [part.strip() for part in text.split(",") if part.strip()]

    def _acl_satisfied(self, acl_value: Any, state: OpalState) -> bool:
        entries = self._acl_entries(acl_value)
        if not entries:
            return False
        for entry in entries:
            uid = normalize_uid(self._clean_text(entry))
            if self._valid_uid(uid):
                found = state.find_row_by_uid(uid)
                expr = self._row_get(found[1] if found else None, "3", "03", "BooleanExpr")
                if expr is not None and self._evaluate_boolean_expression(expr, state):
                    return True
                if expr is None and self._authority_matches(uid, state):
                    return True
            elif self._evaluate_boolean_expression(entry, state):
                return True
        return False

    def _access_control_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        session_sp = normalize_uid(state.session.sp_uid)
        candidates = {self.THIS_SP_UID}
        if invoking_uid:
            candidates.add(invoking_uid)
        if session_sp:
            candidates.add(session_sp)

        for table in state.tables.values():
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "MethodID")
                if not self._uidref_matches(row_invoking, candidates):
                    continue
                if not self._method_ref_is_issue_sp(row_method):
                    continue
                if not self._acl_satisfied(self._row_get(row, "4", "04", "ACL"), state):
                    return "NOT_AUTHORIZED"
                return None
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID and self._name_key(request.method.uid) != "ISSUESP":
            return "INVALID_PARAMETER"
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if invoking_uid and not self._valid_uid(invoking_uid) and invoking_uid not in self.SYMBOLIC_THIS_SP:
            return "INVALID_PARAMETER"

        arg_names = self._all_arg_names(request)
        if arg_names != self.REQUIRED_ARGS:
            return "INVALID_PARAMETER"

        sp_name = self._arg(request, "SPName")
        if sp_name is None or self._clean_text(sp_name) == "":
            return "INVALID_PARAMETER"

        requested_size = parse_int(self._arg(request, "Size"))
        if requested_size is None or requested_size <= 0:
            return "INVALID_PARAMETER"

        enabled = self._truthy(self._arg(request, "Enabled"))
        if enabled is None:
            return "INVALID_PARAMETER"

        if not self._templates_valid(request, state):
            return "INVALID_PARAMETER"
        if not self._admin_exch_valid(self._arg(request, "AdminExch")):
            return "INVALID_PARAMETER"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not self._is_admin_sp_invocation(request, state):
            return "NOT_AUTHORIZED"
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        access_status = self._access_control_status(request, state)
        if access_status:
            return access_status

        if self._sp_name_exists(sp_name, state):
            return "UNIQUENESS_CONFLICT|FAIL"

        template_status = self._template_instance_status(request, state)
        if template_status:
            return template_status

        available = self._space_for_issuance(state)
        if available is not None and requested_size > available:
            return "INSUFFICIENT_SPACE|FAIL"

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
        if isinstance(return_values, dict):
            return all(value in (None, [], {}) for value in return_values.values())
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
                errors.append("IssueSP output is missing status_codes")
            else:
                warnings.append("IssueSP output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"IssueSP status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("IssueSP failure return_values must be empty")
            return errors, warnings

        values = self._extract_values(normalized_output)
        uid = normalize_uid(values.get("UID"))
        if not self._valid_uid(uid) or not uid.startswith(self.SP_TABLE_PREFIX) or uid == self.ADMIN_SP_UID:
            errors.append("IssueSP missing valid issued SP UID")

        requested_size = parse_int(self._arg(request, "Size"))
        allocated_size = parse_int(values.get("Size"))
        if allocated_size is None or allocated_size <= 0:
            errors.append("IssueSP missing valid allocated Size")
        elif requested_size is not None and allocated_size < requested_size:
            errors.append("IssueSP allocated Size is smaller than requested Size")
        return errors, warnings

    def _lifecycle_from_request(self, request: MethodInput) -> str:
        return "issued" if self._truthy(self._arg(request, "Enabled")) is not False else "issued-disabled"

    def _lifecycle_code(self, lifecycle: str) -> int:
        return 0 if lifecycle == "issued" else 1

    def _update_space_for_issuance(self, size: Optional[int], state: OpalState) -> None:
        if size is None:
            return
        found = state.find_row_by_uid(self.TPERINFO_ROW_UID)
        if not found:
            return
        table, row = found
        current = parse_int(self._row_get(row, "6", "06", "SpaceForIssuance"))
        if current is None:
            return
        row["6"] = max(current - size, 0)
        state.set_row_by_uid(table, self.TPERINFO_ROW_UID, row)

    def _increment_template_instances(self, request: MethodInput, state: OpalState) -> None:
        for item in self._template_values(request) or []:
            uid = self._template_uid(item)
            if not uid:
                continue
            found = state.find_row_by_uid(uid)
            if not found:
                continue
            table, row = found
            instances = parse_int(self._row_get(row, "3", "03", "Instances"))
            row["3"] = (instances or 0) + 1
            state.set_row_by_uid(table, uid, row)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        values = self._extract_values(normalized_output)
        uid = normalize_uid(values.get("UID"))
        size = parse_int(values.get("Size"))
        if not self._valid_uid(uid):
            return

        lifecycle = self._lifecycle_from_request(request)
        state.sp_lifecycles[uid] = lifecycle

        sp_table = state.get_or_create_table(self.SP_TABLE_UID)
        row = state.get_row_by_uid(sp_table, uid) or {}
        row["0"] = uid
        row["1"] = self._arg(request, "SPName")
        if state.session.authority_uid:
            row["2"] = state.session.authority_uid
        if self._arg(request, "AdminExch") is not None:
            row["3"] = self._arg(request, "AdminExch")
        if size is not None:
            row["5"] = size
        row["6"] = self._lifecycle_code(lifecycle)
        row.setdefault("7", False)
        state.set_row_by_uid(sp_table, uid, row)

        self._update_space_for_issuance(size, state)
        self._increment_template_instances(request, state)
        state.history.append({"method": "IssueSP", "uid": uid, "size": size, "lifecycle": lifecycle})
