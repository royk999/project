from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from ..uids import ACE_DEFAULT_EXPRESSIONS as KNOWN_ACE_EXPRESSIONS, ACE_NAME_TO_UID, METHOD_NAME_TO_UID, AuthorityUID, MethodUID, TableUID
from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid


ACCESS_CONTROL_TABLE_UID = TableUID.LOCAL_ACCESS_CONTROL
ACE_TABLE_UID = TableUID.LOCAL_ACE
ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
SID_AUTHORITY_UID = AuthorityUID.SID
REMOVE_ACE_METHOD_NAME_TO_UID = {
    **METHOD_NAME_TO_UID,
    "DELETE": MethodUID.DELETE,
    "CREATETABLE": MethodUID.CREATE_TABLE,
    "DELETESP": MethodUID.DELETE_SP,
    "GETFREESPACE": MethodUID.GET_FREE_SPACE,
    "GETFREEROWS": MethodUID.GET_FREE_ROWS,
    "CREATEROW": MethodUID.CREATE_ROW,
    "DELETEROW": MethodUID.DELETE_ROW,
}


class RemoveACERule(MethodRule):
    name = "RemoveACE"
    """
    Logic:
        required_output_schema():
            require empty return_values and status SUCCESS or configured failure statuses.
        _expected_status():
            invoking_id.uid must be a valid UID and exactly AccessControl table UID; otherwise NOT_AUTHORIZED.
            arg names must be exactly InvokingID, MethodID, and ACE.
            InvokingID, MethodID, and ACE must resolve to valid refs/names.
            an active session id must exist; otherwise INVALID_PARAMETER.
            session.write must be true; otherwise NOT_AUTHORIZED.
            locate the matching AccessControl row by InvokingID and MethodID.
            if row is missing, expect NOT_AUTHORIZED.
            read RemoveACEACL from column 7/07/0x07/RemoveACEACL and require a satisfied ACE expression.
            ACE to remove must exist as known/cached ACE.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty in all cases.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            resolve ACE; if missing, do nothing.
            find matching AccessControl row; if table/row/uid is missing, do nothing.
            choose ACL column among 4/04/0x04/ACL/acl, defaulting to 4.
            if ACE is not currently in the ACL entries, do nothing.
            remove every matching ACE entry, save row, and append RemoveACE history with InvokingID, MethodID, ACE, and SUCCESS.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    ALLOWED_ARGS = {"invokingid", "methodid", "ace"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: Optional[str]) -> bool:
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

    def _all_arg_names(self, request: MethodInput) -> Set[str]:
        return {str(key).lower() for key in request.method.args.required} | {
            str(key).lower() for key in request.method.args.optional
        }

    def _clean_text(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, dict):
            for key in ("uid", "UID", "Name", "name", "ACE", "MethodID", "InvokingID"):
                if key in value:
                    return self._clean_text(value.get(key))
            return None
        text = str(value).strip()
        if not text:
            return None
        for marker in ("*", "("):
            if marker in text:
                text = text.split(marker, 1)[0].strip()
        return text or None

    def _name_key(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        return text.replace(" ", "").upper()

    def _uidref(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        uid = normalize_uid(text)
        return uid if self._valid_uid(uid) else None

    def _method_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if not key:
            return None
        return REMOVE_ACE_METHOD_NAME_TO_UID.get(key)

    def _ace_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if not key:
            return None
        return ACE_NAME_TO_UID.get(key)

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

    def _matching_ref(self, left: Any, right: Any, *, method: bool = False) -> bool:
        if method:
            left_ref = self._method_ref(left)
            right_ref = self._method_ref(right)
        else:
            left_ref = self._uidref(left)
            right_ref = self._uidref(right)
        if left_ref and right_ref:
            return left_ref == right_ref
        left_name = self._name_key(left)
        right_name = self._name_key(right)
        return bool(left_name and right_name and left_name == right_name)

    def _find_access_control_row(
        self,
        request: MethodInput,
        state: OpalState,
    ) -> Tuple[Any, Optional[str], Optional[Dict[str, Any]]]:
        target_invoking = self._uidref(self._arg(request, "InvokingID"))
        target_method = self._method_ref(self._arg(request, "MethodID"))
        if not target_invoking or not target_method:
            return None, None, None

        tables = []
        table = state.find_table_by_uid(ACCESS_CONTROL_TABLE_UID)
        if table is not None:
            tables.append(table)
        tables.extend(t for t in state.tables.values() if t not in tables)

        for candidate_table in tables:
            for row_uid, row in candidate_table.rows.items():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "01", "0x01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "0x02", "MethodID")
                if self._matching_ref(row_invoking, target_invoking) and self._matching_ref(
                    row_method,
                    target_method,
                    method=True,
                ):
                    return candidate_table, row_uid, row

        return None, None, None

    def _acl_entries(self, value: Any) -> List[str]:
        entries: List[str] = []
        if value in (None, "", []):
            return entries
        if isinstance(value, dict):
            active = value.get("Active", value.get("active", True))
            if active in (False, 0, "0", "false", "False"):
                return entries
            for key in ("ACE", "ace", "UID", "uid", "Name", "name"):
                ace = self._ace_ref(value.get(key))
                if ace:
                    return [ace]
            for item in value.values():
                entries.extend(self._acl_entries(item))
            return entries
        if isinstance(value, list):
            for item in value:
                entries.extend(self._acl_entries(item))
            return entries

        text = self._clean_text(value)
        if text is None:
            return entries
        ace = self._ace_ref(text)
        if ace:
            return [ace]
        if "," in text:
            for part in text.split(","):
                entries.extend(self._acl_entries(part))
        return entries

    def _ace_row(self, ace_uid: str, state: OpalState) -> Optional[Dict[str, Any]]:
        found = state.find_row_by_uid(ace_uid)
        if found:
            _, row = found
            return row
        return None

    def _known_ace_expression(self, ace_uid: str) -> Optional[str]:
        expr = KNOWN_ACE_EXPRESSIONS.get(ace_uid)
        if expr is not None:
            return expr
        for prefix, pattern_expr in {
            "00000008000440": "Admins",
            "000000080003A8": "Admins OR UserMMMM",
            "000000080003B0": "Admins",
            "000000080003B8": "Admins",
            "000000080003D0": "Admins",
            "000000080003E0": "Admins",
            "000000080003E8": "Admins",
            "000000080003F0": "Admins",
        }.items():
            if ace_uid.startswith(prefix):
                return pattern_expr
        return None

    def _ace_exists(self, ace_uid: str, state: OpalState) -> bool:
        if self._known_ace_expression(ace_uid) is not None:
            return True
        ace_table = state.find_table_by_uid(ACE_TABLE_UID)
        if ace_table and state.get_row_by_uid(ace_table, ace_uid) is not None:
            return True
        return self._ace_row(ace_uid, state) is not None

    def _authority_matches(self, token: str, state: OpalState) -> bool:
        normalized = self._uidref(token)
        authority = state.session.authority_uid if state.session.authenticated else None
        if normalized:
            if normalized == ANYBODY_AUTHORITY_UID:
                return True
            if authority and normalized == authority:
                return True
            if normalized.endswith("0000") and authority:
                return authority.startswith(normalized[:-4])
            return False

        key = self._name_key(token)
        if key == "ANYBODY":
            return True
        if key == "SID":
            return authority == SID_AUTHORITY_UID
        if key in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == SID_AUTHORITY_UID or authority.startswith("000000090001")))
        if key and key.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
        return False

    def _evaluate_boolean_expression(self, expr: Any, state: OpalState) -> bool:
        if expr in (None, ""):
            return False
        if isinstance(expr, dict):
            return any(self._evaluate_boolean_expression(value, state) for value in expr.values())
        if isinstance(expr, list):
            stack: List[bool] = []
            for item in expr:
                token = self._clean_text(item)
                key = self._name_key(token)
                if key in {"AND", "0"} and len(stack) >= 2:
                    right = stack.pop()
                    left = stack.pop()
                    stack.append(left and right)
                elif key in {"OR", "1"} and len(stack) >= 2:
                    right = stack.pop()
                    left = stack.pop()
                    stack.append(left or right)
                else:
                    stack.append(self._authority_matches(token or "", state))
            return bool(stack and stack[-1])

        text = str(expr).strip()
        if not text:
            return False
        if "*" in text:
            text = text.split("*", 1)[0].strip()
        normalized = text.replace("(", " ").replace(")", " ")
        or_parts = [part.strip() for part in normalized.split(" OR ")]
        for or_part in or_parts:
            and_parts = [part.strip() for part in or_part.split(" AND ")]
            if and_parts and all(self._authority_matches(part, state) for part in and_parts):
                return True
        return False

    def _ace_authenticated(self, ace_uid: str, state: OpalState) -> bool:
        row = self._ace_row(ace_uid, state)
        expr = self._row_get(row, "3", "03", "0x03", "BooleanExpr") if row else None
        if expr is None:
            expr = self._known_ace_expression(ace_uid)
        return self._evaluate_boolean_expression(expr, state)

    def _acl_satisfied(self, acl_value: Any, state: OpalState) -> bool:
        entries = self._acl_entries(acl_value)
        if not entries:
            return False
        return any(self._ace_authenticated(ace_uid, state) for ace_uid in entries)

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict) and set(return_values) == {"Result"}:
            return return_values.get("Result") in (None, [], {})
        return False

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if invoking_uid != ACCESS_CONTROL_TABLE_UID:
            return "NOT_AUTHORIZED"

        if self._all_arg_names(request) != self.ALLOWED_ARGS:
            return "INVALID_PARAMETER"

        target_invoking = self._uidref(self._arg(request, "InvokingID"))
        target_method = self._method_ref(self._arg(request, "MethodID"))
        ace_uid = self._ace_ref(self._arg(request, "ACE"))
        if not target_invoking or not target_method or not ace_uid:
            return "INVALID_PARAMETER"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write:
            return "NOT_AUTHORIZED"

        _, _, row = self._find_access_control_row(request, state)
        if row is None:
            return "NOT_AUTHORIZED"

        remove_ace_acl = self._row_get(row, "7", "07", "0x07", "RemoveACEACL")
        if not self._acl_satisfied(remove_ace_acl, state):
            return "NOT_AUTHORIZED"

        if not self._ace_exists(ace_uid, state):
            return "INVALID_PARAMETER"

        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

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
                errors.append("RemoveACE output is missing status_codes")
            else:
                warnings.append("RemoveACE output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"RemoveACE status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("RemoveACE return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        ace_uid = self._ace_ref(self._arg(request, "ACE"))
        if not ace_uid:
            return

        table, row_uid, row = self._find_access_control_row(request, state)
        if table is None or row_uid is None or row is None:
            return

        acl_key = None
        for candidate in ("4", "04", "0x04", "ACL", "acl"):
            if candidate in row:
                acl_key = candidate
                break
        acl_key = acl_key or "4"

        entries = self._acl_entries(row.get(acl_key))
        if ace_uid not in entries:
            return
        row[acl_key] = [entry for entry in entries if entry != ace_uid]
        state.set_row_by_uid(table, row_uid, row)
        state.history.append(
            {
                "method": "RemoveACE",
                "InvokingID": self._uidref(self._arg(request, "InvokingID")),
                "MethodID": self._method_ref(self._arg(request, "MethodID")),
                "ACE": ace_uid,
                "status": "SUCCESS",
            }
        )
