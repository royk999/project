from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..uids import (
    ACE_DEFAULT_EXPRESSIONS,
    ACE_NAME_TO_UID,
    METHOD_NAME_TO_UID,
    AuthorityUID,
    ObjectUID,
    SPUID,
    TableUID,
)
from ..utils import normalize_uid, parse_int


ACCESS_CONTROL_TABLE_UID = TableUID.LOCAL_ACCESS_CONTROL
ACE_TABLE_UID = TableUID.LOCAL_ACE
ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
SID_AUTHORITY_UID = AuthorityUID.SID
ADMIN_SP_UID = SPUID.ADMIN
KNOWN_ACE_EXPRESSIONS = dict(ACE_DEFAULT_EXPRESSIONS)


class AddACERule(MethodRule):
    name = "AddACE"
    """
    Logic:
        required_output_schema():
            require empty return_values and status SUCCESS.
        _expected_status():
            invoking_id.uid must be AccessControl table UID 0000000100000007; otherwise NOT_AUTHORIZED.
            resolve InvokingID as a UID ref and MethodID as UID or known method name.
            resolve ACE as UID or known ACE name.
            if any of those references cannot be resolved, expect INVALID_PARAMETER.
            locate the AccessControl row matching target InvokingID and MethodID.
            if no learned row exists, allow only the synthetic Admin SP SPInfo.Get row; otherwise NOT_AUTHORIZED.
            read AddACEACL from column 6/AddACEACL.
            AddACEACL must contain at least one ACE whose BooleanExpr or known ACE expression is satisfied by current authority.
            ACE being added must exist either as a known ACE expression/prefix, in ACE table, or as a cached row.
            if ACE already appears in current ACL column 4, expect INVALID_PARAMETER.
            if ACLMax/MaxACL/MaxACEs/MaxACE/ACLMaxEntries is set and current ACL length has reached it, expect INSUFFICIENT_SPACE.
            otherwise expect SUCCESS.
        validate_output():
            missing status is treated as SUCCESS.
            actual status must exactly equal expected status.
            return_values must be None, [], or {}.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            resolve ACE again; if missing, do nothing.
            find the AccessControl row, including synthetic row if applicable; if absent, do nothing.
            choose existing ACL key among 4/ACL/acl, defaulting to 4.
            parse current ACL entries and append ACE if not already present.
            if row was synthetic, create/get AccessControl table and assign a generated ACXXXXXXXX row UID.
            save updated row into the table.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": "SUCCESS"}

    def _arg(self, request: MethodInput, name: str) -> Any:
        if name in request.method.args.required:
            return request.method.args.required.get(name)
        return request.method.args.optional.get(name)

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

    def _uidref(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        normalized = normalize_uid(text)
        if not normalized:
            return None
        return normalized if len(normalized) == 16 and all(c in "0123456789ABCDEF" for c in normalized) else None

    def _name_key(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        return text.replace(" ", "").upper()

    def _method_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if not key:
            return None
        return METHOD_NAME_TO_UID.get(key)

    def _ace_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if not key:
            return None
        return ACE_NAME_TO_UID.get(key)

    def _row_get(self, row: Dict[str, Any], *keys: str) -> Any:
        for key in keys:
            variants = {key, key.lower(), key.upper()}
            if key.startswith("0x"):
                raw = key[2:]
                variants.update({raw, raw.lower(), raw.upper()})
            else:
                variants.add(f"0x{key}")
                variants.add(f"0x{key.lower()}")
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

    def _synthetic_access_control_row(self, invoking_uid: str, method_uid: str, state: OpalState) -> Optional[Dict[str, Any]]:
        # Opal Admin SP preconfig permits Anybody to add an ACE to SPInfo.Get.
        # Other preconfigured Opal AddACEACL entries are empty, so they fail as
        # not authorized unless the row was learned from the trace.
        if state.session.sp_uid not in (None, ADMIN_SP_UID):
            return None
        if invoking_uid == ObjectUID.SP_INFO and method_uid == METHOD_NAME_TO_UID["GET"]:
            return {
                "1": invoking_uid,
                "2": method_uid,
                "4": [ACE_NAME_TO_UID["ACE_ANYBODY"]],
                "6": [ACE_NAME_TO_UID["ACE_ANYBODY"]],
            }
        return None

    def _find_access_control_row(
        self,
        request: MethodInput,
        state: OpalState,
    ) -> Tuple[Any, Optional[str], Optional[Dict[str, Any]]]:
        invoking_uid = self._uidref(self._arg(request, "InvokingID"))
        method_uid = self._method_ref(self._arg(request, "MethodID"))
        if not invoking_uid or not method_uid:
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
                row_invoking = self._row_get(row, "1", "InvokingID")
                row_method = self._row_get(row, "2", "MethodID")
                if self._matching_ref(row_invoking, invoking_uid) and self._matching_ref(row_method, method_uid, method=True):
                    return candidate_table, row_uid, row

        row = self._synthetic_access_control_row(invoking_uid, method_uid, state)
        if row is not None:
            return None, None, row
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
        uid = self._ace_ref(text)
        if uid:
            return [uid]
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

    def _authenticated_authority_uids(self, state: OpalState) -> set:
        uids = {ANYBODY_AUTHORITY_UID}
        if state.session.authenticated and state.session.authority_uid:
            uids.add(state.session.authority_uid)
        return uids

    def _authority_matches(self, token: str, state: OpalState) -> bool:
        normalized = self._uidref(token)
        authenticated = self._authenticated_authority_uids(state)
        if normalized:
            if normalized in authenticated:
                return True
            authority = state.session.authority_uid if state.session.authenticated else None
            if normalized.endswith("0000") and authority:
                return authority.startswith(normalized[:-4])
            return False

        key = self._name_key(token)
        authority = state.session.authority_uid if state.session.authenticated else None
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
        expr = self._row_get(row, "3", "BooleanExpr") if row else None
        if expr is None:
            expr = self._known_ace_expression(ace_uid)
        return self._evaluate_boolean_expression(expr, state)

    def _acl_satisfied(self, acl_value: Any, state: OpalState) -> bool:
        entries = self._acl_entries(acl_value)
        if not entries:
            return False
        return any(self._ace_authenticated(ace_uid, state) for ace_uid in entries)

    def _acl_limit(self, row: Dict[str, Any]) -> Optional[int]:
        for key in ("ACLMax", "MaxACL", "MaxACEs", "MaxACE", "ACLMaxEntries"):
            limit = parse_int(self._row_get(row, key))
            if limit is not None:
                return limit
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        if normalize_uid(request.invoking_id.uid) != ACCESS_CONTROL_TABLE_UID:
            return "NOT_AUTHORIZED"

        target_invoking = self._uidref(self._arg(request, "InvokingID"))
        target_method = self._method_ref(self._arg(request, "MethodID"))
        ace_uid = self._ace_ref(self._arg(request, "ACE"))
        if not target_invoking or not target_method or not ace_uid:
            return "INVALID_PARAMETER"

        _, _, row = self._find_access_control_row(request, state)
        if row is None:
            return "NOT_AUTHORIZED"

        add_ace_acl = self._row_get(row, "6", "AddACEACL")
        if not self._acl_satisfied(add_ace_acl, state):
            return "NOT_AUTHORIZED"

        if not self._ace_exists(ace_uid, state):
            return "INVALID_PARAMETER"

        acl_entries = self._acl_entries(self._row_get(row, "4", "ACL"))
        if ace_uid in acl_entries:
            return "INVALID_PARAMETER"

        limit = self._acl_limit(row)
        if limit is not None and len(acl_entries) >= limit:
            return "INSUFFICIENT_SPACE"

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
        status = normalized_output.get("status_codes") or "SUCCESS"
        expected_status = expected.get("status_codes") or "SUCCESS"
        if status != expected_status:
            errors.append(f"AddACE status mismatch: expected {expected_status}, got {status}")
        if normalized_output.get("return_values") not in (None, [], {}):
            errors.append("AddACE return_values should be empty")
        return errors, []

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        ace_uid = self._ace_ref(self._arg(request, "ACE"))
        if not ace_uid:
            return

        table, row_uid, row = self._find_access_control_row(request, state)
        if row is None:
            return

        acl_key = None
        for candidate in ("4", "ACL", "acl"):
            if candidate in row:
                acl_key = candidate
                break
        acl_key = acl_key or "4"

        entries = self._acl_entries(row.get(acl_key))
        if ace_uid not in entries:
            entries.append(ace_uid)
        row[acl_key] = entries

        if table is None:
            table = state.get_or_create_table(ACCESS_CONTROL_TABLE_UID)
            row_uid = f"AC{len(table.rows) + 1:08X}"
        state.set_row_by_uid(table, row_uid or f"AC{len(table.rows) + 1:08X}", row)
