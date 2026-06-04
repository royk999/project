from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AceUID, AuthorityUID, CommonUID, MethodUID, SPUID


class DeleteSPRule(MethodRule):
    name = "DeleteSP"
    """
    Logic:
        required_output_schema():
            require empty return_values and SUCCESS or configured DeleteSP failure statuses.
        _expected_status():
            method.uid may be absent, but if present must be DeleteSP UID 000000060000000B.
            DeleteSP takes no args; any required/optional args return INVALID_PARAMETER.
            target SP is invoking UID, or current session SP when invoking UID is ThisSP/name ThisSP/SP.
            target must be a valid SP-table UID starting 00000205.
            Admin SP cannot be deleted and returns FAIL.
            target must be known through built-ins, state.sp_lifecycles, active session SP, or cached row; otherwise INVALID_PARAMETER|FAIL.
            an active session id must exist.
            if active session SP is known and differs from target, expect INVALID_PARAMETER.
            session.write and session.authenticated must both be true, otherwise NOT_AUTHORIZED.
            lifecycle checks:
                numeric 2/3 returns SP_FROZEN.
                numeric 4 returns SP_FAILED.
                numeric 0/1 is allowed.
                other numeric values return INVALID_PARAMETER|FAIL.
                issued/issued-disabled text is allowed.
                frozen/failed/deleted/manufactured text maps to SP_FROZEN, SP_FAILED, FAIL, or INVALID_PARAMETER|FAIL.
            AccessControl rows matching target/ThisSP/invoker and DeleteSP must have a satisfied ACL or return NOT_AUTHORIZED.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            resolve target SP; if invalid, do nothing.
            remove target SP row if cached.
            set state.sp_lifecycles[target] = nonexistent.
            append DeleteSP history with target and SUCCESS.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    METHOD_UID = MethodUID.DELETE_SP
    THIS_SP_UID = CommonUID.THIS_SP
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_SP_UID = SPUID.LOCKING
    SP_TABLE_PREFIX = "00000205"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _has_args(self, request: MethodInput) -> bool:
        return bool(request.method.args.required or request.method.args.optional)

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

    def _clean_text(self, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, dict):
            for key in ("uid", "UID", "Name", "name", "ACE", "MethodID", "InvokingID"):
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

    def _target_sp(self, request: MethodInput, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        session_sp = normalize_uid(state.session.sp_uid)
        invoking_name = self._name_key(request.invoking_id.name)

        if invoking_uid:
            if invoking_uid == self.THIS_SP_UID:
                return session_sp
            if invoking_uid.startswith(self.SP_TABLE_PREFIX):
                return invoking_uid
            return None
        if invoking_name in {"", "THISSP", "SP"}:
            return session_sp
        return None

    def _known_sp_object(self, target_sp: Optional[str], state: OpalState) -> bool:
        if not self._valid_uid(target_sp):
            return False
        if target_sp in {self.ADMIN_SP_UID, self.LOCKING_SP_UID}:
            return True
        if target_sp in state.sp_lifecycles:
            return True
        if normalize_uid(state.session.sp_uid) == target_sp:
            return True
        return state.find_row_by_uid(target_sp) is not None

    def _sp_row(self, target_sp: Optional[str], state: OpalState) -> Optional[Dict[str, Any]]:
        if not target_sp:
            return None
        found = state.find_row_by_uid(target_sp)
        return found[1] if found else None

    def _sp_lifecycle(self, target_sp: Optional[str], state: OpalState) -> Any:
        if not target_sp:
            return None
        if target_sp in state.sp_lifecycles:
            return state.sp_lifecycles[target_sp]
        row = self._sp_row(target_sp, state)
        lifecycle = self._row_get(row, "6", "06", "0x06", "LifeCycle", "LifeCycleState")
        if lifecycle is not None:
            return lifecycle
        if target_sp == self.ADMIN_SP_UID:
            return "manufactured"
        if target_sp == self.LOCKING_SP_UID:
            return "manufactured-inactive"
        return "issued"

    def _lifecycle_status(self, lifecycle: Any) -> Optional[str]:
        parsed = parse_int(lifecycle)
        if parsed is not None:
            if parsed == 2 or parsed == 3:
                return "SP_FROZEN"
            if parsed == 4:
                return "SP_FAILED"
            if parsed in {0, 1}:
                return None
            return "INVALID_PARAMETER|FAIL"

        text = str(lifecycle or "").strip().replace("_", "-").lower()
        if text in {"issued", "issued-disabled"}:
            return None
        if text in {"issued-frozen", "issued-disabled-frozen"}:
            return "SP_FROZEN"
        if text in {"issued-failed", "failed", "sp-failed"}:
            return "SP_FAILED"
        if text in {"nonexistent", "deleted", "delete-pending"}:
            return "FAIL"
        if text.startswith("manufactured"):
            return "INVALID_PARAMETER|FAIL"
        return None

    def _method_ref_is_delete_sp(self, value: Any) -> bool:
        uid = normalize_uid(self._clean_text(value))
        if uid == self.METHOD_UID:
            return True
        return self._name_key(value) == "DELETESP"

    def _uidref_matches(self, value: Any, candidates: set[str]) -> bool:
        normalized = normalize_uid(self._clean_text(value))
        return bool(normalized and normalized in candidates)

    def _acl_entries(self, value: Any) -> list[str]:
        if value in (None, "", []):
            return []
        if isinstance(value, dict):
            active = value.get("Active", value.get("active", True))
            if active in (False, 0, "0", "false", "False"):
                return []
            for key in ("ACE", "ace", "UID", "uid", "Name", "name"):
                if key in value:
                    return self._acl_entries(value.get(key))
            entries = []
            for item in value.values():
                entries.extend(self._acl_entries(item))
            return entries
        if isinstance(value, list):
            entries = []
            for item in value:
                entries.extend(self._acl_entries(item))
            return entries
        return [part.strip() for part in self._clean_text(value).split(",") if part.strip()]

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = state.session.authority_uid if state.session.authenticated else None
        text = self._name_key(token)

        if text.startswith("ACE"):
            if "ANYBODY" in text:
                return True
            if "SID" in text:
                return authority == AuthorityUID.SID
            if "USER" in text:
                return bool(authority and authority.startswith("000000090003"))
            if "ADMIN" in text:
                return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))

        normalized = normalize_uid(self._clean_text(token))
        if self._valid_uid(normalized):
            if normalized in {AceUID.ANYBODY, AceUID.ANYBODY_GET_COMMONNAME}:
                return True
            if normalized in {AceUID.ADMIN, AceUID.ADMINS_SET_COMMONNAME}:
                return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
            if normalized.startswith("000000080003"):
                return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
            if normalized == AuthorityUID.ANYBODY:
                return True
            if authority and normalized == authority:
                return True
            return bool(authority and normalized.endswith("0000") and authority.startswith(normalized[:-4]))

        if text == "ANYBODY":
            return True
        if text == "SID":
            return authority == AuthorityUID.SID
        if text in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
        if text.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
        return False

    def _acl_satisfied(self, acl_value: Any, state: OpalState) -> bool:
        entries = self._acl_entries(acl_value)
        if not entries:
            return False
        return any(self._authority_matches(entry, state) for entry in entries)

    def _access_control_status(self, request: MethodInput, target_sp: str, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        candidates = {target_sp, self.THIS_SP_UID}
        if invoking_uid:
            candidates.add(invoking_uid)

        for table in state.tables.values():
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "01", "0x01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "0x02", "MethodID")
                if not self._uidref_matches(row_invoking, candidates):
                    continue
                if not self._method_ref_is_delete_sp(row_method):
                    continue
                if not self._acl_satisfied(self._row_get(row, "4", "04", "0x04", "ACL"), state):
                    return "NOT_AUTHORIZED"
                return None
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID:
            return "INVALID_PARAMETER"
        if self._has_args(request):
            return "INVALID_PARAMETER"

        target_sp = self._target_sp(request, state)
        if not self._valid_uid(target_sp) or not target_sp.startswith(self.SP_TABLE_PREFIX):
            return "INVALID_PARAMETER"
        if target_sp == self.ADMIN_SP_UID:
            return "FAIL"
        if not self._known_sp_object(target_sp, state):
            return "INVALID_PARAMETER|FAIL"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        session_sp = normalize_uid(state.session.sp_uid)
        if session_sp and session_sp != target_sp:
            return "INVALID_PARAMETER"
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        lifecycle_status = self._lifecycle_status(self._sp_lifecycle(target_sp, state))
        if lifecycle_status:
            return lifecycle_status

        access_status = self._access_control_status(request, target_sp, state)
        if access_status:
            return access_status
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict) and set(return_values) == {"Result"}:
            return return_values.get("Result") in (None, [], {})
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
                errors.append("DeleteSP output is missing status_codes")
            else:
                warnings.append("DeleteSP output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"DeleteSP status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("DeleteSP return_values must be empty")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        target_sp = self._target_sp(request, state)
        if not self._valid_uid(target_sp):
            return

        found = state.find_row_by_uid(target_sp)
        if found:
            table, _ = found
            state.pop_row_by_uid(table, target_sp)
        state.sp_lifecycles[target_sp] = "nonexistent"
        state.history.append({"method": "DeleteSP", "target": target_sp, "status": "SUCCESS"})
