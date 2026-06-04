from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AceUID, AuthorityUID, MethodUID, ObjectUID, SPUID, TableUID


class DeleteRule(MethodRule):
    name = "Delete"
    """
    Logic:
        required_output_schema():
            require empty return_values and SUCCESS or configured delete failure statuses.
        _expected_status():
            Delete takes no required or optional args; any args return INVALID_PARAMETER.
            invoking_id.uid must normalize to a valid 16-hex UID.
            if history already records this UID as deleted by Delete, expect FAIL.
            if a table for the row prefix exists but the row is not found and UID is not itself a table key, expect FAIL.
            protected delete checks:
                Admin SP UID 0000020500000001 returns FAIL.
                Column, MethodID, and AccessControl row prefixes return FAIL.
                AccessControl table rows/descriptors return FAIL.
                Global locking range UID returns FAIL.
                Locking rows fail if their ReEncryptState is active.
                Locking rows also fail when GlobalRange ReEncryptState is non-idle.
            an active session id must exist; otherwise INVALID_PARAMETER.
            session.write and session.authenticated must both be true; otherwise NOT_AUTHORIZED.
            search AccessControl rows whose InvokingID matches the object and MethodID is Delete.
            if such ACL exists and its ACE expression is not satisfied by current authority, expect NOT_AUTHORIZED.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error when SUCCESS is not allowed, otherwise a warning.
            present status must match one expected alternative.
            return_values must always be None, [], or {}.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            normalize object UID; if missing, do nothing.
            if object UID is a table descriptor, remove the corresponding table from state.tables and remember its table UID.
            remove the object row from its table when found.
            remove matching key material from state.keys.
            if UID is a Locking range row, remove the range from state.locking.ranges by parsed range id.
            remove AccessControl association rows whose InvokingID matches the deleted UID or deleted table UID.
            append Delete history with deleted UID and SUCCESS status.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    ADMIN_SP_UID = SPUID.ADMIN
    ACCESS_CONTROL_TABLE_UIDS = {TableUID.ACCESS_CONTROL, TableUID.LOCAL_ACCESS_CONTROL}
    GLOBAL_LOCKING_RANGE_UID = ObjectUID.LOCKING_GLOBAL_RANGE
    LOCKING_TABLE_UID = TableUID.LOCKING
    METHOD_UID = MethodUID.DELETE
    PROTECTED_ROW_PREFIXES = {
        "00000002",  # Column rows are removed as a table deletion side effect.
        "00000006",  # MethodID rows are not host-deletable.
        "00000007",  # AccessControl rows are removed via DeleteMethod or side effects.
    }

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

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

    def _has_args(self, request: MethodInput) -> bool:
        return bool(request.method.args.required or request.method.args.optional)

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

    def _descriptor_to_table_uid(self, uid: Optional[str]) -> Optional[str]:
        if not uid or len(uid) != 16 or not uid.startswith("00000001"):
            return None
        if uid[8:] == "00000000":
            return None
        return f"{uid[8:]}00000000"

    def _is_deleted(self, uid: str, state: OpalState) -> bool:
        for item in reversed(state.history):
            if item.get("method") == "Delete" and normalize_uid(item.get("deleted")) == uid:
                return True
        return False

    def _table_for_row_uid(self, uid: str, state: OpalState):
        table_uid = f"{uid[:8]}00000000"
        return state.find_table_by_uid(table_uid)

    def _row_table_uid(self, uid: str, state: OpalState) -> Optional[str]:
        found = state.find_row_by_uid(uid)
        if found:
            table, _ = found
            return normalize_uid(table.uid)
        table = self._table_for_row_uid(uid, state)
        return normalize_uid(table.uid) if table else None

    def _range_id_from_uid(self, uid: str) -> Optional[int]:
        if not uid or len(uid) < 4:
            return None
        for width in (4, 2):
            try:
                return int(uid[-width:], 16)
            except ValueError:
                continue
        return None

    def _reencrypt_state(self, row: Optional[Dict[str, Any]]) -> Any:
        return self._row_get(row, "c", "0c", "0x0c", "12", "ReEncryptState")

    def _is_reencrypt_active(self, value: Any) -> bool:
        parsed = parse_int(value)
        if parsed is not None:
            return parsed == 3
        return str(value or "").strip().replace("_", "").replace("-", "").lower() == "active"

    def _is_reencrypt_not_idle(self, value: Any) -> bool:
        if value in (None, ""):
            return False
        parsed = parse_int(value)
        if parsed is not None:
            return parsed != 1
        text = str(value).strip().replace("_", "").replace("-", "").lower()
        return bool(text and text != "idle")

    def _locking_delete_status(self, uid: str, row: Optional[Dict[str, Any]], state: OpalState) -> Optional[str]:
        if uid == self.GLOBAL_LOCKING_RANGE_UID:
            return "FAIL"

        table_uid = self._row_table_uid(uid, state)
        is_locking_object = uid.startswith("00000802") or table_uid == self.LOCKING_TABLE_UID
        if not is_locking_object:
            return None

        if self._is_reencrypt_active(self._reencrypt_state(row)):
            return "FAIL"

        global_row = None
        found = state.find_row_by_uid(self.GLOBAL_LOCKING_RANGE_UID)
        if found:
            _, global_row = found
        if self._is_reencrypt_not_idle(self._reencrypt_state(global_row)):
            return "FAIL"
        return None

    def _protected_delete_status(self, uid: str, row: Optional[Dict[str, Any]], state: OpalState) -> Optional[str]:
        if uid == self.ADMIN_SP_UID:
            return "FAIL"
        if any(uid.startswith(prefix) for prefix in self.PROTECTED_ROW_PREFIXES):
            return "FAIL"

        table_uid = self._row_table_uid(uid, state)
        if table_uid in self.ACCESS_CONTROL_TABLE_UIDS:
            return "FAIL"
        return self._locking_delete_status(uid, row, state)

    def _clean_text(self, value: Any) -> str:
        return str(value or "").replace(" ", "").replace("_", "").replace("-", "").upper()

    def _looks_like_uid(self, value: Optional[str]) -> bool:
        return bool(value and len(value) == 16 and all(ch in "0123456789ABCDEF" for ch in value))

    def _method_ref_is_delete(self, value: Any) -> bool:
        uid = normalize_uid(value)
        if uid == self.METHOD_UID:
            return True
        return self._clean_text(value) == "DELETE"

    def _uidref_matches(self, value: Any, uid: str) -> bool:
        normalized = normalize_uid(value)
        return normalized == uid

    def _acl_entries(self, value: Any) -> list[str]:
        if value in (None, "", []):
            return []
        if isinstance(value, dict):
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
        return [part.strip() for part in str(value).split(",") if part.strip()]

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = state.session.authority_uid if state.session.authenticated else None
        text = self._clean_text(token)
        if text.startswith("ACE"):
            if "ANYBODY" in text:
                return True
            if "SID" in text:
                return authority == AuthorityUID.SID
            if "USER" in text:
                return bool(authority and authority.startswith("000000090003"))
            if "ADMIN" in text:
                return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))

        normalized = normalize_uid(token)
        if normalized:
            if normalized in {AceUID.ANYBODY, AceUID.ANYBODY_GET_COMMONNAME}:
                return True
            if normalized in {AceUID.ADMIN, AceUID.ADMINS_SET_COMMONNAME}:
                return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
            if normalized.startswith("000000080003"):
                return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
            if not self._looks_like_uid(normalized):
                return False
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

    def _access_control_status(self, uid: str, state: OpalState) -> Optional[str]:
        for table in state.tables.values():
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "InvokingID")
                row_method = self._row_get(row, "2", "MethodID")
                if not self._uidref_matches(row_invoking, uid):
                    continue
                if not self._method_ref_is_delete(row_method):
                    continue
                if not self._acl_satisfied(self._row_get(row, "4", "ACL"), state):
                    return "NOT_AUTHORIZED"
                return None
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        if self._has_args(request):
            return "INVALID_PARAMETER"

        obj_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(obj_uid):
            return "INVALID_PARAMETER"
        if self._is_deleted(obj_uid, state):
            return "FAIL"

        found = state.find_row_by_uid(obj_uid)
        row = found[1] if found else None
        table = self._table_for_row_uid(obj_uid, state)
        if table is not None and not found and obj_uid not in state.tables:
            return "FAIL"

        protected_status = self._protected_delete_status(obj_uid, row, state)
        if protected_status:
            return protected_status

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        ac_status = self._access_control_status(obj_uid, state)
        if ac_status:
            return ac_status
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
                errors.append("Delete output is missing status_codes")
            else:
                warnings.append("Delete output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Delete status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("Delete return_values must be empty")
        return errors, warnings

    def _remove_access_control_associations(self, state: OpalState, *uids: str) -> None:
        targets = {uid for uid in (normalize_uid(value) for value in uids) if uid}
        if not targets:
            return
        for table in list(state.tables.values()):
            for row_uid, row in list(table.rows.items()):
                if not isinstance(row, dict):
                    continue
                invoking = normalize_uid(self._row_get(row, "1", "InvokingID"))
                if invoking in targets:
                    table.rows.pop(row_uid, None)

    def _remove_locking_range(self, uid: str, state: OpalState) -> None:
        if not uid.startswith("00000802"):
            return
        range_id = self._range_id_from_uid(uid)
        if range_id is None:
            return
        state.locking.ranges.pop(range_id, None)
        try:
            state.locking.ranges.pop(int(uid[-2:], 16), None)
        except ValueError:
            pass

    def _remove_table_for_descriptor(self, uid: str, state: OpalState) -> Optional[str]:
        table_uid = self._descriptor_to_table_uid(uid)
        if not table_uid:
            return None
        for key in list(state.tables):
            if normalize_uid(key) == table_uid:
                state.tables.pop(key, None)
        return table_uid

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        obj_uid = normalize_uid(request.invoking_id.uid)
        if not obj_uid:
            return
        deleted_table_uid = self._remove_table_for_descriptor(obj_uid, state)
        found = state.find_row_by_uid(obj_uid)
        if found:
            table, _ = found
            state.pop_row_by_uid(table, obj_uid)
        state.keys.pop(obj_uid, None)
        self._remove_locking_range(obj_uid, state)
        self._remove_access_control_associations(state, obj_uid, deleted_table_uid or "")
        state.history.append({"method": "Delete", "deleted": obj_uid, "status": "SUCCESS"})
