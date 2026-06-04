from __future__ import annotations

from typing import Any, Dict, Optional, Tuple, List, Set

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AceUID, AuthorityUID, MethodUID, ObjectUID, SPUID, TableUID


class DeleteRowRule(MethodRule):
    name = "DeleteRow"
    """
    Logic:
        required_output_schema():
            require empty return_values and SUCCESS or configured DeleteRow failure statuses.
        _expected_status():
            invoking_id.uid must normalize to a valid 16-hex UID.
            the only allowed arg is Rows; any missing/extra arg returns INVALID_PARAMETER.
            Rows must be a non-empty list.
            every item in Rows must normalize to a valid UID; length after normalization must equal original list length.
            byte-table invokers or MBR/DataStore table/descriptors return INVALID_PARAMETER.
            protected table names Column/MethodID/AccessControl/LogList return FAIL.
            protected table UIDs/descriptors for Column, MethodID, AccessControl, and LogList return FAIL.
            invoker must be a known/cached/plausible table; otherwise FAIL.
            for each row UID:
                if history already marks it deleted by Delete or DeleteRow, expect FAIL.
                if cached table exists and row is missing, expect FAIL.
                if no cached table exists but row UID prefix does not match invoking table UID, expect FAIL.
                Admin SP row returns FAIL.
                protected descriptor/table rows return FAIL.
                Global locking range returns FAIL.
                Locking rows fail when row ReEncryptState is active or GlobalRange ReEncryptState is non-idle.
            an active session id must exist; otherwise INVALID_PARAMETER.
            session.write and session.authenticated must be true; otherwise NOT_AUTHORIZED.
            search AccessControl rows whose InvokingID matches invoking table and MethodID is DeleteRow.
            if such ACL exists and is not satisfied by current authority, expect NOT_AUTHORIZED.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error when SUCCESS is not allowed, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty for both success and failure.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            resolve invoking table if cached.
            for every requested row UID:
                if it is a table descriptor, remove the corresponding table and remember that table UID.
                remove row from invoking table when available, else find and remove it from any cached table.
                remove matching key material from state.keys.
                remove locking range state for Locking row UIDs.
                remove AccessControl associations whose InvokingID matches the row UID or deleted table UID.
                append DeleteRow history with deleted UID and SUCCESS status.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    METHOD_UID = MethodUID.DELETE_ROW
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_TABLE_UID = TableUID.LOCKING
    GLOBAL_LOCKING_RANGE_UID = ObjectUID.LOCKING_GLOBAL_RANGE
    PROTECTED_TABLE_UIDS = {
        TableUID.COLUMN,  # Column
        TableUID.METHOD_ID,  # MethodID
        TableUID.ACCESS_CONTROL,  # AccessControl
        TableUID.LOCAL_ACCESS_CONTROL,  # AccessControl as used by the local AC rules
        TableUID.LOG_LIST,  # LogList
    }
    PROTECTED_TABLE_NAMES = {"column", "methodid", "accesscontrol", "loglist"}
    BYTE_TABLE_UIDS = {
        TableUID.MBR,  # MBR
        TableUID.DATASTORE,  # DataStore
    }

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _clean_name(self, value: Any) -> str:
        return str(value or "").replace(" ", "").replace("_", "").replace("-", "").lower()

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

    def _descriptor_to_table_uid(self, uid: Optional[str]) -> Optional[str]:
        if not uid or len(uid) != 16 or not uid.startswith("00000001"):
            return None
        if uid[8:] == "00000000":
            return None
        return f"{uid[8:]}00000000"

    def _table_for_invoker(self, request: MethodInput, state: OpalState):
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return None
        table = state.find_table_by_uid(invoking_uid)
        if table is not None:
            return table
        table_uid = self._descriptor_to_table_uid(invoking_uid)
        if table_uid:
            return state.find_table_by_uid(table_uid)
        return None

    def _is_table_uid(self, uid: Optional[str]) -> bool:
        return bool(self._valid_uid(uid) and uid[:8] != "00000000" and uid[8:] == "00000000")

    def _table_uid_for_invoker(self, request: MethodInput, state: OpalState) -> Optional[str]:
        table = self._table_for_invoker(request, state)
        if table is not None:
            return normalize_uid(table.uid)
        invoking_uid = normalize_uid(request.invoking_id.uid)
        return self._descriptor_to_table_uid(invoking_uid) or invoking_uid

    def _known_or_plausible_table(self, request: MethodInput, state: OpalState) -> bool:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return False
        if self._table_for_invoker(request, state) is not None:
            return True
        if self._is_table_uid(invoking_uid):
            return True
        if self._descriptor_to_table_uid(invoking_uid) and self._clean_name(request.invoking_id.name):
            return True
        return self._clean_name(request.invoking_id.type) in {"table", "objecttable", "bytetable"}

    def _table_uid_for_row_uid(self, uid: str) -> Optional[str]:
        if not self._valid_uid(uid):
            return None
        return f"{uid[:8]}00000000"

    def _row_table_uid(self, uid: str, state: OpalState) -> Optional[str]:
        found = state.find_row_by_uid(uid)
        if found:
            table, _ = found
            return normalize_uid(table.uid)
        table_uid = self._table_uid_for_row_uid(uid)
        table = state.find_table_by_uid(table_uid) if table_uid else None
        return normalize_uid(table.uid) if table else table_uid

    def _unsupported_table_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        table_uid = self._table_uid_for_invoker(request, state)
        descriptor_uid = self._descriptor_to_table_uid(invoking_uid)
        inv_name = self._clean_name(request.invoking_id.name)
        inv_type = self._clean_name(request.invoking_id.type)

        if inv_type == "bytetable" or table_uid in self.BYTE_TABLE_UIDS or descriptor_uid in self.BYTE_TABLE_UIDS:
            return "INVALID_PARAMETER"
        if inv_name in self.PROTECTED_TABLE_NAMES:
            return "FAIL"
        if table_uid in self.PROTECTED_TABLE_UIDS or descriptor_uid in self.PROTECTED_TABLE_UIDS:
            return "FAIL"
        return None

    def _is_deleted(self, uid: str, state: OpalState) -> bool:
        for item in reversed(state.history):
            if item.get("method") in {"Delete", "DeleteRow"} and normalize_uid(item.get("deleted")) == uid:
                return True
        return False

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

        descriptor_table_uid = self._descriptor_to_table_uid(uid)
        if descriptor_table_uid in self.PROTECTED_TABLE_UIDS:
            return "FAIL"

        row_table_uid = self._row_table_uid(uid, state)
        if row_table_uid in self.PROTECTED_TABLE_UIDS:
            return "FAIL"

        return self._locking_delete_status(uid, row, state)

    def _clean_ref_text(self, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, dict):
            for key in ("uid", "UID", "Name", "name", "MethodID", "InvokingID", "ACE"):
                if key in value:
                    return self._clean_ref_text(value.get(key))
            return ""
        text = str(value).strip()
        for marker in ("*", "("):
            if marker in text:
                text = text.split(marker, 1)[0].strip()
        return text

    def _uidref_matches(self, value: Any, candidates: Set[str]) -> bool:
        normalized = normalize_uid(self._clean_ref_text(value))
        return bool(normalized and normalized in candidates)

    def _method_ref_is_delete_row(self, value: Any) -> bool:
        normalized = normalize_uid(self._clean_ref_text(value))
        if normalized == self.METHOD_UID:
            return True
        return self._clean_ref_text(value).replace(" ", "").replace("_", "").replace("-", "").upper() == "DELETEROW"

    def _acl_entries(self, value: Any) -> List[str]:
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
        return [part.strip() for part in str(value).split(",") if part.strip()]

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = state.session.authority_uid if state.session.authenticated else None
        text = self._clean_ref_text(token).replace(" ", "").replace("_", "").replace("-", "").upper()
        normalized = normalize_uid(self._clean_ref_text(token))

        if text.startswith("ACE"):
            if "ANYBODY" in text:
                return True
            if "SID" in text:
                return authority == AuthorityUID.SID
            if "USER" in text:
                return bool(authority and authority.startswith("000000090003"))
            if "ADMIN" in text:
                return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))

        if normalized and self._valid_uid(normalized):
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

    def _access_control_status(self, request: MethodInput, table_uid: Optional[str], state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        candidates = {uid for uid in (invoking_uid, table_uid) if uid}
        if not candidates:
            return None

        for table in state.tables.values():
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "01", "0x01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "0x02", "MethodID")
                if not self._uidref_matches(row_invoking, candidates):
                    continue
                if not self._method_ref_is_delete_row(row_method):
                    continue
                if not self._acl_satisfied(self._row_get(row, "4", "04", "0x04", "ACL"), state):
                    return "NOT_AUTHORIZED"
                return None
        return None

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict) and set(return_values) == {"Result"}:
            return return_values.get("Result") in (None, [], {})
        return False

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

    def _rows_from_request(self, request: MethodInput) -> List[str]:
        rows = self._arg(request, "Rows") or []
        if not isinstance(rows, list):
            return []
        return [normalize_uid(row) for row in rows if normalize_uid(row)]

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"

        arg_names = self._all_arg_names(request)
        if arg_names != {"rows"}:
            return "INVALID_PARAMETER"

        rows_arg = self._arg(request, "Rows")
        if not isinstance(rows_arg, list) or not rows_arg:
            return "INVALID_PARAMETER"

        rows = self._rows_from_request(request)
        if len(rows) != len(rows_arg) or any(not self._valid_uid(row_uid) for row_uid in rows):
            return "INVALID_PARAMETER"

        unsupported_status = self._unsupported_table_status(request, state)
        if unsupported_status:
            return unsupported_status

        if not self._known_or_plausible_table(request, state):
            return "FAIL"

        table = self._table_for_invoker(request, state)
        table_uid = self._table_uid_for_invoker(request, state)
        for row_uid in rows:
            if self._is_deleted(row_uid, state):
                return "FAIL"

            row = None
            if table is not None:
                row = state.get_row_by_uid(table, row_uid)
                if row is None:
                    return "FAIL"
            elif table_uid and self._table_uid_for_row_uid(row_uid) != table_uid:
                return "FAIL"

            protected_status = self._protected_delete_status(row_uid, row, state)
            if protected_status:
                return protected_status

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        access_status = self._access_control_status(request, table_uid, state)
        if access_status:
            return access_status

        return "SUCCESS"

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
                errors.append("DeleteRow output is missing status_codes")
            else:
                warnings.append("DeleteRow output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"DeleteRow status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("DeleteRow return_values must be empty")
        return errors, warnings

    def _remove_access_control_associations(self, state: OpalState, *uids: str) -> None:
        targets = {uid for uid in (normalize_uid(value) for value in uids) if uid}
        if not targets:
            return
        for table in list(state.tables.values()):
            for row_uid, row in list(table.rows.items()):
                if not isinstance(row, dict):
                    continue
                invoking = normalize_uid(self._row_get(row, "1", "01", "0x01", "InvokingID"))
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
        # Remove rows from the invoking table if the call succeeded.
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return
        table = self._table_for_invoker(request, state)
        for row_uid in self._rows_from_request(request):
            deleted_table_uid = self._remove_table_for_descriptor(row_uid, state)
            if table is not None:
                state.pop_row_by_uid(table, row_uid)
            else:
                found = state.find_row_by_uid(row_uid)
                if found:
                    found_table, _ = found
                    state.pop_row_by_uid(found_table, row_uid)
            state.keys.pop(row_uid, None)
            self._remove_locking_range(row_uid, state)
            self._remove_access_control_associations(state, row_uid, deleted_table_uid or "")
            state.history.append({"method": "DeleteRow", "deleted": row_uid, "status": "SUCCESS"})
