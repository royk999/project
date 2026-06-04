from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AceUID, AuthorityUID, CommonUID, MethodUID, ObjectUID, SPUID, TableUID


class ReactivateRule(MethodRule):
    name = "Reactivate"
    """
    Logic:
        required_output_schema():
            require empty return_values and SUCCESS or configured Reactivate failure statuses.
        _expected_status():
            method.uid may be absent, but if present must be Reactivate UID 0000000600000801 or name REACTIVATE.
            arg names are canonicalized; only SingleUserModeSelectionList, RangeStartRangeLengthPolicy, and Admin1Pin aliases are allowed.
            duplicate canonical arg names are invalid.
            RangeStartRangeLengthPolicy, when present, must be Users/0 or Admins/1.
            Admin1Pin, when present, must not be None/dict/list.
            SingleUserModeSelectionList may select EntireLockingTable/LockingTable or a list of selected locking objects.
            selections must refer to Locking table, GlobalRange, Range1, cached locking rows, or state.locking.ranges; bad refs return INVALID_PARAMETER or INVALID_PARAMETER|FAIL.
            invoker must be symbolic ThisSP/SP/LockingSP/Locking, valid UID, ThisSP, Locking SP, or current session SP.
            an active session must exist.
            current session SP must be Locking SP; missing SP gives NOT_AUTHORIZED|INVALID_PARAMETER and other SP gives NOT_AUTHORIZED.
            Locking SP lifecycle must be issued/manufactured/manufactured-inactive or compatible numeric values; disabled/frozen/failed return mapped statuses.
            session.write and session.authenticated must be true.
            AccessControl rows matching ThisSP/LockingSP/invoker and Reactivate must have satisfied ACL; if absent, Admins authority is required.
            no cached locking row or locking range may have ReadLockEnabled or WriteLockEnabled set; otherwise FAIL.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty.
        apply_input_and_output():
            only run when output status is SUCCESS and SUCCESS matches current expected status.
            if Admin1Pin is present, write it to Locking Admin1 PIN column 3 and reset column 6 tries to 0.
            reset all cached locking range rle/wle/rl/wl values to 0.
            reset cached Locking rows columns 5/6/7/8 to 0.
            update LockingInfo row with selected ranges in columns 60000/060000 and effective policy in 60001/060001.
            clear log tables, all stream maps, and session.
            append Reactivate history with target Locking SP, selection, and range_policy.
    """
    METHOD_UID = MethodUID.REACTIVATE
    THIS_SP_UID = CommonUID.THIS_SP
    LOCKING_SP_UID = SPUID.LOCKING
    LOCKING_INFO_UID = ObjectUID.LOCKING_INFO
    LOCKING_TABLE_UID = TableUID.LOCKING
    GLOBAL_LOCKING_RANGE_UID = ObjectUID.LOCKING_GLOBAL_RANGE
    RANGE1_LOCKING_RANGE_UID = ObjectUID.LOCKING_RANGE1
    LOCKING_PREFIX = "00000802"
    LOCKING_RANGE_PREFIX = "000008020003"
    LOCKING_ADMIN1_PIN_UID = ObjectUID.C_PIN_LOCKING_ADMIN1
    SID_AUTHORITY_UID = AuthorityUID.SID
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    ACE_ANYBODY_UID = AceUID.ANYBODY
    ACE_ADMIN_UID = AceUID.ADMIN
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    ARG_SINGLE_USER_MODE_SELECTION_LIST = "singleusermodeselectionlist"
    ARG_RANGE_START_RANGE_LENGTH_POLICY = "rangestartrangelengthpolicy"
    ARG_ADMIN1_PIN = "admin1pin"
    ARG_NAME_MAP = {
        "singleusermodeselectionlist": ARG_SINGLE_USER_MODE_SELECTION_LIST,
        "singleusermodeselection": ARG_SINGLE_USER_MODE_SELECTION_LIST,
        "singleusermoderanges": ARG_SINGLE_USER_MODE_SELECTION_LIST,
        "singleusermoderangeslist": ARG_SINGLE_USER_MODE_SELECTION_LIST,
        "060000": ARG_SINGLE_USER_MODE_SELECTION_LIST,
        "60000": ARG_SINGLE_USER_MODE_SELECTION_LIST,
        "rangestartrangelengthpolicy": ARG_RANGE_START_RANGE_LENGTH_POLICY,
        "rangestartlengthpolicy": ARG_RANGE_START_RANGE_LENGTH_POLICY,
        "060001": ARG_RANGE_START_RANGE_LENGTH_POLICY,
        "60001": ARG_RANGE_START_RANGE_LENGTH_POLICY,
        "admin1pin": ARG_ADMIN1_PIN,
        "admin1_pin": ARG_ADMIN1_PIN,
        "060002": ARG_ADMIN1_PIN,
        "60002": ARG_ADMIN1_PIN,
    }

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, object]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _clean_text(self, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, dict):
            for key in ("uid", "UID", "Name", "name", "Value", "value", "InvokingID", "MethodID"):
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
                parsed = parse_int(key)
                if parsed is not None:
                    variants.update({format(parsed, "x"), format(parsed, "X")})
            for variant in variants:
                if variant in row:
                    return row[variant]
        return None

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

    def _canonical_arg_name(self, name: Any) -> str:
        key = self._name_key(name).lower()
        uid = normalize_uid(self._clean_text(name))
        if uid:
            key = uid.lower()
            if key.startswith("0x"):
                key = key[2:]
            parsed = parse_int(key)
            if parsed is not None:
                key = format(parsed, "x")
        return self.ARG_NAME_MAP.get(key, key)

    def _arg_items(self, request: MethodInput) -> list[Tuple[str, Any]]:
        items: list[Tuple[str, Any]] = []
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                items.append((self._canonical_arg_name(key), value))
        return items

    def _arg_present(self, request: MethodInput, name: str) -> bool:
        wanted = self._canonical_arg_name(name)
        return any(key == wanted for key, _ in self._arg_items(request))

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = self._canonical_arg_name(name)
        for key, value in self._arg_items(request):
            if key == wanted:
                return value
        return None

    def _range_id_from_uid(self, uid: str) -> Optional[int]:
        if uid == self.GLOBAL_LOCKING_RANGE_UID:
            return 0
        if not uid.startswith(self.LOCKING_RANGE_PREFIX):
            return None
        parsed = parse_int(uid[-4:])
        return parsed if parsed is not None and parsed > 0 else None

    def _is_locking_object_uid(self, uid: Optional[str]) -> bool:
        if not self._valid_uid(uid):
            return False
        if uid == self.GLOBAL_LOCKING_RANGE_UID:
            return True
        return bool(uid and uid.startswith(self.LOCKING_RANGE_PREFIX) and self._range_id_from_uid(uid) is not None)

    def _known_locking_object(self, uid: str, state: OpalState) -> bool:
        if uid in {self.GLOBAL_LOCKING_RANGE_UID, self.RANGE1_LOCKING_RANGE_UID}:
            return True
        if state.find_row_by_uid(uid) is not None:
            return True
        range_id = self._range_id_from_uid(uid)
        return range_id is not None and range_id in state.locking.ranges

    def _selection_keys(self, value: Dict[str, Any], *names: str) -> list[str]:
        wanted = {self._name_key(name) for name in names}
        return [key for key in value if self._name_key(key) in wanted]

    def _selection_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        if not self._arg_present(request, self.ARG_SINGLE_USER_MODE_SELECTION_LIST):
            return None

        selection = self._arg(request, self.ARG_SINGLE_USER_MODE_SELECTION_LIST)
        status, _ = self._parse_selection(selection, state)
        return status

    def _parse_selection(self, selection: Any, state: OpalState) -> Tuple[Optional[str], list[str]]:
        if selection in (None, "", []):
            return None, []

        if isinstance(selection, dict):
            entire_keys = self._selection_keys(selection, "EntireLockingTable", "LockingTable")
            selected_keys = self._selection_keys(selection, "SelectedLockingObjects", "LockingObjects", "Objects")
            if len(entire_keys) + len(selected_keys) != 1:
                return "INVALID_PARAMETER", []
            if entire_keys:
                uid = normalize_uid(self._clean_text(selection.get(entire_keys[0])))
                if uid != self.LOCKING_TABLE_UID:
                    return "INVALID_PARAMETER", []
                return None, [self.LOCKING_TABLE_UID]
            return self._parse_selected_objects(selection.get(selected_keys[0]), state)

        uid = normalize_uid(self._clean_text(selection))
        if uid == self.LOCKING_TABLE_UID:
            return None, [self.LOCKING_TABLE_UID]

        if isinstance(selection, list):
            return self._parse_selected_objects(selection, state)

        return "INVALID_PARAMETER", []

    def _parse_selected_objects(self, value: Any, state: OpalState) -> Tuple[Optional[str], list[str]]:
        if value in (None, "", []):
            return None, []
        if not isinstance(value, list):
            return "INVALID_PARAMETER", []

        selected: list[str] = []
        for item in value:
            uid = normalize_uid(self._clean_text(item))
            if not self._is_locking_object_uid(uid):
                return "INVALID_PARAMETER", []
            if not self._known_locking_object(uid, state):
                return "INVALID_PARAMETER|FAIL", []
            if uid not in selected:
                selected.append(uid)
        return None, selected

    def _policy_value(self, value: Any) -> Optional[int]:
        if value is None:
            return None
        parsed = parse_int(value)
        if parsed in {0, 1}:
            return parsed
        key = self._name_key(value)
        if key in {"USER", "USERS", "USERSONLY", "ONLYUSERS"}:
            return 0
        if key in {"ADMIN", "ADMINS", "ADMINSONLY", "ONLYADMINS"}:
            return 1
        return None

    def _args_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        items = self._arg_items(request)
        names = [key for key, _ in items]
        allowed = {
            self.ARG_SINGLE_USER_MODE_SELECTION_LIST,
            self.ARG_RANGE_START_RANGE_LENGTH_POLICY,
            self.ARG_ADMIN1_PIN,
        }
        if any(name not in allowed for name in names):
            return "INVALID_PARAMETER"
        if len(names) != len(set(names)):
            return "INVALID_PARAMETER"

        if self._arg_present(request, self.ARG_RANGE_START_RANGE_LENGTH_POLICY):
            if self._policy_value(self._arg(request, self.ARG_RANGE_START_RANGE_LENGTH_POLICY)) is None:
                return "INVALID_PARAMETER"

        if self._arg_present(request, self.ARG_ADMIN1_PIN):
            pin = self._arg(request, self.ARG_ADMIN1_PIN)
            if pin is None or isinstance(pin, (dict, list)):
                return "INVALID_PARAMETER"

        return self._selection_status(request, state)

    def _invoking_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        invoking_name = self._name_key(request.invoking_id.name)
        session_sp = normalize_uid(state.session.sp_uid)

        symbolic = {"THISSP", "SP", "LOCKINGSP", "LOCKING"}
        if not invoking_uid and invoking_name not in symbolic:
            return "INVALID_PARAMETER"
        if invoking_uid in symbolic:
            return None
        if invoking_uid and not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if invoking_uid in {self.THIS_SP_UID, self.LOCKING_SP_UID, session_sp}:
            return None
        return "INVALID_PARAMETER"

    def _sp_lifecycle(self, state: OpalState) -> Any:
        if self.LOCKING_SP_UID in state.sp_lifecycles:
            return state.sp_lifecycles[self.LOCKING_SP_UID]
        found = state.find_row_by_uid(self.LOCKING_SP_UID)
        if found:
            return self._row_get(found[1], "6", "06", "0x06", "LifeCycle", "LifeCycleState")
        return None

    def _lifecycle_status(self, state: OpalState) -> Optional[str]:
        lifecycle = self._sp_lifecycle(state)
        if lifecycle is None:
            return None

        parsed = parse_int(lifecycle)
        if parsed is not None:
            if parsed in {0, 8, 9}:
                return None
            if parsed in {1, 10}:
                return "SP_DISABLED|FAIL"
            if parsed in {2, 3, 11, 12}:
                return "SP_FROZEN|FAIL"
            if parsed in {4, 13}:
                return "SP_FAILED|FAIL"
            return "INVALID_PARAMETER|FAIL"

        text = str(lifecycle or "").strip().replace("_", "-").lower()
        if text in {"issued", "manufactured", "manufactured-inactive"}:
            return None
        if "disabled-frozen" in text or text.endswith("frozen"):
            return "SP_FROZEN|FAIL"
        if text.endswith("disabled"):
            return "SP_DISABLED|FAIL"
        if text.endswith("failed") or text == "failed":
            return "SP_FAILED|FAIL"
        return "INVALID_PARAMETER|FAIL"

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid) if state.session.authenticated else None
        uid = normalize_uid(self._clean_text(token))
        key = self._name_key(token)

        if uid in {self.ANYBODY_AUTHORITY_UID, self.ACE_ANYBODY_UID} or key in {"ANYBODY", "ACEANYBODY"}:
            return True
        if uid == self.ACE_ADMIN_UID or key in {"ADMIN", "ADMINS", "ACEADMIN"}:
            return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
        if self._valid_uid(uid):
            if authority and uid == authority:
                return True
            return bool(authority and uid.endswith("0000") and authority.startswith(uid[:-4]))
        if key.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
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
        if " OR " in text.upper():
            return [part.strip() for part in text.replace(" or ", " OR ").split(" OR ") if part.strip()]
        return [part.strip() for part in text.split(",") if part.strip()]

    def _acl_satisfied(self, acl_value: Any, state: OpalState) -> bool:
        entries = self._acl_entries(acl_value)
        if not entries:
            return False
        return any(self._authority_matches(entry, state) for entry in entries)

    def _method_ref_is_reactivate(self, value: Any) -> bool:
        uid = normalize_uid(self._clean_text(value))
        if uid == self.METHOD_UID:
            return True
        return self._name_key(value) == "REACTIVATE"

    def _uidref_matches(self, value: Any, candidates: set[str]) -> bool:
        uid = normalize_uid(self._clean_text(value))
        if uid and uid in candidates:
            return True
        key = self._name_key(value)
        return key in {"THISSP", "SP", "LOCKINGSP", "LOCKING"} and self.THIS_SP_UID in candidates

    def _access_control_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        candidates = {self.THIS_SP_UID, self.LOCKING_SP_UID}
        invoking_uid = normalize_uid(request.invoking_id.uid)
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
                if not self._method_ref_is_reactivate(row_method):
                    continue
                if self._acl_satisfied(self._row_get(row, "4", "04", "0x04", "ACL"), state):
                    return None
                return "NOT_AUTHORIZED"

        if not self._authority_matches("Admins", state):
            return "NOT_AUTHORIZED"
        return None

    def _lock_bit_enabled(self, value: Any) -> bool:
        if value in (None, "", False):
            return False
        if value is True:
            return True
        parsed = parse_int(value)
        if parsed is not None:
            return parsed != 0
        return str(value).strip().lower() in {"true", "t", "yes", "enabled"}

    def _locking_precondition_status(self, state: OpalState) -> Optional[str]:
        for table in state.tables.values():
            for row_uid, row in list(table.rows.items()):
                row_uid = normalize_uid(row_uid)
                if not row_uid or not row_uid.startswith(self.LOCKING_PREFIX) or row_uid == self.LOCKING_TABLE_UID:
                    continue
                if self._lock_bit_enabled(self._row_get(row, "5", "05", "0x05", "ReadLockEnabled")):
                    return "FAIL"
                if self._lock_bit_enabled(self._row_get(row, "6", "06", "0x06", "WriteLockEnabled")):
                    return "FAIL"

        for locking_range in state.locking.ranges.values():
            if locking_range.rle or locking_range.wle:
                return "FAIL"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID and self._name_key(request.method.uid) != "REACTIVATE":
            return "INVALID_PARAMETER"

        args_status = self._args_status(request, state)
        if args_status:
            return args_status

        invoking_status = self._invoking_status(request, state)
        if invoking_status:
            return invoking_status

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        session_sp = normalize_uid(state.session.sp_uid)
        if not session_sp:
            return "NOT_AUTHORIZED|INVALID_PARAMETER"
        if session_sp != self.LOCKING_SP_UID:
            return "NOT_AUTHORIZED"

        lifecycle_status = self._lifecycle_status(state)
        if lifecycle_status:
            return lifecycle_status

        if not state.session.write:
            return "NOT_AUTHORIZED"
        if not state.session.authenticated:
            return "NOT_AUTHORIZED"

        access_status = self._access_control_status(request, state)
        if access_status:
            return access_status

        locking_status = self._locking_precondition_status(state)
        if locking_status:
            return locking_status

        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, object]:
        return {"return_values": [], "status_codes": self._expected_status(request, state)}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def validate_output(
        self,
        request: MethodInput,
        normalized_output: Dict[str, object],
        expected: Dict[str, object],
        state: OpalState,
    ) -> Tuple[list, list]:
        errors = []
        warnings = []
        status = normalized_output.get("status_codes")
        expected_status = expected.get("status_codes", "SUCCESS")
        if status is None:
            if not self._status_matches("SUCCESS", str(expected_status)):
                errors.append("Reactivate output is missing status_codes")
            else:
                warnings.append("Reactivate output is missing status_codes")
        elif not self._status_matches(str(status), str(expected_status)):
            errors.append(f"Reactivate status mismatch: expected {expected_status}, got {status}")
        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("Reactivate return_values must be empty")
        return errors, warnings

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict) and set(return_values) == {"Result"}:
            return return_values.get("Result") in (None, [], {})
        return False

    def _selected_locking_info_value(self, request: MethodInput, state: OpalState) -> Any:
        if not self._arg_present(request, self.ARG_SINGLE_USER_MODE_SELECTION_LIST):
            return []
        _, selected = self._parse_selection(self._arg(request, self.ARG_SINGLE_USER_MODE_SELECTION_LIST), state)
        if selected == [self.LOCKING_TABLE_UID]:
            return self.LOCKING_TABLE_UID
        return selected

    def _effective_policy(self, request: MethodInput, state: OpalState) -> int:
        if self._arg_present(request, self.ARG_RANGE_START_RANGE_LENGTH_POLICY):
            policy = self._policy_value(self._arg(request, self.ARG_RANGE_START_RANGE_LENGTH_POLICY))
            return 1 if policy is None else policy
        selected = self._selected_locking_info_value(request, state)
        return 1 if selected in (None, [], "") else 0

    def _update_admin1_pin(self, request: MethodInput, state: OpalState) -> None:
        if not self._arg_present(request, self.ARG_ADMIN1_PIN):
            return
        table = state.get_or_create_table(self.LOCKING_ADMIN1_PIN_UID)
        row = state.get_row_by_uid(table, self.LOCKING_ADMIN1_PIN_UID) or {}
        row["3"] = self._arg(request, self.ARG_ADMIN1_PIN)
        row["6"] = 0
        state.set_row_by_uid(table, self.LOCKING_ADMIN1_PIN_UID, row)

    def _reset_locking_ranges(self, state: OpalState) -> None:
        for locking_range in state.locking.ranges.values():
            locking_range.rle = 0
            locking_range.wle = 0
            locking_range.rl = 0
            locking_range.wl = 0

        for table in state.tables.values():
            for row_uid, row in table.rows.items():
                row_uid = normalize_uid(row_uid)
                if not row_uid or not row_uid.startswith(self.LOCKING_PREFIX) or row_uid == self.LOCKING_TABLE_UID:
                    continue
                row["5"] = 0
                row["6"] = 0
                row["7"] = 0
                row["8"] = 0
                state.set_row_by_uid(table, row_uid, row)

    def _update_locking_info(self, request: MethodInput, state: OpalState) -> None:
        table = state.get_or_create_table(self.LOCKING_INFO_UID)
        row = state.get_row_by_uid(table, self.LOCKING_INFO_UID) or {}
        selection = self._selected_locking_info_value(request, state)
        policy = self._effective_policy(request, state)
        row["60000"] = selection
        row["060000"] = selection
        row["60001"] = policy
        row["060001"] = policy
        state.set_row_by_uid(table, self.LOCKING_INFO_UID, row)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, object], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or not self._status_matches("SUCCESS", self._expected_status(request, state)):
            return
        self._update_admin1_pin(request, state)
        self._reset_locking_ranges(state)
        self._update_locking_info(request, state)
        state.logs.tables.clear()
        state.streams.encrypt.clear()
        state.streams.decrypt.clear()
        state.streams.hash.clear()
        state.streams.hmac.clear()
        state.session.clear()
        state.history.append(
            {
                "method": self.name,
                "target": self.LOCKING_SP_UID,
                "selection": self._selected_locking_info_value(request, state),
                "range_policy": self._effective_policy(request, state),
            }
        )
