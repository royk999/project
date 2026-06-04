from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AceUID, AuthorityUID, CommonUID, MethodUID, SPUID


class RevertRule(MethodRule):
    name = "Revert"
    """
    Logic:
        required_output_schema():
            require empty return_values and SUCCESS or configured Revert failure statuses.
        _expected_status():
            method.uid may be absent, but if present must be Revert UID 0000000600000202 or name REVERT.
            Revert takes no args.
            target SP comes from invoking UID/name, ThisSP/current session SP, AdminSP, or LockingSP.
            target must be a valid SP-table UID starting 00000205 and must be known as built-in, lifecycle entry, or cached row.
            an active session must exist.
            current session SP must be Admin SP.
            session.write and session.authenticated must both be true.
            lifecycle checks:
                missing lifecycle on non-built-in SP returns FAIL.
                numeric 0 returns FAIL; 1 returns SP_DISABLED|FAIL; 2/3 returns SP_FROZEN|FAIL; 4 returns SP_FAILED|FAIL.
                numeric 8/9 or text manufactured* is allowed.
                issued text returns FAIL or disabled/frozen/failed mapped status.
                nonexistent/deleted returns FAIL; unknown values return INVALID_PARAMETER|FAIL.
            AccessControl rows matching target and Revert must have a satisfied ACL.
            if no row is found, default required ACL is SP_SID or Admin; otherwise NOT_AUTHORIZED.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty.
        apply_input_and_output():
            only run when output status is SUCCESS and SUCCESS is compatible with current expected status.
            initialize built-in lifecycle defaults for Admin and Locking SP.
            if target is Admin SP:
                clear locking ranges, keys, media, all stream maps, tables, logs, SP lifecycles, and session.
                reset Admin lifecycle to manufactured and Locking lifecycle to manufactured-inactive.
                set device.lifecycle to manufactured and append Revert history scope tper.
            if target is Locking SP:
                if current Locking lifecycle is not manufactured-inactive, clear locking personalization, keys, media, and streams.
                set Locking SP to manufactured-inactive/OFS, set device.lifecycle, and append Revert history scope sp.
            otherwise set target SP to manufactured/OFS and append Revert history scope unknown-sp.
    """

    # Opal 5.1.2 defines Revert as an Admin SP object method on rows in
    # the Admin SP SP table. These are the Opal preconfigured SP object UIDs.
    METHOD_UID = MethodUID.REVERT
    THIS_SP_UID = CommonUID.THIS_SP
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_SP_UID = SPUID.LOCKING
    SP_TABLE_PREFIX = "00000205"
    SID_AUTHORITY_UID = AuthorityUID.SID
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    ACE_ANYBODY_UID = AceUID.ANYBODY
    ACE_ADMIN_UID = AceUID.ADMIN
    ACE_SP_SID_UID = AceUID.SP_SID
    SYMBOLIC_THIS_SP = {"THISSP", "SP", "ADMINSP"}
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    ACE_NAME_TO_UID = {
        "ACE_ANYBODY": ACE_ANYBODY_UID,
        "ACEANYBODY": ACE_ANYBODY_UID,
        "ANYBODY": ACE_ANYBODY_UID,
        "ACE_ADMIN": ACE_ADMIN_UID,
        "ACEADMIN": ACE_ADMIN_UID,
        "ACE_ADMINS": ACE_ADMIN_UID,
        "ACEADMINS": ACE_ADMIN_UID,
        "ADMIN": ACE_ADMIN_UID,
        "ADMINS": ACE_ADMIN_UID,
        "ACE_SP_SID": ACE_SP_SID_UID,
        "ACESPSID": ACE_SP_SID_UID,
        "ACE_SPSID": ACE_SP_SID_UID,
        "SP_SID": ACE_SP_SID_UID,
        "SPSID": ACE_SP_SID_UID,
        "SID": ACE_SP_SID_UID,
    }
    KNOWN_ACE_EXPRESSIONS = {
        ACE_ANYBODY_UID: "Anybody",
        ACE_ADMIN_UID: "Admins",
        ACE_SP_SID_UID: "SID",
    }

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: str | None, expected: str | None) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: str | None) -> bool:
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
                session.sp_uid,
            )
        )

    def _clean_text(self, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, dict):
            for key in ("uid", "UID", "Name", "name", "ACE", "MethodID", "InvokingID", "Value", "value"):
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

    def _target_sp(self, request: MethodInput, state: OpalState) -> str | None:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        invoking_name = self._name_key(request.invoking_id.name)
        session_sp = normalize_uid(state.session.sp_uid)

        if invoking_uid:
            if invoking_uid in self.SYMBOLIC_THIS_SP or invoking_uid == self.THIS_SP_UID:
                return session_sp
            if invoking_uid.startswith(self.SP_TABLE_PREFIX):
                return invoking_uid
            return None

        if invoking_name in {"THISSP", "SP"}:
            return session_sp
        if invoking_name in {"ADMIN", "ADMINSP"}:
            return self.ADMIN_SP_UID
        if invoking_name in {"LOCKING", "LOCKINGSP"}:
            return self.LOCKING_SP_UID
        return None

    def _known_sp_object(self, target_sp: str | None, state: OpalState) -> bool:
        if not self._valid_uid(target_sp) or not target_sp.startswith(self.SP_TABLE_PREFIX):
            return False
        if target_sp in {self.ADMIN_SP_UID, self.LOCKING_SP_UID}:
            return True
        if target_sp in state.sp_lifecycles:
            return True
        return state.find_row_by_uid(target_sp) is not None

    def _sp_row(self, target_sp: str | None, state: OpalState) -> Dict[str, Any] | None:
        if not target_sp:
            return None
        found = state.find_row_by_uid(target_sp)
        return found[1] if found else None

    def _sp_lifecycle(self, target_sp: str | None, state: OpalState) -> Any:
        if not target_sp:
            return None

        row = self._sp_row(target_sp, state)
        lifecycle = self._row_get(row, "6", "06", "0x06", "LifeCycle", "LifeCycleState")
        if lifecycle is not None:
            return lifecycle

        if target_sp in state.sp_lifecycles:
            return state.sp_lifecycles[target_sp]
        if target_sp == self.ADMIN_SP_UID:
            return "manufactured"
        if target_sp == self.LOCKING_SP_UID:
            return "manufactured-inactive"
        return None

    def _lifecycle_status(self, target_sp: str, state: OpalState) -> str | None:
        lifecycle = self._sp_lifecycle(target_sp, state)
        if lifecycle is None:
            return "FAIL" if target_sp not in {self.ADMIN_SP_UID, self.LOCKING_SP_UID} else None

        parsed = parse_int(lifecycle)
        if parsed is not None:
            if parsed == 0:
                return "FAIL"
            if parsed == 1:
                return "SP_DISABLED|FAIL"
            if parsed in {2, 3}:
                return "SP_FROZEN|FAIL"
            if parsed == 4:
                return "SP_FAILED|FAIL"
            if parsed in {8, 9}:
                return None
            return "INVALID_PARAMETER|FAIL"

        text = str(lifecycle or "").strip().replace("_", "-").lower()
        if text.startswith("manufactured"):
            return None
        if text in {"issued-disabled-frozen", "issued-frozen"}:
            return "SP_FROZEN|FAIL"
        if text == "issued-disabled":
            return "SP_DISABLED|FAIL"
        if text.startswith("issued"):
            return "FAIL"
        if text in {"failed", "sp-failed", "issued-failed"}:
            return "SP_FAILED|FAIL"
        if text in {"nonexistent", "deleted", "delete-pending"}:
            return "FAIL"
        return "INVALID_PARAMETER|FAIL"

    def _method_ref_is_revert(self, value: Any) -> bool:
        uid = normalize_uid(self._clean_text(value))
        if uid == self.METHOD_UID:
            return True
        return self._name_key(value) == "REVERT"

    def _uidref_matches(self, value: Any, target_sp: str) -> bool:
        text = self._clean_text(value).replace(" ", "").upper()
        if not text:
            return False
        if text == target_sp:
            return True
        if set(text[8:]) <= {"T"} and text.startswith(self.SP_TABLE_PREFIX):
            return target_sp.startswith(self.SP_TABLE_PREFIX)

        uid = normalize_uid(text)
        if uid and uid == target_sp:
            return True

        key = self._name_key(value)
        if key in {"THISSP", "SP"}:
            return True
        if key in {"ADMIN", "ADMINSP"}:
            return target_sp == self.ADMIN_SP_UID
        if key in {"LOCKING", "LOCKINGSP"}:
            return target_sp == self.LOCKING_SP_UID
        return False

    def _ace_ref(self, value: Any) -> str | None:
        uid = normalize_uid(self._clean_text(value))
        if self._valid_uid(uid):
            return uid
        return self.ACE_NAME_TO_UID.get(self._name_key(value))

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

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid) if state.session.authenticated else None
        uid = normalize_uid(self._clean_text(token))
        text = self._name_key(token)

        if self._valid_uid(uid):
            if uid in {self.ANYBODY_AUTHORITY_UID, self.ACE_ANYBODY_UID}:
                return True
            if uid == self.ACE_SP_SID_UID:
                return authority == self.SID_AUTHORITY_UID
            if uid == self.ACE_ADMIN_UID:
                return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
            if authority and uid == authority:
                return True
            return bool(authority and uid.endswith("0000") and authority.startswith(uid[:-4]))

        if text == "ANYBODY":
            return True
        if text in {"SID", "SPSID", "SP_SID"}:
            return authority == self.SID_AUTHORITY_UID
        if text in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
        if text.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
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
        for marker in ("*",):
            if marker in text:
                text = text.split(marker, 1)[0].strip()
        normalized = text.replace("(", " ").replace(")", " ")
        or_parts = [part.strip() for part in normalized.replace(" or ", " OR ").split(" OR ")]
        for or_part in or_parts:
            and_parts = [part.strip() for part in or_part.replace(" and ", " AND ").split(" AND ")]
            if and_parts and all(self._authority_matches(part, state) for part in and_parts):
                return True
        return False

    def _ace_authenticated(self, ace_uid: str, state: OpalState) -> bool:
        found = state.find_row_by_uid(ace_uid)
        expr = self._row_get(found[1] if found else None, "3", "03", "0x03", "BooleanExpr")
        if expr is None:
            expr = self.KNOWN_ACE_EXPRESSIONS.get(ace_uid)
        return self._evaluate_boolean_expression(expr, state)

    def _acl_satisfied(self, acl_value: Any, state: OpalState) -> bool:
        entries = self._acl_entries(acl_value)
        if not entries:
            return False
        for entry in entries:
            ace_uid = self._ace_ref(entry)
            if ace_uid and self._ace_authenticated(ace_uid, state):
                return True
            if self._evaluate_boolean_expression(entry, state):
                return True
        return False

    def _access_control_status(self, target_sp: str, state: OpalState) -> str | None:
        for table in state.tables.values():
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "01", "0x01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "0x02", "MethodID")
                if not self._uidref_matches(row_invoking, target_sp):
                    continue
                if not self._method_ref_is_revert(row_method):
                    continue
                if not self._acl_satisfied(self._row_get(row, "4", "04", "0x04", "ACL"), state):
                    return "NOT_AUTHORIZED"
                return None

        if not self._acl_satisfied([self.ACE_SP_SID_UID, self.ACE_ADMIN_UID], state):
            return "NOT_AUTHORIZED"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        method_uid = normalize_uid(self._clean_text(request.method.uid))
        if method_uid and method_uid != self.METHOD_UID and self._name_key(request.method.uid) != "REVERT":
            return "INVALID_PARAMETER"
        if self._has_args(request):
            return "INVALID_PARAMETER"

        target_sp = self._target_sp(request, state)
        if not self._valid_uid(target_sp) or not target_sp.startswith(self.SP_TABLE_PREFIX):
            return "INVALID_PARAMETER"
        if not self._known_sp_object(target_sp, state):
            return "INVALID_PARAMETER|FAIL"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"

        session_sp = normalize_uid(state.session.sp_uid)
        # The spec requires an authenticated read-write session to the Admin SP.
        if session_sp != self.ADMIN_SP_UID:
            return "NOT_AUTHORIZED"
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        lifecycle_status = self._lifecycle_status(target_sp, state)
        if lifecycle_status:
            return lifecycle_status

        access_status = self._access_control_status(target_sp, state)
        if access_status:
            return access_status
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
                errors.append("Revert output is missing status_codes")
            else:
                warnings.append("Revert output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Revert status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("Revert return_values must be empty")
        return errors, warnings

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict) and set(return_values) == {"Result"}:
            return return_values.get("Result") in (None, [], {})
        return False

    def _reset_locking_personalization(self, state: OpalState) -> None:
        # Reverting a Locking SP erases locking personalization and media keys.
        # The model keeps only cached state, so clearing these collections is the
        # safest rule-based representation of returning to Original Factory State.
        state.locking.ranges.clear()
        state.keys.clear()
        state.media.segments.clear()
        state.streams.encrypt.clear()
        state.streams.decrypt.clear()
        state.streams.hash.clear()
        state.streams.hmac.clear()

    def _is_manufactured_inactive(self, lifecycle: Any) -> bool:
        parsed = parse_int(lifecycle)
        if parsed is not None:
            return parsed == 8
        text = str(lifecycle or "").strip().replace("_", "-").lower()
        return text in {"manufactured-inactive", "manufacturedinactive"}

    def _set_sp_to_ofs(self, target_sp: str, state: OpalState) -> None:
        lifecycle = "manufactured-inactive" if target_sp == self.LOCKING_SP_UID else "manufactured"
        state.sp_lifecycles[target_sp] = lifecycle

        found = state.find_row_by_uid(target_sp)
        if not found:
            return
        table, row = found
        row["6"] = 8 if lifecycle == "manufactured-inactive" else 9
        row["7"] = False
        state.set_row_by_uid(table, target_sp, row)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or not self._status_matches("SUCCESS", self._expected_status(request, state)):
            return

        invoking_uid = self._target_sp(request, state)
        if not invoking_uid:
            return
        state.sp_lifecycles.setdefault(self.ADMIN_SP_UID, "manufactured")
        state.sp_lifecycles.setdefault(self.LOCKING_SP_UID, "manufactured-inactive")

        if invoking_uid == self.ADMIN_SP_UID:
            # Revert on the Admin SP object reverts the whole TPer, deletes issued
            # SPs, returns manufactured SPs to OFS, and aborts the session.
            self._reset_locking_personalization(state)
            state.tables.clear()
            state.logs.tables.clear()
            state.sp_lifecycles.clear()
            state.sp_lifecycles[self.ADMIN_SP_UID] = "manufactured"
            state.sp_lifecycles[self.LOCKING_SP_UID] = "manufactured-inactive"
            state.device.lifecycle = "manufactured"
            state.session.clear()
            state.history.append({"method": "Revert", "target": invoking_uid, "scope": "tper"})
            return

        if invoking_uid == self.LOCKING_SP_UID:
            current = self._sp_lifecycle(self.LOCKING_SP_UID, state)
            if not self._is_manufactured_inactive(current):
                self._reset_locking_personalization(state)
            self._set_sp_to_ofs(self.LOCKING_SP_UID, state)
            state.device.lifecycle = "manufactured-inactive"
            state.history.append({"method": "Revert", "target": invoking_uid, "scope": "sp"})
            return

        self._set_sp_to_ofs(invoking_uid, state)
        state.history.append({"method": "Revert", "target": invoking_uid, "scope": "unknown-sp"})
