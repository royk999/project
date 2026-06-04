from __future__ import annotations

from typing import Any, Dict, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AceUID, AuthorityUID, CommonUID, MethodUID, ObjectUID, SPUID


class RevertSPRule(MethodRule):
    name = "RevertSP"
    """
    Logic:
        required_output_schema():
            require empty return_values and SUCCESS or configured RevertSP failure statuses.
        _expected_status():
            method.uid may be absent, but if present must be RevertSP UID 0000000600000011 or name REVERTSP.
            only KeepGlobalRangeKey is allowed; aliases 060000/60000 normalize to it.
            KeepGlobalRangeKey, when present, must parse as boolean 0/1/true/false/yes/no.
            target SP comes from invoking UID/name, symbolic SP names, or current session SP.
            target must be valid SP UID starting 00000205 and known through built-ins, lifecycle, active session SP, or cached row.
            an active session must exist.
            if current session SP is known and differs from target, expect INVALID_PARAMETER.
            session.write and session.authenticated must be true.
            lifecycle checks allow manufactured states and reject disabled/frozen/failed/nonexistent/issued states with mapped statuses.
            AccessControl rows matching ThisSP/target/invoker and RevertSP must have a satisfied ACL; ACEANYBODY common-name fallback is allowed.
            KeepGlobalRangeKey is valid only for Locking SP.
            KeepGlobalRangeKey with GlobalRange read-locked and write-locked returns FAIL.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty.
        apply_input_and_output():
            only run when output status is SUCCESS and SUCCESS matches current expected status.
            parse KeepGlobalRangeKey and target SP.
            for Admin or Locking SP targets, erase media keys; if keeping global key, retain only GlobalRange key UIDs 0000080500000001/0000080600000001.
            if not keeping global key, clear cached media segments.
            clear locking ranges, logs, and all stream maps for Admin/Locking targets.
            update device.lifecycle for Admin or Locking target.
            set target SP lifecycle to manufactured or manufactured-inactive and update row columns 6/7 when cached.
            clear session and append RevertSP history with target and keep_global_range_key.
    """

    METHOD_UID = MethodUID.REVERT_SP
    THIS_SP_UID = CommonUID.THIS_SP
    ADMIN_SP_UID = SPUID.ADMIN
    LOCKING_SP_UID = SPUID.LOCKING
    SP_TABLE_PREFIX = "00000205"
    GLOBAL_LOCKING_RANGE_UID = ObjectUID.LOCKING_GLOBAL_RANGE
    GLOBAL_RANGE_KEY_UIDS = {ObjectUID.K_AES_128_GLOBAL_RANGE, ObjectUID.K_AES_256_GLOBAL_RANGE}
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    SID_AUTHORITY_UID = AuthorityUID.SID
    ACE_ANYBODY_UID = AceUID.ANYBODY
    ACE_ADMIN_UID = AceUID.ADMIN
    ACE_SP_SID_UID = AceUID.SP_SID
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    ACE_NAME_TO_UID = {
        "ACE_ANYBODY": ACE_ANYBODY_UID,
        "ACEANYBODY": ACE_ANYBODY_UID,
        "ANYBODY": ACE_ANYBODY_UID,
        "ACE_ADMIN": ACE_ADMIN_UID,
        "ACEADMIN": ACE_ADMIN_UID,
        "ADMIN": ACE_ADMIN_UID,
        "ADMINS": ACE_ADMIN_UID,
        "ACE_SP_SID": ACE_SP_SID_UID,
        "ACESPSID": ACE_SP_SID_UID,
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
        key = self._name_key(name)
        uid = normalize_uid(self._clean_text(name))
        if key == "KEEPGLOBALRANGEKEY" or uid == "060000":
            return "keepglobalrangekey"
        return key.lower()

    def _all_arg_names(self, request: MethodInput) -> set[str]:
        return {self._canonical_arg_name(key) for key in request.method.args.required} | {
            self._canonical_arg_name(key) for key in request.method.args.optional
        }

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = self._canonical_arg_name(name)
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                if self._canonical_arg_name(key) == wanted:
                    return value
        return None

    def _truthy(self, value: Any) -> bool | None:
        if value is None:
            return None
        if isinstance(value, bool):
            return value
        parsed = parse_int(value)
        if parsed is not None:
            if parsed in {0, 1}:
                return parsed == 1
            return None
        if isinstance(value, str):
            text = value.strip().lower()
            if text in {"true", "t", "yes", "y"}:
                return True
            if text in {"false", "f", "no", "n"}:
                return False
        return None

    def _keep_global_range_key(self, request: MethodInput) -> bool:
        value = self._arg(request, "KeepGlobalRangeKey")
        parsed = self._truthy(value)
        return bool(parsed)

    def _args_status(self, request: MethodInput) -> str | None:
        arg_names = self._all_arg_names(request)
        if arg_names - {"keepglobalrangekey"}:
            return "INVALID_PARAMETER"
        value = self._arg(request, "KeepGlobalRangeKey")
        if value is not None and self._truthy(value) is None:
            return "INVALID_PARAMETER"
        return None

    def _target_sp(self, request: MethodInput, state: OpalState) -> str | None:
        # RevertSP is an SP method. In traces the SP may appear either as the
        # invoking id or as the currently open session SPID.
        invoking_uid = normalize_uid(request.invoking_id.uid)
        invoking_name = self._name_key(request.invoking_id.name)
        session_sp = normalize_uid(state.session.sp_uid)

        if invoking_uid:
            if invoking_uid in {self.THIS_SP_UID, "THISSP", "SP"}:
                return session_sp
            if invoking_uid in {"ADMINSP", "ADMIN"}:
                return self.ADMIN_SP_UID
            if invoking_uid in {"LOCKINGSP", "LOCKING"}:
                return self.LOCKING_SP_UID
            if invoking_uid.startswith(self.SP_TABLE_PREFIX):
                return invoking_uid
            return None
        if invoking_name in {"", "THISSP", "SP"}:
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
        if normalize_uid(state.session.sp_uid) == target_sp:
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
        if target_sp in state.sp_lifecycles:
            return state.sp_lifecycles[target_sp]
        lifecycle = self._row_get(self._sp_row(target_sp, state), "6", "06", "0x06", "LifeCycle", "LifeCycleState")
        if lifecycle is not None:
            return lifecycle
        if target_sp == self.ADMIN_SP_UID:
            return "manufactured"
        if target_sp == self.LOCKING_SP_UID:
            return "manufactured"
        return None

    def _lifecycle_status(self, target_sp: str, state: OpalState) -> str | None:
        lifecycle = self._sp_lifecycle(target_sp, state)
        if lifecycle is None:
            return None

        parsed = parse_int(lifecycle)
        if parsed is not None:
            if parsed in {8, 9}:
                return None
            if parsed == 1:
                return "SP_DISABLED|FAIL"
            if parsed in {2, 3}:
                return "SP_FROZEN|FAIL"
            if parsed == 4:
                return "SP_FAILED|FAIL"
            if parsed == 0:
                return "FAIL"
            return "INVALID_PARAMETER|FAIL"

        text = str(lifecycle or "").strip().replace("_", "-").lower()
        if text.startswith("manufactured"):
            return None
        if text in {"issued-disabled-frozen", "issued-frozen"}:
            return "SP_FROZEN|FAIL"
        if text == "issued-disabled":
            return "SP_DISABLED|FAIL"
        if text in {"failed", "sp-failed", "issued-failed"}:
            return "SP_FAILED|FAIL"
        if text in {"nonexistent", "deleted", "delete-pending"}:
            return "FAIL"
        if text.startswith("issued"):
            return "FAIL"
        return "INVALID_PARAMETER|FAIL"

    def _method_ref_is_revert_sp(self, value: Any) -> bool:
        uid = normalize_uid(self._clean_text(value))
        if uid == self.METHOD_UID:
            return True
        return self._name_key(value) == "REVERTSP"

    def _uidref_matches(self, value: Any, candidates: set[str]) -> bool:
        uid = normalize_uid(self._clean_text(value))
        if uid and uid in candidates:
            return True
        key = self._name_key(value)
        return bool(key in {"THISSP", "SP"} and self.THIS_SP_UID in candidates)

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
        key = self._name_key(token)

        if uid == self.ANYBODY_AUTHORITY_UID or key == "ANYBODY":
            return True
        if uid == self.ACE_ANYBODY_UID:
            return True
        if uid == self.ACE_SP_SID_UID or key in {"SID", "SPSID", "SP_SID"}:
            return authority == self.SID_AUTHORITY_UID
        if uid == self.ACE_ADMIN_UID or key in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
        if self._valid_uid(uid):
            if authority and uid == authority:
                return True
            return bool(authority and uid.endswith("0000") and authority.startswith(uid[:-4]))
        if key.startswith("USER"):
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
        text = text.replace("(", " ").replace(")", " ")
        or_parts = [part.strip() for part in text.replace(" or ", " OR ").split(" OR ")]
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

    def _access_control_status(self, request: MethodInput, target_sp: str, state: OpalState) -> str | None:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        candidates = {self.THIS_SP_UID, target_sp}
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
                if not self._method_ref_is_revert_sp(row_method):
                    continue
                acl = self._row_get(row, "4", "04", "0x04", "ACL")
                common_name = self._row_get(row, "3", "03", "0x03", "CommonName")
                if self._acl_satisfied(acl, state):
                    return None
                if acl in (None, "", []) and self._name_key(common_name) == "ACEANYBODY":
                    return None
                return "NOT_AUTHORIZED"
        return None

    def _lock_bit(self, value: Any) -> int:
        parsed = parse_int(value)
        if parsed is not None:
            return 1 if parsed else 0
        if isinstance(value, str) and value.strip().lower() in {"true", "t", "yes", "y"}:
            return 1
        return 0

    def _global_range_locked(self, state: OpalState) -> bool:
        # Opal says KeepGlobalRangeKey=True must fail only when the Global Range
        # itself is both read locked and write locked. Prefer the cached row for
        # Locking_GlobalRange so Range1 does not get mistaken for GlobalRange.
        found = state.find_row_by_uid(self.GLOBAL_LOCKING_RANGE_UID)
        if found:
            _, row = found
            read_locked = self._lock_bit(row.get("7") or row.get("07") or row.get("0x07"))
            write_locked = self._lock_bit(row.get("8") or row.get("08") or row.get("0x08"))
            return read_locked == 1 and write_locked == 1

        # Some callers may seed the state directly instead of using Set. Treat
        # id 0 as an explicit Global Range convention; avoid id 1 here because
        # Opal Range1 also ends in 0001 and is ambiguous without the row UID.
        lr = state.locking.ranges.get(0)
        return bool(lr and lr.rl == 1 and lr.wl == 1)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID and self._name_key(request.method.uid) != "REVERTSP":
            return "INVALID_PARAMETER"

        args_status = self._args_status(request)
        if args_status:
            return args_status

        target_sp = self._target_sp(request, state)
        if not self._valid_uid(target_sp) or not target_sp.startswith(self.SP_TABLE_PREFIX):
            return "INVALID_PARAMETER"
        if not self._known_sp_object(target_sp, state):
            return "INVALID_PARAMETER|FAIL"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        session_sp = normalize_uid(state.session.sp_uid)
        if session_sp and session_sp != target_sp:
            return "INVALID_PARAMETER"
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        lifecycle_status = self._lifecycle_status(target_sp, state)
        if lifecycle_status:
            return lifecycle_status

        access_status = self._access_control_status(request, target_sp, state)
        if access_status:
            return access_status

        keep_global = self._keep_global_range_key(request)
        if keep_global and target_sp != self.LOCKING_SP_UID:
            return "INVALID_PARAMETER"
        if keep_global and self._global_range_locked(state):
            return "FAIL"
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
                errors.append("RevertSP output is missing status_codes")
            else:
                warnings.append("RevertSP output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"RevertSP status mismatch: expected {expected_status}, got {status}")

        if not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("RevertSP return_values must be empty")
        return errors, warnings

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict) and ("required" in return_values or "optional" in return_values):
            return (return_values.get("required") or {}) == {} and (return_values.get("optional") or {}) == {}
        if isinstance(return_values, dict) and set(return_values) == {"Result"}:
            return return_values.get("Result") in (None, [], {})
        return False

    def _erase_media_keys(self, state: OpalState, keep_global_range_key: bool) -> None:
        if not keep_global_range_key:
            state.keys.clear()
            return

        # Keep only the Global Range media key objects named by Opal. Other cached
        # credentials/media keys are personalization and are erased on success.
        state.keys = {
            uid: key for uid, key in state.keys.items() if normalize_uid(uid) in self.GLOBAL_RANGE_KEY_UIDS
        }

    def _set_sp_to_ofs(self, target_sp: str, state: OpalState) -> None:
        lifecycle = "manufactured-inactive" if target_sp == self.LOCKING_SP_UID else "manufactured"
        state.sp_lifecycles[target_sp] = lifecycle

        found = state.find_row_by_uid(target_sp)
        if found:
            table, row = found
            row["6"] = 8 if lifecycle == "manufactured-inactive" else 9
            row["7"] = False
            state.set_row_by_uid(table, target_sp, row)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or not self._status_matches("SUCCESS", self._expected_status(request, state)):
            return

        keep_global = self._keep_global_range_key(request)
        target_sp = self._target_sp(request, state)
        if not self._valid_uid(target_sp):
            return

        if target_sp in {self.ADMIN_SP_UID, self.LOCKING_SP_UID}:
            self._erase_media_keys(state, keep_global)
            if not keep_global:
                state.media.segments.clear()

            # Returning to Original Factory State removes cached locking/log/stream
            # personalization. With KeepGlobalRangeKey=True, cached media contents are
            # preserved because the model cannot reliably partition the global range.
            state.locking.ranges.clear()
            state.logs.tables.clear()
            state.streams.encrypt.clear()
            state.streams.decrypt.clear()
            state.streams.hash.clear()
            state.streams.hmac.clear()

        if target_sp == self.ADMIN_SP_UID:
            state.device.lifecycle = "manufactured"
        elif target_sp == self.LOCKING_SP_UID:
            state.device.lifecycle = "manufactured-inactive"

        self._set_sp_to_ofs(target_sp, state)
        state.session.clear()
        state.history.append(
            {"method": "RevertSP", "target": target_sp, "keep_global_range_key": keep_global}
        )
