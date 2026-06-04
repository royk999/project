from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import MediaSegment, OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AceUID, AuthorityUID, MethodUID, ObjectUID, SPUID


class EraseRule(MethodRule):
    name = "Erase"
    """
    Logic:
        required_output_schema():
            require empty return_values and SUCCESS or configured Erase failure statuses.
        _expected_status():
            method.uid may be absent, but if present must be Erase UID 0000000600000803.
            Erase takes no args.
            invoking_id.uid must be a valid UID and a Locking range UID: GlobalRange or 000008020003NNNN with valid range id.
            target range must not have been deleted and must be built-in/cached row/cached range; otherwise FAIL.
            an active session must exist.
            current session SP must be Locking SP; missing SP gives NOT_AUTHORIZED|INVALID_PARAMETER, other SP gives NOT_AUTHORIZED.
            session.write and session.authenticated must be true.
            target ReEncryptState must be idle/empty; non-idle returns FAIL.
            AccessControl rows matching target and Erase must have satisfied ACL when present.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            return_values must be empty.
        apply_input_and_output():
            only run when output status is SUCCESS and SUCCESS matches current expected status.
            normalize target UID; if missing, do nothing.
            compute range bounds from cached row columns 3/4 or state.locking.ranges.
            if target is GlobalRange and length is zero/unknown, clear all media segments.
            otherwise remove cached media segments inside [start, end], preserving any left/right portions outside the erased range.
            append Erase history with target UID.
    """
    METHOD_UID = MethodUID.ERASE
    LOCKING_SP_UID = SPUID.LOCKING
    LOCKING_PREFIX = "00000802"
    GLOBAL_LOCKING_RANGE_UID = ObjectUID.LOCKING_GLOBAL_RANGE
    RANGE1_LOCKING_RANGE_UID = ObjectUID.LOCKING_RANGE1
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, object]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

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
                session.sp_uid,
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

    def _range_id_from_uid(self, uid: str) -> Optional[int]:
        if uid == self.GLOBAL_LOCKING_RANGE_UID:
            return 0
        if not uid.startswith(f"{self.LOCKING_PREFIX}0003"):
            return None
        parsed = parse_int(uid[-4:])
        return parsed if parsed and parsed > 0 else None

    def _is_locking_range_uid(self, uid: Optional[str]) -> bool:
        if not self._valid_uid(uid):
            return False
        if uid == self.GLOBAL_LOCKING_RANGE_UID:
            return True
        return bool(uid and uid.startswith(f"{self.LOCKING_PREFIX}0003") and self._range_id_from_uid(uid) is not None)

    def _locking_range_row(self, uid: str, state: OpalState) -> Optional[Dict[str, Any]]:
        found = state.find_row_by_uid(uid)
        return found[1] if found else None

    def _state_locking_range(self, uid: str, state: OpalState):
        if uid == self.GLOBAL_LOCKING_RANGE_UID:
            return state.locking.ranges.get(0) or state.locking.ranges.get(1)
        range_id = self._range_id_from_uid(uid)
        return state.locking.ranges.get(range_id) if range_id is not None else None

    def _known_locking_range(self, uid: str, state: OpalState) -> bool:
        if self._is_deleted(uid, state):
            return False
        if uid in {self.GLOBAL_LOCKING_RANGE_UID, self.RANGE1_LOCKING_RANGE_UID}:
            return True
        if self._locking_range_row(uid, state) is not None:
            return True
        return self._state_locking_range(uid, state) is not None

    def _is_deleted(self, uid: str, state: OpalState) -> bool:
        for item in reversed(state.history):
            if item.get("method") == "Delete" and normalize_uid(item.get("deleted")) == uid:
                return True
        return False

    def _reencrypt_state(self, uid: str, state: OpalState) -> Any:
        row = self._locking_range_row(uid, state)
        return self._row_get(row, "c", "0c", "0x0c", "12", "ReEncryptState")

    def _is_reencrypt_not_idle(self, value: Any) -> bool:
        if value in (None, ""):
            return False
        parsed = parse_int(value)
        if parsed is not None:
            return parsed != 1
        text = str(value).strip().replace("_", "").replace("-", "").lower()
        return bool(text and text != "idle")

    def _method_ref_is_erase(self, value: Any) -> bool:
        uid = normalize_uid(value)
        if uid == self.METHOD_UID:
            return True
        return str(value or "").replace(" ", "").replace("_", "").replace("-", "").upper() == "ERASE"

    def _uidref_matches(self, value: Any, uid: str) -> bool:
        normalized = normalize_uid(value)
        if normalized == uid:
            return True
        text = str(value or "").replace(" ", "").replace("_", "").replace("-", "").upper()
        if text == "LOCKINGRANGE1":
            return uid == self.RANGE1_LOCKING_RANGE_UID
        if text == "GLOBALRANGE":
            return uid == self.GLOBAL_LOCKING_RANGE_UID
        return False

    def _acl_entries(self, value: Any) -> list[Any]:
        if value in (None, "", []):
            return []
        if isinstance(value, dict):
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
        return [part.strip() for part in str(value).split(",") if part.strip()]

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid) if state.session.authenticated else None
        text = str(token or "").replace(" ", "").replace("_", "").replace("-", "").upper()
        uid = normalize_uid(token)

        if text in {"ANYBODY", "ACEANYBODY"} or uid in {AuthorityUID.ANYBODY, AceUID.ANYBODY}:
            return True
        if text in {"SID", "SPSID", "ACESPSID"} or uid == AceUID.SP_SID:
            return authority == AuthorityUID.SID
        if text in {"ADMIN", "ADMINS", "ACEADMIN"} or uid == AceUID.ADMIN:
            return bool(authority and (authority == AuthorityUID.SID or authority.startswith("000000090001")))
        if text.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
        if self._valid_uid(uid):
            if authority and uid == authority:
                return True
            return bool(authority and uid.endswith("0000") and authority.startswith(uid[:-4]))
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
                row_invoking = self._row_get(row, "1", "01", "0x01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "0x02", "MethodID")
                if not self._uidref_matches(row_invoking, uid):
                    continue
                if not self._method_ref_is_erase(row_method):
                    continue
                if self._acl_satisfied(self._row_get(row, "4", "04", "0x04", "ACL"), state):
                    return None
                return "NOT_AUTHORIZED"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID:
            return "INVALID_PARAMETER"
        if self._has_args(request):
            return "INVALID_PARAMETER"

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if not self._is_locking_range_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if not self._known_locking_range(invoking_uid, state):
            return "FAIL"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        session_sp = normalize_uid(state.session.sp_uid)
        if not session_sp:
            return "NOT_AUTHORIZED|INVALID_PARAMETER"
        if session_sp != self.LOCKING_SP_UID:
            return "NOT_AUTHORIZED"
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        if self._is_reencrypt_not_idle(self._reencrypt_state(invoking_uid, state)):
            return "FAIL"
        ac_status = self._access_control_status(invoking_uid, state)
        if ac_status:
            return ac_status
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
                errors.append("Erase output is missing status_codes")
            else:
                warnings.append("Erase output is missing status_codes")
        elif not self._status_matches(str(status), str(expected_status)):
            errors.append(f"Erase status mismatch: expected {expected_status}, got {status}")
        if normalized_output.get("return_values") not in (None, [], {}):
            errors.append("Erase return_values must be empty")
        return errors, warnings

    def _range_bounds(self, uid: str, state: OpalState) -> Optional[Tuple[int, int]]:
        row = self._locking_range_row(uid, state)
        lr = self._state_locking_range(uid, state)

        start = parse_int(self._row_get(row, "3", "03", "0x03", "RangeStart"))
        length = parse_int(self._row_get(row, "4", "04", "0x04", "RangeLength"))
        if lr is not None:
            if start is None:
                start = lr.start_lba
            if length is None:
                length = lr.length_lba

        start = start or 0
        length = length or 0
        if uid == self.GLOBAL_LOCKING_RANGE_UID and length == 0:
            return None
        return start, start + length - 1

    def _erase_cached_media(self, uid: str, state: OpalState) -> None:
        bounds = self._range_bounds(uid, state)
        if bounds is None:
            state.media.segments.clear()
            return

        start, end = bounds
        if end < start:
            return

        retained = []
        for segment in state.media.segments:
            if segment.lba_end < start or segment.lba_start > end:
                retained.append(segment)
                continue
            if segment.lba_start < start:
                retained.append(
                    MediaSegment(
                        lba_start=segment.lba_start,
                        lba_end=start - 1,
                        key_uid=segment.key_uid,
                        key_version=segment.key_version,
                        data=segment.data,
                    )
                )
            if segment.lba_end > end:
                retained.append(
                    MediaSegment(
                        lba_start=end + 1,
                        lba_end=segment.lba_end,
                        key_uid=segment.key_uid,
                        key_version=segment.key_version,
                        data=segment.data,
                    )
                )
        state.media.segments = retained

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, object], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or not self._status_matches("SUCCESS", self._expected_status(request, state)):
            return
        target = normalize_uid(request.invoking_id.uid)
        if not target:
            return
        self._erase_cached_media(target, state)
        state.history.append({"method": self.name, "target": target})
