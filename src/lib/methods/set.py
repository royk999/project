from __future__ import annotations

from typing import Any, Dict, Tuple, Optional, List, Set

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState, LockingRangeState
from ..uids import AceUID, AuthorityUID, MethodUID, ObjectUID, TableUID
from ..utils import normalize_uid, parse_int


class SetRule(MethodRule):
    name = "Set"
    """
    Logic:
        required_output_schema():
            require empty return_values and status SUCCESS or configured failure statuses.
        _expected_status():
            invoking_id.uid must be a valid 16-hex UID.
            an active session id must exist.
            session.write must be true, otherwise NOT_AUTHORIZED.
            classify byte tables by DataStore/MBR UID/name/type.
            _target_status():
                method UID may be absent, but if present must be Set UID 0000000600000017.
                for byte tables, Where is optional but must parse as a non-negative row when present.
                for table UID invokers, Where must be a valid known object UID; unknown object gives FAIL.
                for row/object invokers, Where is not allowed and unknown targets give FAIL.
            _values_status():
                missing Values is allowed.
                byte tables reject RowValues dicts and list values.
                object rows reject Bytes, non-dict/non-list values, and duplicate canonical columns.
            _locking_info_status():
                LockingInfo rows reject any attempted values with NOT_AUTHORIZED.
            _locking_status():
                Locking rows require boolean-compatible columns 5/6/7/8.
                RangeStart and RangeLength must parse and be non-negative.
                if either range field changes, enforce device alignment granularity and lowest aligned LBA.
            _authority_status():
                Authority column 5 must be boolean-compatible.
                changing column 5 requires Admins authority, otherwise NOT_AUTHORIZED.
            _cpin_status():
                C_PIN rows can be changed by Admins, SID, or the authority matching that PIN row.
                otherwise writing any C_PIN values is NOT_AUTHORIZED.
            _access_status():
                DataStore byte writes require ACE 000000080003FC01.
                ACE rows, Locking rows, and MBRControl rows require Admins.
                then apply LockingInfo, Authority, and C_PIN checks above.
            if all checks pass, expect SUCCESS.
        validate_output():
            missing status is an error for non-SUCCESS expectation, otherwise a warning.
            present status must match one expected alternative.
            on failure, return_values must be empty.
            on SUCCESS, return_values must also be empty.
            warn when the target row is not cached in state.
        apply_input_and_output():
            only run for SUCCESS or missing status.
            if invoking UID is missing, do nothing.
            extract Values from required/optional args, supporting RowValues, Bytes, dict, and list forms.
            for byte tables, require extracted "bytes" and cache it under row["bytes"].
            for table invokers with Where, write to the row identified by Where.
            otherwise write to the invoking row, creating a table/row if needed.
            if target is a C_PIN row and column 3/0x03 changes, set column 6 tries to 0.
            merge all extracted values into the target row and save it.
            if target/invoking UID is a Locking range row, sync columns 3/4/5/6/7/8/a/0x0a/10 into locking range state.
    """
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    UNKNOWN_STATUS = "UNKNOWN"
    SET_METHOD_UID = MethodUID.SET
    DATASTORE_UID = TableUID.DATASTORE
    DATASTORE_SET_ACE_UID = AceUID.DATASTORE_SET_ALL
    MBR_UID = TableUID.MBR
    LOCKING_INFO_PREFIX = "00000801"
    LOCKING_PREFIX = "00000802"
    MBR_CONTROL_PREFIX = "00000803"
    ACE_PREFIX = "00000008"
    AUTHORITY_PREFIX = "00000009"
    C_PIN_PREFIX = "0000000B"
    SP_PREFIX = "00000205"
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    SID_AUTHORITY_UID = AuthorityUID.SID

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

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

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(uid and len(uid) == 16 and all(ch in "0123456789ABCDEF" for ch in uid))

    def _arg(self, request: MethodInput, name: str) -> Any:
        wanted = name.lower()
        for source in (request.method.args.required, request.method.args.optional):
            for key, value in source.items():
                if str(key).lower() == wanted:
                    return value
        return None

    def _has_arg(self, request: MethodInput, name: str) -> bool:
        wanted = name.lower()
        return any(
            str(key).lower() == wanted
            for source in (request.method.args.required, request.method.args.optional)
            for key in source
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
                parsed = parse_int(key)
                if parsed is not None:
                    variants.update({format(parsed, "x"), f"0x{parsed:02x}"})
            for variant in variants:
                if variant in row:
                    return row[variant]
        return None

    def _is_byte_table(self, request: MethodInput, uid: str) -> bool:
        name = str(request.invoking_id.name or "").replace(" ", "").replace("_", "").lower()
        inv_type = str(request.invoking_id.type or "").replace(" ", "").replace("_", "").lower()
        return uid in {self.DATASTORE_UID, self.MBR_UID} or name in {"datastore", "mbr"} or inv_type == "bytetable"

    def _is_table_uid(self, uid: Optional[str]) -> bool:
        return bool(self._valid_uid(uid) and uid[:8] != "00000000" and uid[8:] == "00000000")

    def _known_object_uid(self, uid: Optional[str], state: OpalState) -> bool:
        if not self._valid_uid(uid):
            return False
        if state.find_row_by_uid(uid) is not None:
            return True
        if uid in {self.DATASTORE_UID, self.MBR_UID}:
            return True
        return uid.startswith(
            (
                self.LOCKING_INFO_PREFIX,
                self.LOCKING_PREFIX,
                self.MBR_CONTROL_PREFIX,
                self.ACE_PREFIX,
                self.AUTHORITY_PREFIX,
                self.C_PIN_PREFIX,
                self.SP_PREFIX,
            )
        )

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status == self.UNKNOWN_STATUS:
            return self.unknown_expected("target object existence is not known from cached state")
        return {"return_values": [], "status_codes": status}

    def _canonical_column(self, key: Any) -> str:
        text = str(key).strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        parsed = parse_int(text)
        if parsed is not None:
            return format(parsed, "x")
        return text

    def _row_value_items(self, values: Any) -> List[Tuple[str, Any]]:
        items: List[Tuple[str, Any]] = []
        if isinstance(values, dict):
            row_values = values.get("RowValues")
            if isinstance(row_values, list):
                for item in row_values:
                    if isinstance(item, dict):
                        items.extend((str(k).lower(), v) for k, v in item.items())
                return items
            if "Bytes" not in values:
                items.extend((str(k).lower(), v) for k, v in values.items())
            return items
        if isinstance(values, list):
            for item in values:
                if isinstance(item, dict):
                    items.extend((str(k).lower(), v) for k, v in item.items())
        return items

    def _duplicate_columns(self, request: MethodInput) -> bool:
        values = self._arg(request, "Values")
        seen: Set[str] = set()
        for key, _ in self._row_value_items(values):
            canonical = self._canonical_column(key)
            if canonical in seen:
                return True
            seen.add(canonical)
        return False

    def _boolean_value(self, value: Any) -> Optional[bool]:
        if isinstance(value, bool):
            return value
        parsed = parse_int(value)
        if parsed is not None:
            if parsed in (0, 1):
                return bool(parsed)
            return None
        text = str(value).strip().lower()
        if text in {"true", "t", "yes", "enabled"}:
            return True
        if text in {"false", "f", "no", "disabled"}:
            return False
        return None

    def _has_invalid_boolean(self, values: Dict[str, Any], columns: Set[str]) -> bool:
        for key, value in values.items():
            if self._canonical_column(key) in columns and self._boolean_value(value) is None:
                return True
        return False

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid)
        text = str(token or "").strip().replace(" ", "").replace("_", "").replace("-", "").upper()
        normalized = normalize_uid(token)

        if normalized and self._valid_uid(normalized):
            if normalized in {self.ANYBODY_AUTHORITY_UID, AceUID.ANYBODY, AceUID.ANYBODY_GET_COMMONNAME}:
                return True
            if authority and normalized == authority:
                return True
            if normalized in {AceUID.ADMIN, AceUID.ADMINS_SET_COMMONNAME}:
                return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
            if normalized.startswith("000000080003"):
                return bool(authority and authority.startswith("000000090003"))
            return False

        if text == "ANYBODY":
            return True
        if text == "SID":
            return authority == self.SID_AUTHORITY_UID
        if text in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
        if text.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
        return False

    def _acl_entries(self, value: Any) -> List[Any]:
        if value in (None, "", []):
            return []
        if isinstance(value, dict):
            entries: List[Any] = []
            for item in value.values():
                entries.extend(self._acl_entries(item))
            return entries
        if isinstance(value, list):
            entries = []
            for item in value:
                entries.extend(self._acl_entries(item))
            return entries
        text = str(value)
        if " OR " in text.upper():
            return [part.strip() for part in text.replace(" or ", " OR ").split(" OR ") if part.strip()]
        return [part.strip() for part in text.split(",") if part.strip()]

    def _ace_satisfied(self, ace_uid: str, state: OpalState, default_expr: Any = "Admins") -> bool:
        found = state.find_row_by_uid(ace_uid)
        expr = default_expr
        if found:
            _, row = found
            expr = self._row_get(row, "3", "BooleanExpr", "booleanexpr")
        entries = self._acl_entries(expr)
        return any(self._authority_matches(entry, state) for entry in entries)

    def _requires_admins(self, state: OpalState) -> bool:
        return self._authority_matches("Admins", state)

    def _target_status(self, request: MethodInput, state: OpalState, invoking_uid: str, is_byte_table: bool) -> Optional[str]:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.SET_METHOD_UID:
            return "INVALID_PARAMETER"

        has_where = self._has_arg(request, "Where")
        where = self._arg(request, "Where")
        if is_byte_table:
            if has_where:
                row = parse_int(where)
                if row is None or row < 0:
                    return "INVALID_PARAMETER"
            return None

        if self._is_table_uid(invoking_uid):
            where_uid = normalize_uid(where)
            if not where_uid or not self._valid_uid(where_uid):
                return "INVALID_PARAMETER"
            if not self._known_object_uid(where_uid, state):
                return self.UNKNOWN_STATUS
            return None

        if has_where:
            return "INVALID_PARAMETER"
        if not self._known_object_uid(invoking_uid, state):
            return self.UNKNOWN_STATUS
        return None

    def _values_status(self, request: MethodInput, is_byte_table: bool) -> Optional[str]:
        if not self._has_arg(request, "Values"):
            return None
        values = self._arg(request, "Values")
        if is_byte_table:
            if isinstance(values, dict) and "RowValues" in values:
                return "INVALID_PARAMETER"
            if isinstance(values, list):
                return "INVALID_PARAMETER"
            return None

        if isinstance(values, dict) and "Bytes" in values:
            return "INVALID_PARAMETER"
        if not isinstance(values, (dict, list)):
            return "INVALID_PARAMETER"
        if self._duplicate_columns(request):
            return "INVALID_PARAMETER"
        return None

    def _locking_info_status(self, invoking_uid: str, values: Dict[str, Any]) -> Optional[str]:
        if not invoking_uid.startswith(self.LOCKING_INFO_PREFIX):
            return None
        if values:
            return "NOT_AUTHORIZED"
        return None

    def _locking_alignment(self, state: OpalState) -> int:
        granularity = state.device.geometry.alignment_granularity
        if granularity and granularity > 1:
            return granularity
        found = state.find_row_by_uid(ObjectUID.LOCKING_INFO)
        if found:
            _, row = found
            observed = parse_int(self._row_get(row, "4", "AlignmentGranularity", "MaxRanges"))
            if observed and observed > 1:
                return observed
        return 8

    def _locking_status(self, invoking_uid: str, values: Dict[str, Any], state: OpalState) -> Optional[str]:
        if not invoking_uid.startswith(self.LOCKING_PREFIX):
            return None
        if self._has_invalid_boolean(values, {"5", "6", "7", "8"}):
            return "INVALID_PARAMETER"

        start = parse_int(self._row_get(values, "3", "RangeStart"))
        length = parse_int(self._row_get(values, "4", "RangeLength"))
        if start is not None and start < 0:
            return "INVALID_PARAMETER"
        if length is not None and length < 0:
            return "INVALID_PARAMETER"

        if start is not None or length is not None:
            granularity = self._locking_alignment(state)
            if granularity > 1:
                if start not in (None, 0):
                    lowest = state.device.geometry.lowest_aligned_lba
                    if (start - lowest) % granularity != 0:
                        return "INVALID_PARAMETER"
                if length not in (None, 0) and length % granularity != 0:
                    return "INVALID_PARAMETER"
        return None

    def _authority_status(self, invoking_uid: str, values: Dict[str, Any], state: OpalState) -> Optional[str]:
        if not invoking_uid.startswith(self.AUTHORITY_PREFIX):
            return None
        if self._has_invalid_boolean(values, {"5"}):
            return "INVALID_PARAMETER"
        if "5" in {self._canonical_column(key) for key in values} and not self._requires_admins(state):
            return "NOT_AUTHORIZED"
        return None

    def _cpin_status(self, invoking_uid: str, values: Dict[str, Any], state: OpalState) -> Optional[str]:
        if not invoking_uid.startswith(self.C_PIN_PREFIX):
            return None
        if not values:
            return None
        if self._requires_admins(state) or normalize_uid(state.session.authority_uid) == self.SID_AUTHORITY_UID:
            return None
        authority = normalize_uid(state.session.authority_uid)
        if authority and invoking_uid == "0000000B" + authority[8:]:
            return None
        return "NOT_AUTHORIZED"

    def _datastore_status(self, state: OpalState) -> Optional[str]:
        if not self._ace_satisfied(self.DATASTORE_SET_ACE_UID, state, "Admins"):
            return "NOT_AUTHORIZED"
        return None

    def _access_status(self, request: MethodInput, state: OpalState, invoking_uid: str, is_byte_table: bool, values: Dict[str, Any]) -> Optional[str]:
        if is_byte_table and invoking_uid == self.DATASTORE_UID:
            return self._datastore_status(state)
        if invoking_uid.startswith(self.ACE_PREFIX):
            if not self._requires_admins(state):
                return "NOT_AUTHORIZED"
            return None
        if invoking_uid.startswith((self.LOCKING_PREFIX, self.MBR_CONTROL_PREFIX)):
            if not self._requires_admins(state):
                return "NOT_AUTHORIZED"
            return None
        if invoking_uid.startswith(self.LOCKING_INFO_PREFIX):
            return self._locking_info_status(invoking_uid, values)
        status = self._authority_status(invoking_uid, values, state)
        if status:
            return status
        status = self._cpin_status(invoking_uid, values, state)
        if status:
            return status
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write:
            return "NOT_AUTHORIZED"

        is_byte_table = self._is_byte_table(request, invoking_uid)
        status = self._target_status(request, state, invoking_uid, is_byte_table)
        if status:
            return status
        status = self._values_status(request, is_byte_table)
        if status:
            return status

        values = self._extract_values(request)
        status = self._locking_info_status(invoking_uid, values)
        if status:
            return status
        status = self._locking_status(invoking_uid, values, state)
        if status:
            return status
        status = self._authority_status(invoking_uid, values, state)
        if status:
            return status
        status = self._access_status(request, state, invoking_uid, is_byte_table, values)
        if status:
            return status

        return "SUCCESS"

    def _extract_values(self, request: MethodInput) -> Dict[str, Any]:
        values = request.method.args.optional.get("Values")
        if values is None:
            values = request.method.args.required.get("Values")
        result = {}
        if isinstance(values, dict):
            if "RowValues" in values and isinstance(values.get("RowValues"), list):
                for item in values.get("RowValues"):
                    if isinstance(item, dict):
                        for k, v in item.items():
                            result[str(k).lower()] = v
                return result
            if "Bytes" in values:
                result["bytes"] = values.get("Bytes")
                return result
        if isinstance(values, list):
            for item in values:
                if isinstance(item, dict):
                    for k, v in item.items():
                        result[str(k).lower()] = v
        return result

    def _extract_where_uid(self, request: MethodInput) -> Optional[str]:
        where = request.method.args.optional.get("Where")
        if where is None:
            where = request.method.args.required.get("Where")
        if isinstance(where, str):
            return normalize_uid(where)
        return None

    def _range_id_from_uid(self, uid: str) -> Optional[int]:
        if not uid or len(uid) < 2:
            return None
        try:
            return int(uid[-2:], 16)
        except ValueError:
            return None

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
                errors.append("Set output is missing status_codes")
            else:
                warnings.append("Set output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Set status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if (status or "SUCCESS") != "SUCCESS":
            if return_values not in (None, [], {}):
                errors.append("Set failure return_values must be empty")
            return errors, warnings
        if return_values not in (None, [], {}):
            errors.append("Set return_values must be empty")
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if invoking_uid and not state.find_row_by_uid(invoking_uid):
            warnings.append("Set target row is not cached in state")
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return
        values = self._extract_values(request)

        if self._is_byte_table(request, invoking_uid):
            if "bytes" not in values:
                return
            table = state.get_or_create_table(invoking_uid)
            row = state.get_row_by_uid(table, invoking_uid) or {}
            row["bytes"] = values.get("bytes")
            state.set_row_by_uid(table, invoking_uid, row)
            return

        target_uid = self._extract_where_uid(request)
        if target_uid:
            table = state.get_or_create_table(invoking_uid)
            row = state.get_row_by_uid(table, target_uid) or {}
        else:
            found = state.find_row_by_uid(invoking_uid)
            if found:
                table, row = found
                target_uid = invoking_uid
            else:
                table = state.get_or_create_table(invoking_uid)
                row = state.get_row_by_uid(table, invoking_uid) or {}
                target_uid = invoking_uid
        if target_uid and target_uid.startswith("0000000B") and ("3" in values or "0x03" in values):
            # Updating a C_PIN PIN resets the credential's failed-attempt counter.
            values["6"] = 0
        for key, value in values.items():
            row[key] = value
        state.set_row_by_uid(table, target_uid, row)

        range_uid = target_uid or invoking_uid
        if not range_uid.startswith("00000802"):
            return
        lr_id = self._range_id_from_uid(range_uid)
        if lr_id is None:
            return

        lr = state.locking.ranges.get(lr_id) or LockingRangeState(lr_id=lr_id)
        if "3" in values or "0x03" in values:
            parsed = parse_int(values.get("3") or values.get("0x03"))
            if parsed is not None:
                lr.start_lba = parsed
        if "4" in values or "0x04" in values:
            parsed = parse_int(values.get("4") or values.get("0x04"))
            if parsed is not None:
                lr.length_lba = parsed
        if "5" in values or "0x05" in values:
            parsed = parse_int(values.get("5") or values.get("0x05"))
            if parsed is not None:
                lr.rle = parsed
        if "6" in values or "0x06" in values:
            parsed = parse_int(values.get("6") or values.get("0x06"))
            if parsed is not None:
                lr.wle = parsed
        if "7" in values or "0x07" in values:
            parsed = parse_int(values.get("7") or values.get("0x07"))
            if parsed is not None:
                lr.rl = parsed
        if "8" in values or "0x08" in values:
            parsed = parse_int(values.get("8") or values.get("0x08"))
            if parsed is not None:
                lr.wl = parsed
        if "a" in values or "0x0a" in values or "10" in values:
            # ActiveKey is a uidref. Store it canonically so later Read/Write
            # lookups match keys generated with either spaced or compact UIDs.
            active_key_uid = normalize_uid(values.get("a") or values.get("0x0a") or values.get("10"))
            if active_key_uid:
                lr.active_key_uid = active_key_uid

        state.locking.ranges[lr_id] = lr
