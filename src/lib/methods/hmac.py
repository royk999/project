from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int
from ..uids import AuthorityUID, TableUID


class HMACRule(MethodRule):
    name = "HMAC"
    """
    Logic:
    - Normalize the invoking UID and require a non-zero 16-byte hex UID.
      - If the UID is missing, malformed, or all zeroes, the expected status is INVALID_PARAMETER.
    - Accept only Input, Data, BufferIn, and Buffer arguments.
      - If any other argument name is present, the expected status is INVALID_PARAMETER.
    - Resolve and validate the input payload.
      - Prefer Input when supplied; otherwise combine top-level Data and BufferIn or Buffer.
      - If no input source exists, the expected status is INVALID_PARAMETER.
      - Scalar input is accepted directly.
      - Dictionary input must contain exactly one data source or one buffer source.
      - Buffer input must be a valid CellBlock with valid table UID, non-negative row and column bounds, ordered end bounds, DataStore or MBR column restrictions, and known table column limits.
      - Buffer input targeting DataStore requires SID authority or Admin authority; otherwise the expected status is NOT_AUTHORIZED.
    - Validate that the invoking object is a known hash/HMAC object.
      - Reject table UIDs ending in 00000000.
      - Accept rows in hash-prefix tables.
      - Accept rows in other tables only when the invoking name or type mentions hash.
      - Accept unknown hash-prefix rows only when the corresponding table does not already exist.
      - Accept an object already in state.streams.hmac when the invoking text mentions hash.
      - Otherwise the expected status is FAIL.
    - Validate the signer credential when the hash row has a Signer column.
      - The signer UID must be an HMAC credential UID.
      - Existing key state is sufficient.
      - Existing row state must belong to an HMAC table or have an HMAC UID prefix.
      - If row key material is explicitly present in column 3 or Key, it must be non-empty.
      - If no row or key exists, the credential is accepted only as a plausible preconfigured HMAC credential with no table present.
      - If the signer is absent from a concrete hash table row or is invalid, the expected status is FAIL.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is FAIL.
    - Require an open HMAC stream for this object UID.
      - If the UID is not in state.streams.hmac, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - Build expected output from status.
      - On failure, return_values must be empty.
      - On success, this rule checks the status and does not require a returned Result payload.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - On non-SUCCESS actual statuses, return_values must be empty.
    - This method does not currently mutate modeled HMAC bytes during apply.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    HASH_TABLE_PREFIXES = {"0000001D", "0000001E", "0000001F", "00000020"}
    HMAC_CREDENTIAL_PREFIXES = {"00000019", "0000001A", "0000001B", "0000001C"}
    DATASTORE_UID = TableUID.DATASTORE
    MBR_UID = TableUID.MBR
    SID_AUTHORITY_UID = AuthorityUID.SID

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "bytes"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _valid_uid(self, uid: Optional[str]) -> bool:
        return bool(
            uid
            and len(uid) == 16
            and uid != "0000000000000000"
            and all(ch in "0123456789ABCDEF" for ch in uid)
        )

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

    def _all_arg_names(self, request: MethodInput) -> set[str]:
        return {str(key).lower() for key in request.method.args.required} | {
            str(key).lower() for key in request.method.args.optional
        }

    def _input_payload(self, request: MethodInput) -> Any:
        value = self._arg(request, "Input")
        if value is not None:
            return value

        data = self._arg(request, "Data")
        buffer_in = self._arg(request, "BufferIn")
        buffer = self._arg(request, "Buffer")
        payload = {}
        if data is not None:
            payload["Data"] = data
        if buffer_in is not None:
            payload["BufferIn"] = buffer_in
        if buffer is not None:
            payload["BufferIn"] = buffer
        return payload or None

    def _cellblock_entries(self, value: Any) -> Optional[list[Dict[str, Any]]]:
        if isinstance(value, dict):
            return [value]
        if isinstance(value, list) and all(isinstance(entry, dict) for entry in value):
            return value
        return None

    def _cellblock_value(self, entries: list[Dict[str, Any]], *names: str) -> Any:
        wanted = {name.lower() for name in names}
        for entry in entries:
            for key, value in entry.items():
                if str(key).lower() in wanted:
                    return value
        return None

    def _has_cellblock_key(self, entries: list[Dict[str, Any]], *names: str) -> bool:
        wanted = {name.lower() for name in names}
        return any(str(key).lower() in wanted for entry in entries for key in entry)

    def _cellblock_valid(self, value: Any, state: OpalState) -> bool:
        entries = self._cellblock_entries(value)
        if entries is None:
            return False

        table_uid = normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))
        if table_uid is not None and not self._valid_uid(table_uid):
            return False

        start_row = parse_int(self._cellblock_value(entries, "startRow", "1", "0x01"))
        end_row = parse_int(self._cellblock_value(entries, "endRow", "2", "0x02"))
        start_column = parse_int(self._cellblock_value(entries, "startColumn", "3", "0x03"))
        end_column = parse_int(self._cellblock_value(entries, "endColumn", "4", "0x04"))

        if any(value is not None and value < 0 for value in (start_row, end_row, start_column, end_column)):
            return False
        if start_row is not None and end_row is not None and end_row < start_row:
            return False
        if start_column is not None and end_column is not None and end_column < start_column:
            return False

        if table_uid in {self.DATASTORE_UID, self.MBR_UID} and self._has_cellblock_key(
            entries,
            "startColumn",
            "endColumn",
            "3",
            "4",
            "0x03",
            "0x04",
        ):
            return False

        table = state.find_table_by_uid(table_uid) if table_uid else None
        if table is not None and table.meta.columns is not None:
            end = end_column if end_column is not None else start_column
            if end is not None and end >= table.meta.columns:
                return False

        return True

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

    def _row_has(self, row: Dict[str, Any] | None, *keys: str) -> bool:
        if not row:
            return False
        for key in keys:
            variants = {key, key.lower(), key.upper()}
            if key.startswith("0x"):
                raw = key[2:]
                variants.update({raw, raw.lower(), raw.upper()})
            else:
                variants.update({f"0x{key}", f"0x{key.lower()}"})
            if any(variant in row for variant in variants):
                return True
        return False

    def _uidref(self, value: Any) -> Optional[str]:
        if isinstance(value, dict):
            for key in ("uid", "UID", "0", "00", "0x00"):
                if key in value:
                    return self._uidref(value.get(key))
            return None
        if isinstance(value, list):
            for item in value:
                uid = self._uidref(item)
                if uid:
                    return uid
            return None
        return normalize_uid(value)

    def _clean_text(self, value: Any) -> str:
        return str(value or "").replace(" ", "").replace("_", "").replace("-", "").upper()

    def _invoker_mentions_hash(self, request: MethodInput) -> bool:
        text = f"{self._clean_text(request.invoking_id.name)} {self._clean_text(request.invoking_id.type)}"
        return "HSHA" in text or "HASH" in text

    def _hash_object_known(self, uid: str, request: MethodInput, state: OpalState) -> bool:
        if uid[8:] == "00000000":
            return False

        found = state.find_row_by_uid(uid)
        if found:
            table, _ = found
            table_uid = normalize_uid(table.uid)
            if table_uid and table_uid[:8] in self.HASH_TABLE_PREFIXES:
                return True
            return self._invoker_mentions_hash(request)

        table_uid = f"{uid[:8]}00000000"
        if uid[:8] in self.HASH_TABLE_PREFIXES:
            return state.find_table_by_uid(table_uid) is None

        return uid in state.streams.hmac and self._invoker_mentions_hash(request)

    def _known_hash_row(self, uid: str, request: MethodInput, state: OpalState) -> Optional[tuple[str, Dict[str, Any]]]:
        found = state.find_row_by_uid(uid)
        if not found:
            return None
        table, row = found
        table_uid = normalize_uid(table.uid)
        if table_uid and table_uid[:8] in self.HASH_TABLE_PREFIXES:
            return table_uid, row
        if self._invoker_mentions_hash(request):
            return table_uid or "", row
        return None

    def _has_secret_material(self, value: Any) -> bool:
        if value in (None, "", [], {}):
            return False
        if isinstance(value, str):
            return bool(value.strip())
        return True

    def _hmac_credential_known(self, uid: Optional[str], state: OpalState) -> bool:
        if not self._valid_uid(uid) or uid[:8] not in self.HMAC_CREDENTIAL_PREFIXES:
            return False

        key = state.find_key_by_uid(uid)
        found = state.find_row_by_uid(uid)
        if found:
            table, row = found
            table_uid = normalize_uid(table.uid)
            if table_uid and table_uid[:8] not in self.HMAC_CREDENTIAL_PREFIXES and uid[:8] not in self.HMAC_CREDENTIAL_PREFIXES:
                return False
            if key is not None:
                return True
            if self._row_has(row, "3", "03", "0x03", "Key"):
                return self._has_secret_material(self._row_get(row, "3", "03", "0x03", "Key"))
            return not (table_uid and table_uid[:8] in self.HMAC_CREDENTIAL_PREFIXES and table_uid[8:] == "00000000")

        if key is not None:
            return True

        table_uid = f"{uid[:8]}00000000"
        return state.find_table_by_uid(table_uid) is None

    def _hmac_credential_status(self, uid: str, request: MethodInput, state: OpalState) -> Optional[str]:
        known_hash = self._known_hash_row(uid, request, state)
        if not known_hash:
            return None

        table_uid, row = known_hash
        signer_present = self._row_has(row, "5", "05", "0x05", "Signer")
        if not signer_present:
            if table_uid and table_uid[:8] in self.HASH_TABLE_PREFIXES and table_uid[8:] == "00000000":
                return "FAIL"
            return None

        signer_uid = self._uidref(self._row_get(row, "5", "05", "0x05", "Signer"))
        if not self._hmac_credential_known(signer_uid, state):
            return "FAIL"
        return None

    def _authority_can_get_datastore(self, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid)
        return bool(
            authority
            and (
                authority == self.SID_AUTHORITY_UID
                or authority.startswith("000000090001")
            )
        )

    def _buffer_access_status(self, value: Any, state: OpalState) -> Optional[str]:
        entries = self._cellblock_entries(value)
        if entries is None:
            return "INVALID_PARAMETER"
        table_uid = normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))
        if table_uid == self.DATASTORE_UID and not self._authority_can_get_datastore(state):
            return "NOT_AUTHORIZED"
        return None

    def _input_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        if self._all_arg_names(request) - {"input", "data", "bufferin", "buffer"}:
            return "INVALID_PARAMETER"

        payload = self._input_payload(request)
        if payload is None:
            return "INVALID_PARAMETER"
        if not isinstance(payload, dict):
            return None

        normalized = {str(key).lower(): value for key, value in payload.items()}
        has_data = "data" in normalized
        has_buffer = "bufferin" in normalized or "buffer" in normalized
        if has_data == has_buffer:
            return "INVALID_PARAMETER"

        if has_buffer:
            buffer_value = normalized.get("bufferin", normalized.get("buffer"))
            if not self._cellblock_valid(buffer_value, state):
                return "INVALID_PARAMETER"
            return self._buffer_access_status(buffer_value, state)

        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(uid):
            return "INVALID_PARAMETER"
        input_status = self._input_status(request, state)
        if input_status:
            return input_status
        if not self._hash_object_known(uid, request, state):
            return "FAIL"
        credential_status = self._hmac_credential_status(uid, request, state)
        if credential_status:
            return credential_status
        if not self._has_active_session(state):
            return "FAIL"
        if uid not in state.streams.hmac:
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}
        return {"status_codes": "SUCCESS"}

    def _return_values_empty(self, return_values: Any) -> bool:
        if return_values in (None, [], {}):
            return True
        if isinstance(return_values, dict):
            if "Result" in return_values:
                return return_values.get("Result") in (None, "", [], {})
            required = return_values.get("required")
            optional = return_values.get("optional")
            return required in (None, [], {}) and optional in (None, [], {})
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
                errors.append("HMAC output is missing status_codes")
            else:
                warnings.append("HMAC output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"HMAC status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        if status != "SUCCESS" and not self._return_values_empty(normalized_output.get("return_values")):
            errors.append("HMAC failure return_values must be empty")
        return errors, warnings
