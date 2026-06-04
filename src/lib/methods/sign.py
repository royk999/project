from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from ..uids import ACE_DEFAULT_EXPRESSIONS as KNOWN_ACE_EXPRESSIONS, ACE_NAME_TO_UID, AuthorityUID, TableUID
from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int


class SignRule(MethodRule):
    name = "Sign"
    """
    Logic:
    - Normalize the invoking UID and require a non-zero 16-byte hex UID.
      - If the UID is missing, malformed, or all zeroes, the expected status is INVALID_PARAMETER.
    - Validate input and argument names.
      - Only Input, Data, Buffer, BufferIn, and BufferOut are accepted.
      - If another argument name is present, the expected status is INVALID_PARAMETER.
      - Prefer Input when supplied.
      - Otherwise combine top-level Data and Buffer or BufferIn into a TypeOr-style payload.
      - Missing input is allowed only for hash-accumulator signing; non-hash credentials require input later.
      - Scalar input is accepted directly.
      - Dictionary input must contain exactly one data source or one buffer source.
      - Buffer input must be a valid CellBlock.
        - Table must normalize to a valid UID when present.
        - Row and column bounds must parse as non-negative integers.
        - End bounds must not be smaller than start bounds.
        - DataStore and MBR reject column fields.
        - Known table metadata must allow the requested column.
      - Buffer input targeting DataStore requires SID authority or Admin authority; otherwise the expected status is NOT_AUTHORIZED.
      - Buffer input with a table UID also checks that table ACL for Get; failed ACL returns NOT_AUTHORIZED.
    - Validate BufferOut when it is supplied.
      - BufferOut must be a valid CellBlock with the same table, row, column, and metadata checks.
      - BufferOut targeting DataStore or MBR requires SID authority or Admin authority; otherwise the expected status is NOT_AUTHORIZED.
      - BufferOut with a table UID also checks that table ACL for Set; failed ACL returns NOT_AUTHORIZED.
    - Classify the invoking object kind.
      - RSA prefixes produce RSA.
      - EC prefixes produce EC.
      - Hash table prefixes produce HASH.
      - If the name or type mentions C_RSA, C_EC, or hash, that text can classify the object.
      - If the kind is not RSA, EC, or HASH, the expected status is FAIL|INVALID_PARAMETER.
    - Reject deleted invoking objects.
      - If history contains Delete or DeleteRow for the invoking UID, the expected status is FAIL.
    - For HASH signing, sign the accumulated hash object.
      - Require the hash object to exist by row, plausible hash prefix, or recognized hash row.
      - Read the Signer field from column 5 or Signer in the hash row.
      - If the hash row is missing or has no Signer field, the expected status is FAIL.
      - The signer UID must be valid and have an RSA or EC credential prefix.
      - If the signer was deleted or does not exist as state key, table row, or plausible preconfigured credential, the expected status is FAIL.
      - Require private key material for the signer.
        - Existing KeyState is sufficient.
        - For RSA rows, PrivateExponent column 6 must be non-empty when present; otherwise the row is treated as having material.
        - For EC rows, private scalar columns 8, 9, a, b, or alpha must be non-empty when present; otherwise the row is treated as having material.
        - Table descriptor rows ending in 00000000 are not private keys.
      - Check the signer ACL for Sign; if the ACL row exists but is not satisfied, the expected status is NOT_AUTHORIZED.
    - For RSA or EC direct signing, sign the supplied input.
      - If input is missing, the expected status is INVALID_PARAMETER.
      - The credential must exist as state key, table row, or plausible preconfigured credential.
      - If its table exists but the row is absent, the expected status is FAIL.
      - Private key material must be present using the RSA or EC checks above.
      - Check the target credential ACL for Sign using the request method UID when present; failed ACL returns NOT_AUTHORIZED.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - Build expected output from success mode.
      - On failure, return_values must be empty.
      - On success with BufferOut, expect an empty Result because output is written to the buffer target.
      - On success when signing a hash accumulator without input, expect an empty Result.
      - On direct success without BufferOut, expect a non-empty Result byte payload.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - On non-SUCCESS actual statuses, return_values must be empty.
      - On BufferOut or hash-accumulator success, return_values must be empty or contain an empty Result.
      - On direct success, Result must be present and non-empty.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    DATASTORE_UID = TableUID.DATASTORE
    MBR_UID = TableUID.MBR
    ANYBODY_AUTHORITY_UID = AuthorityUID.ANYBODY
    SID_AUTHORITY_UID = AuthorityUID.SID
    ACCESS_CONTROL_TABLE_UIDS = {TableUID.ACCESS_CONTROL, TableUID.LOCAL_ACCESS_CONTROL}
    RSA_PREFIXES = {"0000000C", "0000000D"}
    EC_PREFIXES = {
        "00000010",
        "00000011",
        "00000012",
        "00000013",
        "00000014",
        "00000015",
        "00000016",
        "00000017",
        "00000018",
    }
    ASYMMETRIC_CREDENTIAL_PREFIXES = RSA_PREFIXES | EC_PREFIXES
    HASH_TABLE_PREFIXES = {"0000001D", "0000001E", "0000001F", "00000020"}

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

    def _arg_present(self, request: MethodInput, name: str) -> bool:
        wanted = name.lower()
        return any(str(key).lower() == wanted for key in request.method.args.required) or any(
            str(key).lower() == wanted for key in request.method.args.optional
        )

    def _all_arg_names(self, request: MethodInput) -> set[str]:
        return {str(key).lower() for key in request.method.args.required} | {
            str(key).lower() for key in request.method.args.optional
        }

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

    def _name_key(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        return text.replace(" ", "").replace("_", "").replace("-", "").upper()

    def _uidref(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        uid = normalize_uid(text)
        return uid if self._valid_uid(uid) else None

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

    def _row_has(self, row: Optional[Dict[str, Any]], *keys: str) -> bool:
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

    def _has_secret_material(self, value: Any) -> bool:
        if value in (None, "", [], {}):
            return False
        if isinstance(value, str):
            return bool(value.strip())
        return True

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
            payload["Buffer"] = buffer_in
        if buffer is not None:
            payload["Buffer"] = buffer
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

    def _input_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        if self._all_arg_names(request) - {"input", "data", "buffer", "bufferin", "bufferout"}:
            return "INVALID_PARAMETER"

        payload = self._input_payload(request)
        if payload is None:
            return None
        if not isinstance(payload, dict):
            return None

        normalized = {str(key).lower(): value for key, value in payload.items()}
        has_data = "data" in normalized
        has_buffer = "buffer" in normalized or "bufferin" in normalized
        if has_data == has_buffer:
            return "INVALID_PARAMETER"

        if has_buffer:
            buffer_value = normalized.get("buffer", normalized.get("bufferin"))
            if not self._cellblock_valid(buffer_value, state):
                return "INVALID_PARAMETER"
            return self._buffer_access_status(buffer_value, "Get", state)

        return None

    def _buffer_out_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        buffer_out = self._arg(request, "BufferOut")
        if buffer_out is None:
            return None
        if not self._cellblock_valid(buffer_out, state):
            return "INVALID_PARAMETER"
        return self._buffer_access_status(buffer_out, "Set", state)

    def _is_admin_authority(self, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid)
        return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))

    def _buffer_access_status(self, value: Any, method_name: str, state: OpalState) -> Optional[str]:
        entries = self._cellblock_entries(value)
        if entries is None:
            return "INVALID_PARAMETER"
        table_uid = normalize_uid(self._cellblock_value(entries, "Table", "0", "0x00"))
        if method_name == "Get" and table_uid == self.DATASTORE_UID and not self._is_admin_authority(state):
            return "NOT_AUTHORIZED"
        if method_name == "Set" and table_uid in {self.DATASTORE_UID, self.MBR_UID} and not self._is_admin_authority(state):
            return "NOT_AUTHORIZED"
        if table_uid:
            return self._access_control_status(table_uid, method_name, state)
        return None

    def _credential_kind(self, uid: str, request: MethodInput) -> Optional[str]:
        if uid[:8] in self.RSA_PREFIXES:
            return "RSA"
        if uid[:8] in self.EC_PREFIXES:
            return "EC"
        if uid[:8] in self.HASH_TABLE_PREFIXES:
            return "HASH"

        text = f"{self._name_key(request.invoking_id.name) or ''} {self._name_key(request.invoking_id.type) or ''}"
        if "CRSA" in text or "C_RSA" in text:
            return "RSA"
        if "CEC" in text or "C_EC" in text:
            return "EC"
        if "HSHA" in text or "H_SHA" in text or "HASH" in text:
            return "HASH"
        return None

    def _is_deleted(self, uid: str, state: OpalState) -> bool:
        for item in reversed(state.history):
            if item.get("method") in {"Delete", "DeleteRow"} and normalize_uid(item.get("deleted")) == uid:
                return True
        return False

    def _plausible_preconfigured_credential(self, uid: str) -> bool:
        return uid[:8] in self.ASYMMETRIC_CREDENTIAL_PREFIXES and uid[8:] != "00000000" and uid[8:12] in {"0000", "0001"}

    def _credential_exists(self, uid: str, state: OpalState) -> bool:
        if state.find_key_by_uid(uid) is not None or state.find_row_by_uid(uid) is not None:
            return True

        table_uid = f"{uid[:8]}00000000"
        if state.find_table_by_uid(table_uid) is not None:
            return False

        return self._plausible_preconfigured_credential(uid)

    def _private_key_present(self, uid: str, state: OpalState) -> bool:
        if state.find_key_by_uid(uid) is not None:
            return True

        found = state.find_row_by_uid(uid)
        if not found:
            return self._plausible_preconfigured_credential(uid)

        table, row = found
        table_uid = normalize_uid(table.uid)
        if table_uid and table_uid[:8] not in self.ASYMMETRIC_CREDENTIAL_PREFIXES and uid[:8] not in self.ASYMMETRIC_CREDENTIAL_PREFIXES:
            return False
        if uid[8:] == "00000000":
            return False

        if uid[:8] in self.RSA_PREFIXES:
            if self._row_has(row, "6", "06", "0x06", "Pr_Exp", "PrExp", "PrivateExponent"):
                return self._has_secret_material(self._row_get(row, "6", "06", "0x06", "Pr_Exp", "PrExp", "PrivateExponent"))
            return True

        if uid[:8] in self.EC_PREFIXES:
            if self._row_has(row, "8", "08", "0x08", "9", "09", "0x09", "a", "0a", "0x0a", "b", "0b", "0x0b", "alpha"):
                return self._has_secret_material(
                    self._row_get(row, "8", "08", "0x08", "9", "09", "0x09", "a", "0a", "0x0a", "b", "0b", "0x0b", "alpha")
                )
            return True

        return False

    def _hash_row(self, uid: str, request: MethodInput, state: OpalState) -> Optional[Dict[str, Any]]:
        found = state.find_row_by_uid(uid)
        if not found:
            return None
        table, row = found
        table_uid = normalize_uid(table.uid)
        if table_uid and table_uid[:8] in self.HASH_TABLE_PREFIXES:
            return row
        if self._credential_kind(uid, request) == "HASH":
            return row
        return None

    def _hash_object_exists(self, uid: str, request: MethodInput, state: OpalState) -> bool:
        if uid[8:] == "00000000":
            return False
        if self._hash_row(uid, request, state) is not None:
            return True
        table_uid = f"{uid[:8]}00000000"
        if uid[:8] in self.HASH_TABLE_PREFIXES:
            return state.find_table_by_uid(table_uid) is None
        return False

    def _signer_status(self, uid: str, request: MethodInput, state: OpalState) -> Optional[str]:
        row = self._hash_row(uid, request, state)
        if row is None:
            return "FAIL"
        if not self._row_has(row, "5", "05", "0x05", "Signer"):
            return "FAIL"

        signer_uid = self._uidref(self._row_get(row, "5", "05", "0x05", "Signer"))
        if not self._valid_uid(signer_uid) or signer_uid[:8] not in self.ASYMMETRIC_CREDENTIAL_PREFIXES:
            return "FAIL"
        if self._is_deleted(signer_uid, state) or not self._credential_exists(signer_uid, state):
            return "FAIL"
        if not self._private_key_present(signer_uid, state):
            return "FAIL"
        return self._access_control_status(signer_uid, self.name, state)

    def _method_ref_matches(self, value: Any, method_name: str, request_method_uid: Optional[str] = None) -> bool:
        requested_uid = normalize_uid(request_method_uid)
        uid = self._uidref(value)
        if uid and requested_uid:
            return uid == requested_uid
        key = self._name_key(value)
        return key == self._name_key(method_name)

    def _matching_invoking_uid(self, value: Any, uid: str) -> bool:
        ref = self._uidref(value)
        if ref:
            return ref == uid
        return self._name_key(value) == self._name_key(uid)

    def _acl_entries(self, value: Any) -> list[str]:
        entries: list[str] = []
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
        ace = self._ace_ref(text)
        if ace:
            return [ace]
        if "," in text:
            for part in text.split(","):
                entries.extend(self._acl_entries(part))
            return entries
        key = self._name_key(text)
        if key:
            return [key]
        return entries

    def _ace_ref(self, value: Any) -> Optional[str]:
        uid = self._uidref(value)
        if uid:
            return uid
        key = self._name_key(value)
        if not key:
            return None
        return ACE_NAME_TO_UID.get(key)

    def _authority_matches(self, token: Any, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid) if state.session.authenticated else None
        normalized = self._uidref(token)
        if normalized:
            if normalized == self.ANYBODY_AUTHORITY_UID:
                return True
            if authority and normalized == authority:
                return True
            if normalized.endswith("0000") and authority:
                return authority.startswith(normalized[:-4])
            return False

        key = self._name_key(token)
        if key and key.startswith("ACE"):
            if "ANYBODY" in key:
                return True
            if "SID" in key:
                return authority == self.SID_AUTHORITY_UID
            if "ADMIN" in key:
                return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
            if "USER" in key:
                return bool(authority and authority.startswith("000000090003"))
        if key == "ANYBODY":
            return True
        if key == "SID":
            return authority == self.SID_AUTHORITY_UID
        if key in {"ADMIN", "ADMINS"}:
            return bool(authority and (authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")))
        if key and key.startswith("USER"):
            return bool(authority and authority.startswith("000000090003"))
        return False

    def _evaluate_boolean_expression(self, expr: Any, state: OpalState) -> bool:
        if expr in (None, ""):
            return False
        if isinstance(expr, dict):
            return any(self._evaluate_boolean_expression(value, state) for value in expr.values())
        if isinstance(expr, list):
            stack: list[bool] = []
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
        found = state.find_row_by_uid(ace_uid)
        row = found[1] if found else None
        expr = self._row_get(row, "3", "03", "0x03", "BooleanExpr") if row else None
        if expr is None:
            expr = KNOWN_ACE_EXPRESSIONS.get(ace_uid)
        return self._evaluate_boolean_expression(expr, state)

    def _acl_satisfied(self, acl_value: Any, state: OpalState) -> bool:
        entries = self._acl_entries(acl_value)
        if not entries:
            return False
        return any(self._authority_matches(entry, state) or self._ace_authenticated(entry, state) for entry in entries)

    def _access_control_status(
        self,
        uid: str,
        method_name: str,
        state: OpalState,
        request_method_uid: Optional[str] = None,
    ) -> Optional[str]:
        for table in state.tables.values():
            table_uid = normalize_uid(table.uid)
            for row in table.rows.values():
                if not isinstance(row, dict):
                    continue
                row_invoking = self._row_get(row, "1", "01", "0x01", "InvokingID")
                row_method = self._row_get(row, "2", "02", "0x02", "MethodID")
                if row_invoking is None or row_method is None:
                    continue
                if table_uid not in self.ACCESS_CONTROL_TABLE_UIDS and not (
                    self._matching_invoking_uid(row_invoking, uid)
                    and self._method_ref_matches(row_method, method_name, request_method_uid)
                ):
                    continue
                if not self._matching_invoking_uid(row_invoking, uid):
                    continue
                if not self._method_ref_matches(row_method, method_name, request_method_uid):
                    continue
                if not self._acl_satisfied(self._row_get(row, "4", "04", "0x04", "ACL"), state):
                    return "NOT_AUTHORIZED"
                return None
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"

        input_status = self._input_status(request, state)
        if input_status:
            return input_status

        buffer_status = self._buffer_out_status(request, state)
        if buffer_status:
            return buffer_status

        kind = self._credential_kind(invoking_uid, request)
        if kind not in {"RSA", "EC", "HASH"}:
            return "FAIL|INVALID_PARAMETER"
        if self._is_deleted(invoking_uid, state):
            return "FAIL"

        if kind == "HASH":
            if not self._hash_object_exists(invoking_uid, request, state):
                return "FAIL"
            signer_status = self._signer_status(invoking_uid, request, state)
            if signer_status:
                return signer_status
        else:
            if self._input_payload(request) is None:
                return "INVALID_PARAMETER"
            if not self._credential_exists(invoking_uid, state):
                return "FAIL"
            if not self._private_key_present(invoking_uid, state):
                return "FAIL"
            ac_status = self._access_control_status(invoking_uid, self.name, state, normalize_uid(request.method.uid))
            if ac_status:
                return ac_status

        if not self._has_active_session(state):
            return "FAIL"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        status = self._expected_status(request, state)
        if status != "SUCCESS":
            return {"return_values": [], "status_codes": status}
        if self._arg(request, "BufferOut") is not None or self._signs_hash_accumulator(request):
            return {"return_values": {"Result": {}}, "status_codes": "SUCCESS"}
        return {"return_values": {"Result": "bytes"}, "status_codes": "SUCCESS"}

    def _signs_hash_accumulator(self, request: MethodInput) -> bool:
        uid = normalize_uid(request.invoking_id.uid)
        return bool(uid and self._credential_kind(uid, request) == "HASH" and self._input_payload(request) is None)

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

    def _has_result(self, return_values: Any) -> bool:
        if isinstance(return_values, dict):
            if "Result" in return_values:
                return return_values.get("Result") not in (None, "", [], {})
            return bool(return_values)
        if isinstance(return_values, list):
            return bool(return_values)
        return return_values not in (None, "", [], {})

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
                errors.append("Sign output is missing status_codes")
            else:
                warnings.append("Sign output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Sign status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("Sign failure return_values must be empty")
            return errors, warnings

        if self._arg_present(request, "BufferOut") or self._signs_hash_accumulator(request):
            if not self._return_values_empty(return_values):
                errors.append("Sign with BufferOut or hash accumulator input must return an empty Result")
        elif not self._has_result(return_values):
            errors.append("Sign success output is missing Result")

        return errors, warnings
