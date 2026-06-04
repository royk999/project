from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState, KeyState
from ..utils import normalize_uid, parse_int
from ..uids import AuthorityUID, MethodUID, SPUID


class GenKeyRule(MethodRule):
    name = "GenKey"
    """
    Logic:
    - Validate the method UID when it is supplied.
      - Normalize MethodUID and require it to be the GenKey method UID 0000000600000010.
      - If another method UID is supplied, the expected status is INVALID_PARAMETER.
    - Normalize the invoking UID and require it to be a valid credential UID.
      - If the UID cannot be normalized or is not a credential, the expected status is INVALID_PARAMETER.
    - Classify the credential kind from the invoking UID.
      - Treat K_AES names and the 00000805 or 00000806 prefixes as K_AES.
      - Treat C_PIN names and the 0000000B prefix as C_PIN.
      - Treat C_RSA, C_AES, C_EC, and C_HMAC names as their corresponding credential kinds.
      - If the credential kind is unknown, the expected status is INVALID_PARAMETER.
    - Accept only PublicExponent and PinLength arguments.
      - If another argument name is present, the expected status is INVALID_PARAMETER.
    - Validate PublicExponent when it is supplied.
      - PublicExponent is allowed only for C_RSA.
      - Parse it as an integer and require it to be greater than 1.
      - Require it to be odd.
      - If any of those checks fail, the expected status is INVALID_PARAMETER.
    - Validate PinLength when it is supplied.
      - PinLength is allowed only for C_PIN.
      - Parse it as an integer between 1 and 32 inclusive.
      - If parsing fails or the value is outside that range, the expected status is INVALID_PARAMETER.
    - Check that the target credential exists.
      - A credential exists when it is present in state.keys, present as a table row, or is a plausible preconfigured K_AES or C_PIN credential.
      - If it does not exist, the expected status is FAIL.
    - Require an active session.
      - If no session is active, the expected status is INVALID_PARAMETER.
    - Require write permission on the active session.
      - If the session is read-only, the expected status is NOT_AUTHORIZED.
    - Apply special K_AES authorization.
      - If the target is a K_AES credential and the session SP is known, require the session SP to be LockingSP.
      - If the session SP is not LockingSP, the expected status is NOT_AUTHORIZED.
    - Require SID or Admin authority.
      - If the active authority is not SID-like and does not start with the Admin authority UID prefix, the expected status is NOT_AUTHORIZED.
    - If every check above passes, the expected status is SUCCESS.
    - During validation, compare actual status against the expected status set.
      - If status is missing, emit an error or warning according to the rule configuration.
      - If status differs, emit a STATUS_MISMATCH.
      - GenKey never returns values, so return_values must be empty.
    - Apply state only after an actual SUCCESS when SUCCESS was also expected.
      - Find or create the KeyState for the target credential and remember the old version.
      - If the credential is K_AES, invalidate matching protected media.
        - Find a locking range for the key when one exists.
        - If the range length is greater than zero, mark the range active_key_uid as this key.
        - For media segments that overlap the range and either have no key or already use this key, stamp the segment with this key UID and the old key version.
      - Increment the key version, clear updated_at_step, and save it in state.keys.
      - If the credential is C_PIN, reset the TryLimit/attempt counter column 6 in its row to 0.
    """
    METHOD_UID = MethodUID.GEN_KEY
    LOCKING_SP_UID = SPUID.LOCKING
    SID_AUTHORITY_UID = AuthorityUID.SID
    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL"
    K_AES_PREFIXES = {"00000805", "00000806"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _status_matches(self, actual: Optional[str], expected: Optional[str]) -> bool:
        actual = actual or "SUCCESS"
        expected = expected or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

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
                session.sp_uid,
            )
        )

    def _clean_name(self, value: Any) -> str:
        return str(value or "").replace(" ", "").replace("_", "").replace("-", "").upper()

    def _credential_kind(self, request: MethodInput, uid: str) -> Optional[str]:
        name = self._clean_name(request.invoking_id.name)
        if name.startswith("K_AES_128") or uid.startswith("00000805"):
            return "K_AES"
        if name.startswith("K_AES_256") or uid.startswith("00000806"):
            return "K_AES"
        if name.startswith("C_PIN") or uid.startswith("0000000B"):
            return "C_PIN"
        if name.startswith("C_RSA"):
            return "C_RSA"
        if name.startswith("C_AES"):
            return "C_AES"
        if name.startswith("C_EC"):
            return "C_EC"
        if name.startswith("C_HMAC"):
            return "C_HMAC"
        return None

    def _plausible_preconfigured_object(self, uid: str, kind: Optional[str]) -> bool:
        if kind == "K_AES":
            return uid[:8] in self.K_AES_PREFIXES and uid[8:12] in {"0000", "0003"} and uid[12:] != "0000"
        if kind == "C_PIN":
            return uid.startswith("0000000B") and uid[8:] != "00000000"
        return False

    def _credential_exists(self, uid: str, kind: Optional[str], state: OpalState) -> bool:
        if state.find_key_by_uid(uid) is not None or state.find_row_by_uid(uid) is not None:
            return True
        return self._plausible_preconfigured_object(uid, kind)

    def _is_admin_authority(self, state: OpalState) -> bool:
        authority = normalize_uid(state.session.authority_uid)
        if not authority:
            return False
        return authority == self.SID_AUTHORITY_UID or authority.startswith("000000090001")

    def _bad_argument_status(self, request: MethodInput, kind: Optional[str]) -> Optional[str]:
        if self._all_arg_names(request) - {"publicexponent", "pinlength"}:
            return "INVALID_PARAMETER"

        public_exponent = self._arg(request, "PublicExponent")
        if public_exponent is not None:
            if kind != "C_RSA":
                return "INVALID_PARAMETER"
            parsed = parse_int(public_exponent)
            if parsed is None or parsed <= 1 or parsed % 2 == 0:
                return "INVALID_PARAMETER"

        pin_length = self._arg(request, "PinLength")
        if pin_length is not None:
            if kind != "C_PIN":
                return "INVALID_PARAMETER"
            parsed = parse_int(pin_length)
            if parsed is None or parsed <= 0 or parsed > 32:
                return "INVALID_PARAMETER"
        return None

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        method_uid = normalize_uid(request.method.uid)
        if method_uid and method_uid != self.METHOD_UID:
            return "INVALID_PARAMETER"

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"

        kind = self._credential_kind(request, invoking_uid)
        if kind is None:
            return "INVALID_PARAMETER"

        arg_status = self._bad_argument_status(request, kind)
        if arg_status:
            return arg_status

        if not self._credential_exists(invoking_uid, kind, state):
            return "FAIL"

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write:
            return "NOT_AUTHORIZED"

        session_sp = normalize_uid(state.session.sp_uid)
        if kind == "K_AES" and session_sp and session_sp != self.LOCKING_SP_UID:
            return "NOT_AUTHORIZED"

        if not self._is_admin_authority(state):
            return "NOT_AUTHORIZED"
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
                errors.append("GenKey output is missing status_codes")
            else:
                warnings.append("GenKey output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"GenKey status mismatch: expected {expected_status}, got {status}")
        return_values = normalized_output.get("return_values")
        if return_values not in (None, [], {}):
            errors.append("GenKey return_values must be empty")
        return errors, warnings

    def _k_aes_range_id(self, uid: str) -> Optional[int]:
        if len(uid) != 16 or uid[:8] not in self.K_AES_PREFIXES:
            return None
        if uid[8:12] == "0000":
            return 0
        if uid[8:12] != "0003":
            return None
        parsed = parse_int(uid[-4:])
        return parsed if parsed and parsed > 0 else None

    def _invalidate_media_for_k_aes(self, key_uid: str, old_version: int, state: OpalState) -> None:
        range_id = self._k_aes_range_id(key_uid)
        if range_id is None:
            return

        lr = state.locking.ranges.get(range_id)
        if lr is None or lr.length_lba <= 0:
            return

        lr.active_key_uid = key_uid
        range_end = lr.start_lba + lr.length_lba - 1
        for segment in state.media.segments:
            if segment.lba_end < lr.start_lba or segment.lba_start > range_end:
                continue
            if segment.key_uid not in (None, key_uid):
                continue
            segment.key_uid = key_uid
            segment.key_version = old_version

    def _reset_c_pin_tries(self, uid: str, state: OpalState) -> None:
        found = state.find_row_by_uid(uid)
        if not found:
            return
        table, row = found
        row["6"] = 0
        state.set_row_by_uid(table, uid, row)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or not self._status_matches("SUCCESS", self._expected_status(request, state)):
            return

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return
        key = state.find_key_by_uid(invoking_uid)
        if not key:
            key = KeyState(uid=invoking_uid, version=0)
        old_version = key.version
        self._invalidate_media_for_k_aes(invoking_uid, old_version, state)
        key.version += 1
        key.updated_at_step = None
        state.keys[invoking_uid] = key

        if self._credential_kind(request, invoking_uid) == "C_PIN":
            self._reset_c_pin_tries(invoking_uid, state)
