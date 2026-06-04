from __future__ import annotations

from typing import Any, Dict, Optional, Set, Tuple

from .get_package import GetPackageRule
from ..models import MethodInput
from ..state import KeyState, OpalState
from ..utils import normalize_uid, parse_int


class SetPackageRule(GetPackageRule):
    name = "SetPackage"
    """
    Logic:
    - Accept only Value, WrappingKey, and SigningKey arguments.
      - Value is required.
      - If another argument name is present or Value is missing, the expected status is INVALID_PARAMETER.
    - Validate Value as a package payload.
      - If Value is None, an empty string, empty bytes, or an empty bytearray, the expected status is INVALID_PARAMETER.
      - If Value is opaque bytes or string data, check only the package integrity markers.
      - If Value is a dictionary with scalar Result, Package, or Value content, check only the package integrity markers.
      - Otherwise require key material in component 0 or key.
        - If no key material exists, the expected status is FAIL.
        - If key material exists, continue to package integrity checks.
      - For package integrity checks:
        - If a validity field such as valid or verified is present and parses to false, the expected status is FAIL.
        - If a MAC or signature field is present, require it to be non-empty and require SigningKey to be supplied; otherwise the expected status is FAIL.
        - If encrypted, wrapped, or keyencrypted is true, require WrappingKey to be supplied; otherwise the expected status is FAIL.
    - Normalize the invoking UID and require it to be a supported credential.
      - Supported prefixes are C_PIN, C_RSA, C_AES, C_EC, and C_HMAC.
      - If the UID is invalid or has another prefix, the expected status is FAIL.
      - If the target credential is marked deleted, the expected status is FAIL.
      - If the credential is not present in state and is not a plausible preconfigured credential, the expected status is FAIL.
    - Validate WrappingKey when it is supplied.
      - Resolve the reference to a normalized UID.
      - Require it to be an existing, non-deleted credential and usable for key operations.
      - Invalid references produce INVALID_PARAMETER.
      - Missing, deleted, or unsuitable credentials produce FAIL.
    - Validate SigningKey when it is supplied using the same credential reference rules.
      - SigningKey must resolve, exist, be non-deleted, and be usable for key operations.
    - Require an active session.
      - If no session is active, the expected status is INVALID_PARAMETER.
    - Require a writable and authenticated session.
      - If the active session is read-only, the expected status is NOT_AUTHORIZED.
      - If the active session is not authenticated, the expected status is NOT_AUTHORIZED.
    - Check access control for the target credential.
      - Evaluate the target credential ACL for SetPackage, using the method UID from the request when present.
      - If the ACL is unsatisfied, the expected status is NOT_AUTHORIZED.
    - Check access control for optional helper keys.
      - If WrappingKey is supplied, evaluate that key ACL for Decrypt.
      - If SigningKey is supplied, evaluate that key ACL for Verify.
      - If either helper-key ACL is unsatisfied, the expected status is NOT_AUTHORIZED.
    - If every check above passes, the expected status is SUCCESS.
    - During validation, compare actual status against the expected status set.
      - If status is missing, emit an error or warning according to the rule configuration.
      - If status differs, emit a STATUS_MISMATCH.
      - SetPackage never returns values, so return_values must be empty.
    - Apply state only after an actual SUCCESS when SUCCESS was also expected.
      - Extract key material from package component 0 or key.
      - Find or create the KeyState for the target credential.
      - Increment the key version, store non-empty key material, clear updated_at_step, and save it in state.keys.
      - Mirror the key material into the credential table row when applicable.
        - C_PIN credentials store the material in column 3 and reset column 6 to 0.
        - AES and HMAC-style credentials store the material in column 4.
        - If the target table is missing, create the table before saving the row.
    """

    FAILURE_STATUSES = "NOT_AUTHORIZED|INVALID_PARAMETER|FAIL|SP_BUSY|SP_FAILED|SP_DISABLED|SP_FROZEN"
    ALLOWED_ARGS = {"value", "wrappingkey", "signingkey"}
    REQUIRED_ARGS = {"value"}
    KEY_COMPONENTS = {"0", "key"}
    MAC_COMPONENTS = {"4", "mac", "signedhash", "signature"}
    VALIDITY_COMPONENTS = {"valid", "verified", "macvalid", "signaturevalid", "signedhashvalid"}
    ENCRYPTED_COMPONENTS = {"encrypted", "wrapped", "keyencrypted"}

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": [], "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _argument_status(self, request: MethodInput) -> Optional[str]:
        arg_names = self._all_arg_names(request)
        if arg_names - self.ALLOWED_ARGS:
            return "INVALID_PARAMETER"
        if not self.REQUIRED_ARGS <= arg_names:
            return "INVALID_PARAMETER"
        return None

    def _canonical_component(self, value: Any) -> Optional[str]:
        text = self._clean_text(value)
        if text is None:
            return None
        parsed = parse_int(text)
        if parsed is not None:
            return str(parsed)
        return text.replace(" ", "").replace("_", "").replace("-", "").lower()

    def _component_matches(self, value: Any, names: Set[str]) -> bool:
        component = self._canonical_component(value)
        return bool(component and component in names)

    def _find_package_component(self, value: Any, names: Set[str]) -> Tuple[bool, Any]:
        if isinstance(value, dict):
            name = value.get("Name", value.get("name"))
            if name is not None and self._component_matches(name, names):
                for key in ("Value", "value", "Bytes", "bytes", "Data", "data"):
                    if key in value:
                        return True, value.get(key)

            for key, item in value.items():
                if self._component_matches(key, names):
                    return True, item

            for key in ("Result", "result", "Package", "package", "Value", "value"):
                if key in value:
                    found, item = self._find_package_component(value.get(key), names)
                    if found:
                        return True, item

            for item in value.values():
                found, component = self._find_package_component(item, names)
                if found:
                    return True, component
            return False, None

        if isinstance(value, list):
            for item in value:
                found, component = self._find_package_component(item, names)
                if found:
                    return True, component
        return False, None

    def _is_opaque_package(self, value: Any) -> bool:
        if isinstance(value, (bytes, bytearray)):
            return bool(value)
        if isinstance(value, str):
            return bool(value.strip())
        if isinstance(value, dict):
            for key in ("Result", "result", "Package", "package", "Value", "value"):
                if key in value and not isinstance(value.get(key), (dict, list)):
                    return self._is_opaque_package(value.get(key))
        return False

    def _boolean_value(self, value: Any) -> Optional[bool]:
        if isinstance(value, bool):
            return value
        parsed = parse_int(value)
        if parsed is not None:
            if parsed in (0, 1):
                return bool(parsed)
            return None
        text = str(value or "").strip().replace("_", "").replace("-", "").lower()
        if text in {"true", "t", "yes", "valid", "verified", "pass", "passed"}:
            return True
        if text in {"false", "f", "no", "invalid", "unverified", "fail", "failed"}:
            return False
        return None

    def _package_integrity_status(self, request: MethodInput, value: Any) -> Optional[str]:
        signing_key_supplied = self._arg(request, "SigningKey") not in (None, "", [], {})
        wrapping_key_supplied = self._arg(request, "WrappingKey") not in (None, "", [], {})

        found_valid, valid = self._find_package_component(value, self.VALIDITY_COMPONENTS)
        if found_valid and self._boolean_value(valid) is False:
            return "FAIL"

        found_mac, mac = self._find_package_component(value, self.MAC_COMPONENTS)
        if found_mac:
            if mac in (None, "", [], {}):
                return "FAIL"
            if not signing_key_supplied:
                return "FAIL"
        found_encrypted, encrypted = self._find_package_component(value, self.ENCRYPTED_COMPONENTS)
        if found_encrypted and self._boolean_value(encrypted) is True and not wrapping_key_supplied:
            return "FAIL"

        return None

    def _value_status(self, request: MethodInput) -> Optional[str]:
        value = self._arg(request, "Value")
        if value in (None, "", [], {}):
            return "INVALID_PARAMETER"
        if self._is_opaque_package(value):
            return self._package_integrity_status(request, value)

        found_key, key_material = self._find_package_component(value, self.KEY_COMPONENTS)
        if not found_key or key_material in (None, "", [], {}):
            return "INVALID_PARAMETER"
        return self._package_integrity_status(request, value)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        arg_status = self._argument_status(request)
        if arg_status:
            return arg_status

        value_status = self._value_status(request)
        if value_status:
            return value_status

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"
        if not self._credential_prefix(invoking_uid):
            return "FAIL"
        if self._is_deleted(invoking_uid, state):
            return "FAIL"
        if not self._credential_exists(invoking_uid, state):
            return "FAIL"

        wrapping_status = self._reference_credential_status(
            self._arg(request, "WrappingKey"),
            state,
            require_key_operation=True,
        )
        if wrapping_status:
            return wrapping_status

        signing_status = self._reference_credential_status(
            self._arg(request, "SigningKey"),
            state,
            require_key_operation=True,
        )
        if signing_status:
            return signing_status

        if not self._has_active_session(state):
            return "INVALID_PARAMETER"
        if not state.session.write or not state.session.authenticated:
            return "NOT_AUTHORIZED"

        ac_status = self._access_control_status(
            invoking_uid,
            self.name,
            state,
            normalize_uid(request.method.uid),
        )
        if ac_status:
            return ac_status

        wrapping_key = self._uidref(self._arg(request, "WrappingKey"))
        if wrapping_key:
            ac_status = self._access_control_status(wrapping_key, "Decrypt", state)
            if ac_status:
                return ac_status

        signing_key = self._uidref(self._arg(request, "SigningKey"))
        if signing_key:
            ac_status = self._access_control_status(signing_key, "Verify", state)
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
                errors.append("SetPackage output is missing status_codes")
            else:
                warnings.append("SetPackage output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"SetPackage status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if not self._return_values_empty(return_values):
            errors.append("SetPackage return_values must be empty")
        return errors, warnings

    def _package_key_material(self, request: MethodInput) -> Any:
        value = self._arg(request, "Value")
        found, key_material = self._find_package_component(value, self.KEY_COMPONENTS)
        return key_material if found else None

    def _set_row_key_material(self, uid: str, key_material: Any, state: OpalState) -> None:
        if uid.startswith("0000000B"):
            key_column = "3"
        elif uid.startswith(("0000000E", "0000000F", "00000019", "0000001A", "0000001B", "0000001C")):
            key_column = "4"
        else:
            return

        found = state.find_row_by_uid(uid)
        if found:
            table, row = found
        else:
            table = state.get_or_create_table(f"{uid[:8]}00000000")
            row = state.get_row_by_uid(table, uid) or {}

        if key_material not in (None, "", [], {}):
            row[key_column] = key_material
        if uid.startswith("0000000B"):
            row["6"] = 0

        state.set_row_by_uid(table, uid, row)

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        status = normalized_output.get("status_codes") or "SUCCESS"
        if status != "SUCCESS" or self._expected_status(request, state) != "SUCCESS":
            return

        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not invoking_uid:
            return

        key_material = self._package_key_material(request)
        key = state.find_key_by_uid(invoking_uid)
        if not key:
            key = KeyState(uid=invoking_uid, version=0)
        key.version += 1
        if key_material not in (None, "", [], {}):
            key.material = str(key_material)
        key.updated_at_step = None
        state.keys[invoking_uid] = key

        self._set_row_key_material(invoking_uid, key_material, state)
