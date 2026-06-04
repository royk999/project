from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .sign import SignRule
from ..models import MethodInput
from ..state import OpalState
from ..utils import normalize_uid, parse_int


class VerifyRule(SignRule):
    name = "Verify"
    """
    Logic:
    - Reuse the Sign rule helpers for UID normalization, CellBlock validation, table access checks, credential classification, credential existence, deletion checks, and ACL evaluation.
    - Validate allowed argument names.
      - Only Input, DataInput, InputData, Data, Buffer, BufferIn, Proof, and ProofBuffer are accepted.
      - If another argument name is present, the expected status is INVALID_PARAMETER.
    - Resolve the input payload.
      - Prefer Input, then DataInput, then InputData.
      - If top-level Data is supplied together with Proof or ProofBuffer, treat Data as the input payload.
      - If top-level Data is a dictionary containing Data, Buffer, BufferIn, or DataInput, treat that dictionary as the input payload.
      - Otherwise build input from BufferIn or Buffer when present.
    - Resolve the proof payload.
      - If top-level Data is a dictionary containing Proof or ProofBuffer, use that dictionary as the proof payload.
      - Otherwise combine top-level Proof and ProofBuffer into the proof payload.
      - If Data is present and does not contain input fields, use Data as proof payload.
    - Validate input and proof TypeOr payloads.
      - Missing payload is accepted at this stage, because direct RSA or EC verification checks required input and proof later.
      - Scalar payloads are accepted directly.
      - Dictionary payloads may contain only the expected data keys or the expected buffer keys.
      - A dictionary must contain exactly one category: data-like or buffer-like.
      - Buffer payloads must pass CellBlock validation.
      - Buffer payloads targeting DataStore require SID authority or Admin authority; otherwise the expected status is NOT_AUTHORIZED.
      - Buffer payloads with table UIDs also check table ACL for Get.
    - Classify the invoking object as RSA, EC, or HASH.
      - If classification fails, the expected status is FAIL|INVALID_PARAMETER.
      - If the invoking object was deleted, the expected status is FAIL.
    - For HASH verification, verify against the accumulated hash object.
      - Require the hash object to exist.
      - Check the hash object ACL for Verify using the request method UID when present.
      - Read the hash row Signer field from column 5 or Signer.
      - The signer UID must be valid and have an RSA or EC credential prefix.
      - The signer must not be deleted and must exist as state key, row, or plausible preconfigured credential.
      - Check the signer ACL for Verify; failed ACL returns NOT_AUTHORIZED.
    - For RSA or EC direct verification, require explicit input and proof payloads.
      - If input or proof is missing, the expected status is INVALID_PARAMETER.
      - The credential must exist as state key, table row, or plausible preconfigured credential.
      - If its table exists but the row is absent, the expected status is FAIL.
      - Check the target credential ACL for Verify using the request method UID when present; failed ACL returns NOT_AUTHORIZED.
    - Require an active session.
      - If no host/session identifier is present in state.session, the expected status is FAIL.
    - If every check above passes, the expected status is SUCCESS.
    - Build expected output from status.
      - On failure, return_values must be empty.
      - On success, return_values.Result must contain a boolean verification result.
    - During validation, compare actual status against the expected status set.
      - Missing status_codes becomes an error when SUCCESS is not an expected match, otherwise a warning.
      - A different status produces a status mismatch error.
      - On non-SUCCESS actual statuses, return_values must be empty.
      - On SUCCESS, Result is accepted only when it can be parsed as boolean, integer 0 or 1, true/t/yes, or false/f/no.
    """

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"return_values": {"Result": "boolean"}, "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}"}

    def _arg_names_allowed(self, request: MethodInput) -> bool:
        allowed = {
            "input",
            "datainput",
            "inputdata",
            "data",
            "buffer",
            "bufferin",
            "proof",
            "proofbuffer",
        }
        return not (self._all_arg_names(request) - allowed)

    def _dict_has_any(self, value: Any, names: set[str]) -> bool:
        if not isinstance(value, dict):
            return False
        wanted = {name.lower() for name in names}
        return any(str(key).lower() in wanted for key in value)

    def _input_payload(self, request: MethodInput) -> Any:
        value = self._arg(request, "Input")
        if value is not None:
            return value

        value = self._arg(request, "DataInput")
        if value is not None:
            return value

        value = self._arg(request, "InputData")
        if value is not None:
            return value

        data = self._arg(request, "Data")
        proof = self._arg(request, "Proof")
        proof_buffer = self._arg(request, "ProofBuffer")
        if data is not None and (proof is not None or proof_buffer is not None):
            return data
        if self._dict_has_any(data, {"Data", "Buffer", "BufferIn", "DataInput"}):
            return data

        buffer_in = self._arg(request, "BufferIn")
        buffer = self._arg(request, "Buffer")
        payload = {}
        if buffer_in is not None:
            payload["Buffer"] = buffer_in
        if buffer is not None:
            payload["Buffer"] = buffer
        return payload or None

    def _proof_payload(self, request: MethodInput) -> Any:
        data = self._arg(request, "Data")
        if self._dict_has_any(data, {"Proof", "ProofBuffer"}):
            return data

        proof = self._arg(request, "Proof")
        proof_buffer = self._arg(request, "ProofBuffer")
        payload = {}
        if proof is not None:
            payload["Proof"] = proof
        if proof_buffer is not None:
            payload["ProofBuffer"] = proof_buffer
        if payload:
            return payload

        if data is not None and not self._dict_has_any(data, {"Data", "Buffer", "BufferIn", "DataInput"}):
            return data
        return None

    def _typeor_status(
        self,
        payload: Any,
        data_names: set[str],
        buffer_names: set[str],
        state: OpalState,
    ) -> Optional[str]:
        if payload is None:
            return None
        if not isinstance(payload, dict):
            return None

        lowered = {str(key).lower(): value for key, value in payload.items()}
        data_keys = {name.lower() for name in data_names}
        buffer_keys = {name.lower() for name in buffer_names}
        present_data = [key for key in lowered if key in data_keys]
        present_buffer = [key for key in lowered if key in buffer_keys]

        if len(present_data) + len(present_buffer) != len(lowered):
            return "INVALID_PARAMETER"
        if bool(present_data) == bool(present_buffer):
            return "INVALID_PARAMETER"

        if present_buffer:
            buffer_value = lowered[present_buffer[0]]
            if not self._cellblock_valid(buffer_value, state):
                return "INVALID_PARAMETER"
            return self._buffer_access_status(buffer_value, "Get", state)

        return None

    def _input_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        if not self._arg_names_allowed(request):
            return "INVALID_PARAMETER"
        return self._typeor_status(
            self._input_payload(request),
            {"Data", "DataInput", "InputData"},
            {"Buffer", "BufferIn"},
            state,
        )

    def _proof_status(self, request: MethodInput, state: OpalState) -> Optional[str]:
        return self._typeor_status(
            self._proof_payload(request),
            {"Proof", "Data"},
            {"ProofBuffer"},
            state,
        )

    def _hash_verifier_status(self, uid: str, request: MethodInput, state: OpalState) -> Optional[str]:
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
        return self._access_control_status(signer_uid, self.name, state)

    def _expected_status(self, request: MethodInput, state: OpalState) -> str:
        invoking_uid = normalize_uid(request.invoking_id.uid)
        if not self._valid_uid(invoking_uid):
            return "INVALID_PARAMETER"

        input_status = self._input_status(request, state)
        if input_status:
            return input_status

        proof_status = self._proof_status(request, state)
        if proof_status:
            return proof_status

        kind = self._credential_kind(invoking_uid, request)
        if kind not in {"RSA", "EC", "HASH"}:
            return "FAIL|INVALID_PARAMETER"
        if self._is_deleted(invoking_uid, state):
            return "FAIL"

        if kind == "HASH":
            if not self._hash_object_exists(invoking_uid, request, state):
                return "FAIL"
            ac_status = self._access_control_status(invoking_uid, self.name, state, normalize_uid(request.method.uid))
            if ac_status:
                return ac_status
            verifier_status = self._hash_verifier_status(invoking_uid, request, state)
            if verifier_status:
                return verifier_status
        else:
            if self._input_payload(request) is None or self._proof_payload(request) is None:
                return "INVALID_PARAMETER"
            if not self._credential_exists(invoking_uid, state):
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
        return {"return_values": {"Result": "boolean"}, "status_codes": "SUCCESS"}

    def _boolean_value(self, value: Any) -> Optional[bool]:
        if isinstance(value, bool):
            return value
        parsed = parse_int(value)
        if parsed in (0, 1):
            return bool(parsed)
        text = str(value or "").strip().replace("_", "").replace("-", "").lower()
        if text in {"true", "t", "yes"}:
            return True
        if text in {"false", "f", "no"}:
            return False
        return None

    def _result_value(self, return_values: Any) -> Any:
        if isinstance(return_values, dict):
            if "Result" in return_values:
                result = return_values.get("Result")
                if isinstance(result, dict):
                    nested = self._result_value(result)
                    if nested is not None:
                        return nested
                return result
            for key in ("required", "optional"):
                nested = self._result_value(return_values.get(key))
                if nested is not None:
                    return nested
        if isinstance(return_values, list):
            for item in return_values:
                nested = self._result_value(item)
                if nested is not None:
                    return nested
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
                errors.append("Verify output is missing status_codes")
            else:
                warnings.append("Verify output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Verify status mismatch: expected {expected_status}, got {status}")

        status = status or "SUCCESS"
        return_values = normalized_output.get("return_values")
        if status != "SUCCESS":
            if not self._return_values_empty(return_values):
                errors.append("Verify failure return_values must be empty")
            return errors, warnings

        if self._boolean_value(self._result_value(return_values)) is None:
            errors.append("Verify success output is missing boolean Result")
        return errors, warnings
