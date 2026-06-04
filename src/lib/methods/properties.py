from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .base import MethodRule
from ..models import MethodInput
from ..state import OpalState
from ..uids import CommonUID, MethodUID
from ..utils import normalize_status_code, normalize_uid


class PropertiesRule(MethodRule):
    name = "Properties"
    """
    Logic:
        required_output_schema():
            accept return_values.Properties and HostProperties dictionaries plus SUCCESS or property failure statuses.
        _expected_status():
            normalize input request.status_codes.
            if input status exists and is not SUCCESS, propagate it.
            invoking_id.uid must be SMUID 00000000000000FF.
            method.uid must be Properties UID 000000000000FF01.
            otherwise expect SUCCESS.
        validate_output():
            missing status is an error when expected is not SUCCESS, otherwise a warning.
            present status must match one expected alternative.
            if actual status is not SUCCESS, return_values must be empty and property validation stops.
            merge return_values from dict or list-of-dicts.
            Properties must be present as a dict.
            TPer Properties must include all required names including DefSessionTimeout.
            numeric TPer properties must parse as hex/int and meet Opal minimums.
            DefSessionTimeout, when present, must be numeric.
            if request supplied HostProperties:
                output HostProperties must be present as a dict.
                for each required host property supplied by request, output must include it.
                output host property must parse numeric and meet Opal minimum.
                when requested value parses and is >= minimum, output value must exactly match requested value.
        apply_input_and_output():
            if input status was failing, do nothing.
            if output status is missing, treat it as SUCCESS.
            if output status is not SUCCESS, do nothing.
            append {"method": "Properties", "output": normalized_output} to state.history.
    """

    SMUID = CommonUID.SMUID
    PROPERTIES_UID = MethodUID.PROPERTIES
    FAILURE_STATUSES = "INVALID_PARAMETER|RESPONSE_OVERFLOW|FAIL"
    REQUIRED_TPER_PROPERTIES = {
        "MaxComPacketSize": 2048,
        "MaxResponseComPacketSize": 2048,
        "MaxPacketSize": 2028,
        "MaxIndTokenSize": 1992,
        "MaxPackets": 1,
        "MaxSubpackets": 1,
        "MaxMethods": 1,
        "MaxSessions": 1,
        "MaxAuthentications": 2,
        "MaxTransactionLimit": 1,
    }
    REQUIRED_TPER_PROPERTY_NAMES = set(REQUIRED_TPER_PROPERTIES) | {"DefSessionTimeout"}
    REQUIRED_HOST_PROPERTIES = {
        "MaxComPacketSize": 2048,
        "MaxPacketSize": 2028,
        "MaxIndTokenSize": 1992,
        "MaxPackets": 1,
        "MaxSubpackets": 1,
        "MaxMethods": 1,
    }

    def required_output_schema(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {
            "return_values": {"Properties": "dict", "HostProperties": "dict"},
            "status_codes": f"SUCCESS|{self.FAILURE_STATUSES}",
        }

    def _input_status(self, request: MethodInput) -> Optional[str]:
        status = normalize_status_code(request.status_codes)
        if status and status != "SUCCESS":
            return status
        return None

    def _expected_status(self, request: MethodInput) -> str:
        input_status = self._input_status(request)
        if input_status:
            return input_status
        if normalize_uid(request.invoking_id.uid) != self.SMUID:
            return "INVALID_PARAMETER"
        if normalize_uid(request.method.uid) != self.PROPERTIES_UID:
            return "INVALID_PARAMETER"
        return "SUCCESS"

    def expected_output(self, request: MethodInput, state: OpalState) -> Dict[str, Any]:
        return {"status_codes": self._expected_status(request)}

    def _status_matches(self, actual: Optional[str], expected: str) -> bool:
        actual = actual or "SUCCESS"
        return actual in {part.strip() for part in expected.split("|") if part.strip()}

    def _return_values(self, normalized_output: Dict[str, Any]) -> Dict[str, Any]:
        values = normalized_output.get("return_values")
        if isinstance(values, dict):
            return values
        if isinstance(values, list):
            merged: Dict[str, Any] = {}
            for item in values:
                if isinstance(item, dict):
                    merged.update(item)
            return merged
        return {}

    def _property_int(self, value: Any) -> Optional[int]:
        if value is None:
            return None
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            text = value.replace(" ", "").strip()
            if not text:
                return None
            if text.lower().startswith("0x"):
                text = text[2:]
            try:
                return int(text, 16)
            except ValueError:
                return None
        return None

    def _host_properties(self, request: MethodInput) -> Optional[Dict[str, Any]]:
        for source in (request.method.args.required, request.method.args.optional):
            value = source.get("HostProperties")
            if value is not None:
                return value if isinstance(value, dict) else {}
        return None

    def _validate_tper_properties(self, values: Dict[str, Any], errors: list) -> None:
        properties = values.get("Properties")
        if not isinstance(properties, dict):
            errors.append("Properties response is missing TPer Properties")
            return

        missing = [name for name in self.REQUIRED_TPER_PROPERTY_NAMES if name not in properties]
        if missing:
            errors.append(f"Properties response missing TPer properties: {', '.join(sorted(missing))}")

        for name, minimum in self.REQUIRED_TPER_PROPERTIES.items():
            if name not in properties:
                continue
            parsed = self._property_int(properties.get(name))
            if parsed is None:
                errors.append(f"Properties response has non-numeric {name}")
            elif parsed < minimum:
                errors.append(f"Properties response {name} below Opal minimum {minimum}")

        if "DefSessionTimeout" in properties and self._property_int(properties.get("DefSessionTimeout")) is None:
            errors.append("Properties response has non-numeric DefSessionTimeout")

    def _validate_host_properties(
        self,
        request: MethodInput,
        values: Dict[str, Any],
        errors: list,
    ) -> None:
        requested = self._host_properties(request)
        if requested is None:
            return

        host_properties = values.get("HostProperties")
        if not isinstance(host_properties, dict):
            errors.append("Properties response is missing HostProperties")
            return

        for name, minimum in self.REQUIRED_HOST_PROPERTIES.items():
            if name not in requested:
                continue
            if name not in host_properties:
                errors.append(f"Properties response HostProperties missing {name}")
                continue

            actual = self._property_int(host_properties.get(name))
            requested_value = self._property_int(requested.get(name))
            if actual is None:
                errors.append(f"Properties response HostProperties has non-numeric {name}")
                continue
            if actual < minimum:
                errors.append(f"Properties response HostProperties {name} below Opal minimum {minimum}")
            if requested_value is not None and requested_value >= minimum and actual != requested_value:
                errors.append(
                    f"Properties response HostProperties {name} mismatch: "
                    f"expected {requested.get(name)}, got {host_properties.get(name)}"
                )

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
            if expected_status != "SUCCESS":
                errors.append("Properties output is missing status_codes")
            else:
                warnings.append("Properties output is missing status_codes")
        elif not self._status_matches(status, expected_status):
            errors.append(f"Properties status mismatch: expected {expected_status}, got {status}")

        return_values = normalized_output.get("return_values")
        if (status or "SUCCESS") != "SUCCESS":
            if return_values not in (None, [], {}):
                errors.append("Properties failure return_values must be empty")
            return errors, warnings

        values = self._return_values(normalized_output)
        self._validate_tper_properties(values, errors)
        self._validate_host_properties(request, values, errors)
        return errors, warnings

    def apply_input_and_output(self, request: MethodInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if self._input_status(request):
            return
        if (normalized_output.get("status_codes") or "SUCCESS") != "SUCCESS":
            return
        # Capture the properties exchange for later analysis.
        state.history.append({"method": "Properties", "output": normalized_output})
