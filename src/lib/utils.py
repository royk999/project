from __future__ import annotations

import re
from typing import Optional, Tuple, Any, Dict

_HEX_CHARS = set("0123456789abcdefABCDEF")
_LBA_NUMBER_RE = re.compile(r"0x[0-9a-fA-F]+|\d+", re.IGNORECASE)
_LBA_LENGTH_RE = re.compile(r"\b(?:len(?:gth)?|count)\b\s*[:=]?\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)


def normalize_uid(uid: Optional[Any]) -> Optional[str]:
    if uid is None:
        return None

    # UID values appear both as "0000020500000001" and
    # "00 00 02 05 00 00 00 01". Treat whitespace as formatting only so all
    # state keys and comparisons use one canonical representation.
    parts = str(uid).strip().split()
    if len(parts) > 1 and all(part.lower().startswith("0x") for part in parts):
        s = "".join(part[2:] for part in parts)
    else:
        s = "".join(parts)

    if s.lower().startswith("0x"):
        s = s[2:]
    if not s:
        return None
    return s.upper()


def parse_int(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.replace(" ", "").strip()
        if not s:
            return None
        if s.lower().startswith("0x") or any(c in _HEX_CHARS - set("0123456789") for c in s):
            try:
                return int(s, 16)
            except ValueError:
                return None
        try:
            return int(s, 10)
        except ValueError:
            return None
    return None


def format_hex(value: Optional[int], width: int = 8) -> Optional[str]:
    if value is None:
        return None
    return f"{value:0{width}X}"


def _positive_extent(*values: Any) -> Optional[int]:
    for value in values:
        parsed = parse_int(value)
        if parsed is not None and parsed > 0:
            return parsed
    return None


def parse_lba_range(text: Optional[Any], length: Any = None, count: Any = None) -> Optional[Tuple[int, int]]:
    if text is None:
        return None

    s = str(text).strip()
    if not s:
        return None

    extent = _positive_extent(length, count)
    exclude_span = None
    if extent is None:
        match = _LBA_LENGTH_RE.search(s)
        if match:
            parsed = parse_int(match.group(1))
            if parsed is not None and parsed > 0:
                extent = parsed
                exclude_span = match.span(1)

    numbers = []
    for match in _LBA_NUMBER_RE.finditer(s):
        if exclude_span is not None and match.span() == exclude_span:
            continue
        parsed = parse_int(match.group(0))
        if parsed is not None:
            numbers.append(parsed)

    if not numbers:
        return None
    if len(numbers) >= 2:
        start, end = numbers[0], numbers[1]
        return min(start, end), max(start, end)

    start = numbers[0]
    if extent is not None:
        return start, start + extent - 1
    return start, start


def column_key(col_id: int) -> str:
    return format(col_id, "x")


def values_equal(expected: Any, actual: Any) -> bool:
    if expected == actual:
        return True
    exp_int = parse_int(expected)
    act_int = parse_int(actual)
    if exp_int is not None and act_int is not None:
        return exp_int == act_int
    if isinstance(expected, str) and isinstance(actual, str):
        return expected.strip().lower() == actual.strip().lower()
    return False


def normalize_status_code(value: Any) -> Optional[str]:
    if value is None:
        return None
    status = str(value).strip()
    if not status:
        return None
    return status.replace(" ", "_").replace("-", "_").upper()


def normalize_pass_fail(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in {"pass", "passed", "success", "successful"}:
        return "pass"
    if text in {"fail", "failed", "failure", "error"}:
        return "fail"
    return text


def normalize_read_result(value: Any) -> Any:
    if value is None:
        return None
    if not isinstance(value, str):
        return value
    text = value.strip()
    if not text:
        return text
    if text.lower() in {"random data", "pattern random data"}:
        return "Random Data"
    if text.lower().startswith("pattern "):
        return "Pattern " + text.split(None, 1)[1].strip().upper()
    compact = text.replace(" ", "")
    if compact and all(ch in _HEX_CHARS for ch in compact):
        return f"Pattern {compact.upper()}"
    return text


def _empty_required_optional(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    required = value.get("required")
    optional = value.get("optional")
    return required in (None, {}, []) and optional in (None, {}, [])


def _normalize_required_optional(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        if "required" in value or "optional" in value:
            return {
                "required": value.get("required") or {},
                "optional": value.get("optional") or {},
            }
        return {"required": value, "optional": {}}
    return {"required": {}, "optional": {}}


def _normalize_result_return_values(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        if "Result" in value:
            return {"Result": value.get("Result")}
        return {"Result": value}
    if isinstance(value, list):
        if not value:
            return {"Result": {}}
        first = value[0]
        if isinstance(first, dict) and "Result" in first:
            return {"Result": first.get("Result")}
        if isinstance(first, list):
            return {"Result": {"RowValues": first}}
        if isinstance(first, dict):
            return {"Result": first}
    return {"Result": value}


def _normalize_properties_return_values(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        merged: Dict[str, Any] = {}
        for item in value:
            if isinstance(item, dict):
                merged.update(item)
        return merged
    return {}


def _normalize_return_values(value: Any, schema: Any) -> Any:
    if schema == []:
        if value in (None, [], {}) or _empty_required_optional(value):
            return []
        return value

    if isinstance(schema, dict):
        keys = set(schema)
        if keys == {"required", "optional"}:
            return _normalize_required_optional(value)
        if keys == {"Result"}:
            return _normalize_result_return_values(value)
        if {"Properties", "HostProperties"} & keys:
            return _normalize_properties_return_values(value)

    return value


def _normalize_method_payload(value: Any, schema: Any) -> Dict[str, Any]:
    method = dict(value) if isinstance(value, dict) else {}
    if isinstance(schema, dict):
        expected_name = schema.get("name")
        if expected_name and not method.get("name"):
            method["name"] = expected_name
        uid = method.get("uid")
        if uid is not None:
            method["uid"] = normalize_uid(uid)
        if "args" in schema:
            args = method.get("args")
            if not isinstance(args, dict):
                args = {}
            method["args"] = {
                "required": args.get("required") or {},
                "optional": args.get("optional") or {},
            }
    return method


def normalize_output_to_schema(output: Any, schema: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(output, dict):
        return None

    normalized = dict(output)

    if "status_codes" in schema or "status_codes" in normalized:
        status = normalize_status_code(normalized.get("status_codes"))
        if status is not None:
            normalized["status_codes"] = status

    if "method" in schema:
        normalized["method"] = _normalize_method_payload(normalized.get("method"), schema.get("method"))

    if "return_values" in schema or "return_values" in normalized:
        normalized["return_values"] = _normalize_return_values(
            normalized.get("return_values"),
            schema.get("return_values"),
        )

    if "command" in schema:
        expected_command = schema.get("command")
        command = normalized.get("command") or expected_command
        if isinstance(command, str):
            normalized["command"] = command.strip()

        if expected_command == "Write":
            result = normalize_pass_fail(normalized.get("result"))
            if result is not None:
                normalized["result"] = result

        if expected_command == "Read":
            args = normalized.get("args")
            if not isinstance(args, dict):
                args = {}
            if "result" in normalized and "result" not in args:
                args["result"] = normalized.get("result")
            if "result" in args:
                args["result"] = normalize_read_result(args.get("result"))
            normalized["args"] = args

    return normalized
