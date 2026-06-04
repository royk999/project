from __future__ import annotations

from typing import Any, Dict, Tuple, Optional

from .base import CommandRule
from ..models import CommandInput
from ..state import OpalState, MediaSegment
from ..utils import normalize_uid, parse_lba_range


class ReadRule(CommandRule):
    name = "Read"
    """
    Logic:
        required_output_schema():
            require command == "Read" and args.result as a string.
        _extract_lba_range():
            read request.args["LBA"] first, then request.args["lba"].
            parse it with parse_lba_range(); invalid or missing text returns None.
        expected_output():
            start with result = "Random Data".
            if no parseable LBA range exists, keep "Random Data".
            if an LBA range exists:
                find the locking range for the start LBA.
                resolve active_key_uid from that locking range, then resolve the key version from state keys.
                find a cached media segment whose lba_start <= start and lba_end >= end.
                if a segment exists and there is no read lock (no locking range or lr.rl == 0):
                    if active key version is unknown, or segment key version is unknown, or versions match:
                        if segment data starts with "pattern:", expect "Pattern <pattern>".
                        otherwise expect segment.data, falling back to "Random Data" when data is empty.
            return {"command": "Read", "args": {"result": result}}.
        validate_output():
            if normalized_output.command exists and is not "Read", add "Read output command mismatch".
            compare normalized_output.args.result with expected.args.result.
            if expected result is present and the actual result differs, add "Read result mismatch".
        apply_input_and_output():
            parse the LBA range again and read normalized_output.args.result.
            if the LBA range is missing or result is not a string, do nothing.
            if result does not start with "Pattern " case-insensitively, do nothing.
            otherwise resolve the current active key uid/version for the start LBA.
            append a MediaSegment for [start, end] with data "pattern:<returned pattern>" and the resolved key metadata.
    """

    def required_output_schema(self, request: CommandInput, state: OpalState) -> Dict[str, Any]:
        return {"command": "Read", "args": {"result": "string"}}

    def _extract_lba_range(self, request: CommandInput) -> Optional[Tuple[int, int]]:
        text = request.args.get("LBA") or request.args.get("lba")
        length = request.args.get("Length") or request.args.get("length")
        count = request.args.get("Count") or request.args.get("count")
        return parse_lba_range(text, length=length, count=count)

    def _find_segment(self, state: OpalState, start: int, end: int):
        for seg in state.media.segments:
            if seg.lba_start <= start and seg.lba_end >= end:
                return seg
        return None

    def _active_key_state(self, state: OpalState, start: int):
        lr = state.find_locking_range(start)
        key_uid = normalize_uid(lr.active_key_uid) if lr and lr.active_key_uid else None
        active_key = state.find_key_by_uid(key_uid) if key_uid else None
        key_version = active_key.version if active_key else None
        return lr, key_uid, key_version

    def _result_from_segment(self, seg) -> str:
        if seg.data and seg.data.lower().startswith("pattern:"):
            pattern = seg.data.split(":", 1)[1]
            return f"Pattern {pattern}"
        return seg.data or "Random Data"

    @staticmethod
    def _is_readable_data(result: Any) -> bool:
        # A Read that exposes user data shows up as a concrete "Pattern <x>"
        # result; error / underlying / shadow results are never user plaintext.
        return isinstance(result, str) and result.strip().lower().startswith("pattern ")

    def _intersecting_locked_range(self, state: OpalState, start: int, end: int):
        # A read that overlaps a read-locked range (anywhere, not only at its
        # start LBA) must not expose user data.
        for lr in state.locking.ranges.values():
            if lr.length_lba <= 0:
                continue
            lr_end = lr.start_lba + lr.length_lba - 1
            if lr.start_lba <= end and start <= lr_end and lr.rl == 1:
                return lr
        return None

    def expected_output(self, request: CommandInput, state: OpalState) -> Dict[str, Any]:
        lba_range = self._extract_lba_range(request)
        if not lba_range:
            return {"command": "Read", "args": {"result": "Random Data"}, "_mode": "exact"}

        start, end = lba_range
        # A read-locked range must not return user data; the exact error phrasing
        # is device-specific, so validation only forbids leaking real plaintext.
        if self._intersecting_locked_range(state, start, end) is not None:
            return {
                "command": "Read",
                "args": {"result": "Data Protection Error"},
                "_mode": "locked",
            }

        lr, _, active_version = self._active_key_state(state, start)
        seg = self._find_segment(state, start, end)
        result = "Random Data"
        if seg and (lr is None or lr.rl == 0):
            if active_version is None or seg.key_version is None or seg.key_version == active_version:
                result = self._result_from_segment(seg)
        return {"command": "Read", "args": {"result": result}, "_mode": "exact"}

    def validate_output(
        self,
        request: CommandInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        errors = []
        cmd = normalized_output.get("command")
        if cmd and cmd != "Read":
            errors.append("Read output command mismatch")

        actual_result = (normalized_output.get("args") or {}).get("result")

        if expected.get("_mode") == "locked":
            # Any result that is not user plaintext (protection error, etc.) is a
            # compliant response from a read-locked range.
            if self._is_readable_data(actual_result):
                errors.append("Read on a read-locked range returned user data")
            return errors, []

        expected_result = (expected.get("args") or {}).get("result")
        if expected_result is not None and actual_result != expected_result:
            errors.append("Read result mismatch")
        return errors, []

    def apply_input_and_output(self, request: CommandInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        lba_range = self._extract_lba_range(request)
        actual_result = (normalized_output.get("args") or {}).get("result")
        if not lba_range or not isinstance(actual_result, str):
            return
        if not actual_result.lower().startswith("pattern "):
            return

        start, end = lba_range
        _, key_uid, key_version = self._active_key_state(state, start)
        pattern = actual_result.split(None, 1)[1]
        state.media.segments.append(
            MediaSegment(
                lba_start=start,
                lba_end=end,
                key_uid=key_uid,
                key_version=key_version,
                data=f"pattern:{pattern}",
            )
        )

