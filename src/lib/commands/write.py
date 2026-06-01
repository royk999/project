from __future__ import annotations

from typing import Any, Dict, Tuple, Optional

from .base import CommandRule
from ..models import CommandInput
from ..state import OpalState, MediaSegment
from ..utils import normalize_uid, parse_lba_range


class WriteRule(CommandRule):
    name = "Write"

    def required_output_schema(self, request: CommandInput, state: OpalState) -> Dict[str, Any]:
        return {"command": "Write", "result": "pass|fail"}

    def _extract_lba_range(self, request: CommandInput) -> Optional[Tuple[int, int]]:
        text = request.args.get("LBA") or request.args.get("lba")
        return parse_lba_range(text)

    def expected_output(self, request: CommandInput, state: OpalState) -> Dict[str, Any]:
        lba_range = self._extract_lba_range(request)
        if not lba_range:
            return {"command": "Write", "result": "fail"}
        start, _ = lba_range
        lr = state.find_locking_range(start)
        if lr and lr.wl == 1:
            return {"command": "Write", "result": "fail"}
        return {"command": "Write", "result": "pass"}

    def validate_output(
        self,
        request: CommandInput,
        normalized_output: Dict[str, Any],
        expected: Dict[str, Any],
        state: OpalState,
    ) -> Tuple[list, list]:
        errors = []
        cmd = normalized_output.get("command")
        if cmd and cmd != "Write":
            errors.append("Write output command mismatch")
        actual_result = normalized_output.get("result")
        expected_result = expected.get("result")
        if expected_result is not None and actual_result != expected_result:
            errors.append("Write result mismatch")
        return errors, []

    def apply_input_and_output(self, request: CommandInput, normalized_output: Dict[str, Any], state: OpalState) -> None:
        if normalized_output.get("result") != "pass":
            return

        lba_range = self._extract_lba_range(request)
        pattern = request.args.get("pattern")
        if not lba_range or pattern is None:
            return
        start, end = lba_range
        lr = state.find_locking_range(start)
        key_uid = normalize_uid(lr.active_key_uid) if lr else None
        key_version = None
        active_key = state.find_key_by_uid(key_uid) if key_uid else None
        if active_key:
            key_version = active_key.version
        state.media.segments.append(
            MediaSegment(
                lba_start=start,
                lba_end=end,
                key_uid=key_uid,
                key_version=key_version,
                data=f"pattern:{pattern}",
            )
        )
