from __future__ import annotations

from typing import Any, Dict

from .state import KeyState, LockingRangeState, OpalState
from .uids import ObjectUID, TableUID
from .utils import normalize_uid


K_AES_256_RANGE1 = "0000080600030001"


def _merge_missing_row(state: OpalState, table_uid: str, row_uid: str, values: Dict[str, Any]) -> None:
    normalized_row_uid = normalize_uid(row_uid)
    if not normalized_row_uid:
        return

    table = state.get_or_create_table(table_uid)
    row = state.get_row_by_uid(table, normalized_row_uid) or {}
    for key, value in values.items():
        row.setdefault(key, value)
    state.set_row_by_uid(table, normalized_row_uid, row)


def _seed_key(state: OpalState, key_uid: str, key_type: str) -> None:
    normalized_key_uid = normalize_uid(key_uid)
    if not normalized_key_uid:
        return

    key = state.find_key_by_uid(normalized_key_uid)
    if key is None:
        state.keys[normalized_key_uid] = KeyState(uid=normalized_key_uid, type=key_type)
    elif key.type is None:
        key.type = key_type

    _merge_missing_row(state, TableUID.K_AES_256, normalized_key_uid, {})


def _seed_locking_range(state: OpalState, lr_id: int, row_uid: str, active_key_uid: str) -> None:
    normalized_key_uid = normalize_uid(active_key_uid)
    lr = state.locking.ranges.get(lr_id)
    if lr is None:
        state.locking.ranges[lr_id] = LockingRangeState(
            lr_id=lr_id,
            start_lba=0,
            length_lba=0,
            rle=0,
            wle=0,
            rl=0,
            wl=0,
            active_key_uid=normalized_key_uid,
        )
    elif lr.active_key_uid is None and normalized_key_uid:
        lr.active_key_uid = normalized_key_uid

    values: Dict[str, Any] = {
        "3": 0,
        "4": 0,
        "5": 0,
        "6": 0,
        "7": 0,
        "8": 0,
    }
    if normalized_key_uid:
        values["a"] = normalized_key_uid
    _merge_missing_row(state, TableUID.LOCKING, row_uid, values)


def seed_preconfig_state(state: OpalState) -> OpalState:
    """Seed conservative OPAL defaults that exist before testcase replay."""

    _seed_key(state, ObjectUID.K_AES_256_GLOBAL_RANGE, "K_AES_256")
    _seed_key(state, K_AES_256_RANGE1, "K_AES_256")
    _seed_locking_range(state, 0, ObjectUID.LOCKING_GLOBAL_RANGE, ObjectUID.K_AES_256_GLOBAL_RANGE)
    _seed_locking_range(state, 1, ObjectUID.LOCKING_RANGE1, K_AES_256_RANGE1)

    return state
