from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional, Any, List, Tuple

from .utils import normalize_uid


@dataclass
class DeviceCapabilities:
    locking: bool = False
    mbr: bool = False
    sum: bool = False


@dataclass
class DeviceGeometry:
    logical_block_size: int = 512
    alignment_granularity: int = 1
    lowest_aligned_lba: int = 0


@dataclass
class DeviceState:
    comid: int = 1
    supported: bool = True
    opal_version: Optional[str] = None
    lifecycle: Optional[str] = None
    monotonic_counter: int = 0
    capabilities: DeviceCapabilities = field(default_factory=DeviceCapabilities)
    geometry: DeviceGeometry = field(default_factory=DeviceGeometry)


@dataclass
class SessionState:
    hsn: Optional[int] = None
    tsn: Optional[int] = None
    host_session_id: Optional[int] = None
    sp_session_id: Optional[int] = None
    sp_uid: Optional[str] = None
    authority_uid: Optional[str] = None
    exchange_authority_uid: Optional[str] = None
    write: bool = False
    authenticated: bool = False
    next_tsn: Optional[int] = None
    session_timeout: Optional[int] = None
    trans_timeout: Optional[int] = None
    initial_credit: Optional[int] = None

    def clear(self) -> None:
        self.hsn = None
        self.tsn = None
        self.host_session_id = None
        self.sp_session_id = None
        self.sp_uid = None
        self.authority_uid = None
        self.exchange_authority_uid = None
        self.write = False
        self.authenticated = False
        self.next_tsn = None
        self.session_timeout = None
        self.trans_timeout = None
        self.initial_credit = None


@dataclass
class TableMeta:
    rows: Optional[int] = None
    row_bytes: Optional[int] = None
    columns: Optional[int] = None
    last_id: Optional[int] = None
    min_id: Optional[int] = None
    max_id: Optional[int] = None


@dataclass
class ColumnSchema:
    type: str
    name: Optional[str] = None
    allowed: Optional[List[Any]] = None
    min_value: Optional[int] = None
    max_value: Optional[int] = None


@dataclass
class TableState:
    uid: str
    meta: TableMeta = field(default_factory=TableMeta)
    schema: Dict[str, ColumnSchema] = field(default_factory=dict)
    rows: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        normalized = normalize_uid(self.uid)
        if normalized:
            self.uid = normalized


@dataclass
class KeyState:
    uid: str
    type: Optional[str] = None
    version: int = 0
    material: Optional[str] = None
    updated_at_step: Optional[int] = None

    def __post_init__(self) -> None:
        normalized = normalize_uid(self.uid)
        if normalized:
            self.uid = normalized


@dataclass
class LockingRangeState:
    lr_id: int
    start_lba: int = 0
    length_lba: int = 0
    rle: int = 0
    wle: int = 0
    rl: int = 0
    wl: int = 0
    active_key_uid: Optional[str] = None


@dataclass
class LockingState:
    ranges: Dict[int, LockingRangeState] = field(default_factory=dict)


@dataclass
class MediaSegment:
    lba_start: int
    lba_end: int
    key_uid: Optional[str]
    key_version: Optional[int]
    data: Optional[str]


@dataclass
class MediaState:
    lba_size: int = 512
    segments: List[MediaSegment] = field(default_factory=list)


@dataclass
class StreamState:
    encrypt: set = field(default_factory=set)
    decrypt: set = field(default_factory=set)
    hash: set = field(default_factory=set)
    hmac: set = field(default_factory=set)


@dataclass
class ClockState:
    kind: Optional[Any] = None
    exact_time: Optional[Any] = None
    lag_time: Optional[Any] = None
    monotonic_time: int = 0
    trust_mode: Optional[Any] = None


@dataclass
class LogState:
    tables: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)


@dataclass
class OpalState:
    '''
    Represents the state of the OPAL system.

    Attributes:
        device: A DeviceState object representing the state of the device.
        session: A SessionState object representing the current session state.
        tables: A dictionary mapping table UIDs to their corresponding TableState objects.
        keys: A dictionary mapping key UIDs to their corresponding KeyState objects.
        locking: A LockingState object representing the current locking state of the device.
        media: A MediaState object representing the current state of the media, including any segments that have been read or written.
        streams: A StreamState object tracking open crypto streams by invoking object.
        clock: A ClockState object representing the current clock table state.
        logs: A LogState object representing the current state of log tables.
        sp_lifecycles: A best-effort cache of SP object UID to Opal life-cycle state.
        history: A list of dictionaries representing the history of method calls and command executions, including their inputs and outputs, for debugging and analysis purposes.
    '''
    device: DeviceState = field(default_factory=DeviceState)
    session: SessionState = field(default_factory=SessionState)
    tables: Dict[str, TableState] = field(default_factory=dict)
    keys: Dict[str, KeyState] = field(default_factory=dict)
    locking: LockingState = field(default_factory=LockingState)
    media: MediaState = field(default_factory=MediaState)
    streams: StreamState = field(default_factory=StreamState)
    clock: ClockState = field(default_factory=ClockState)
    logs: LogState = field(default_factory=LogState)
    sp_lifecycles: Dict[str, str] = field(default_factory=dict)
    transaction_depth: int = 0
    history: List[Dict[str, Any]] = field(default_factory=list)

    def get_or_create_table(self, uid: str) -> TableState:
        normalized_uid = normalize_uid(uid)
        if not normalized_uid:
            raise ValueError("table uid is required")

        table = self.find_table_by_uid(normalized_uid)
        if table is not None:
            return table

        self.tables[normalized_uid] = TableState(uid=normalized_uid)
        return self.tables[normalized_uid]

    def find_table_by_uid(self, uid: str) -> Optional[TableState]:
        normalized_uid = normalize_uid(uid)
        if not normalized_uid:
            return None

        table_key = self._find_uid_key(self.tables, normalized_uid)
        if table_key is None:
            return None

        table = self.tables[table_key]
        if table_key != normalized_uid:
            self.tables[normalized_uid] = self.tables.pop(table_key)
            table.uid = normalized_uid
        return table

    def find_row_by_uid(self, uid: str) -> Optional[Tuple[TableState, Dict[str, Any]]]:
        normalized_uid = normalize_uid(uid)
        if not normalized_uid:
            return None

        for table in self.tables.values():
            row_key = self._find_uid_key(table.rows, normalized_uid)
            if row_key is not None:
                row = table.rows[row_key]
                if row_key != normalized_uid:
                    table.rows[normalized_uid] = table.rows.pop(row_key)
                return table, row
        return None

    def get_row_by_uid(self, table: TableState, uid: str) -> Optional[Dict[str, Any]]:
        normalized_uid = normalize_uid(uid)
        if not normalized_uid:
            return None
        row_key = self._find_uid_key(table.rows, normalized_uid)
        if row_key is None:
            return None
        row = table.rows[row_key]
        if row_key != normalized_uid:
            table.rows[normalized_uid] = table.rows.pop(row_key)
        return row

    def set_row_by_uid(self, table: TableState, uid: str, row: Dict[str, Any]) -> None:
        normalized_uid = normalize_uid(uid)
        if not normalized_uid:
            return
        row_key = self._find_uid_key(table.rows, normalized_uid)
        if row_key is not None and row_key != normalized_uid:
            table.rows.pop(row_key, None)
        table.rows[normalized_uid] = row

    def pop_row_by_uid(self, table: TableState, uid: str) -> Optional[Dict[str, Any]]:
        normalized_uid = normalize_uid(uid)
        if not normalized_uid:
            return None
        row_key = self._find_uid_key(table.rows, normalized_uid)
        if row_key is None:
            return None
        return table.rows.pop(row_key)

    def find_key_by_uid(self, uid: str) -> Optional[KeyState]:
        normalized_uid = normalize_uid(uid)
        if not normalized_uid:
            return None

        key = self._find_uid_key(self.keys, normalized_uid)
        if key is None:
            return None
        key_state = self.keys[key]
        if key != normalized_uid:
            self.keys[normalized_uid] = self.keys.pop(key)
            key_state.uid = normalized_uid
        return key_state

    def _find_uid_key(self, mapping: Dict[str, Any], uid: str) -> Optional[str]:
        normalized_uid = normalize_uid(uid)
        if not normalized_uid:
            return None
        if normalized_uid in mapping:
            return normalized_uid
        for key in mapping:
            if normalize_uid(key) == normalized_uid:
                return key
        return None

    def find_locking_range(self, lba: int) -> Optional[LockingRangeState]:
        for lr in self.locking.ranges.values():
            end = lr.start_lba + max(lr.length_lba - 1, 0)
            if lr.length_lba == 0:
                continue
            if lr.start_lba <= lba <= end:
                return lr
        return None
