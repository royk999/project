# 06_05_1 LBA Parsing + Preconfig Seed Plan

## 목적

이 작업은 `mingeon/project/src`에 두 가지 좁은 개선만 넣는다.

- raw `Read`/`Write`가 쓰는 LBA 문자열을 더 안정적으로 파싱한다.
- trajectory replay 전에 OPAL의 기본 Authority, C_PIN, Locking range, K_AES key 상태를 최소 seed한다.

중요한 전제: hidden dataset은 복잡한 새 method보다 일반적인 method/command를 꼬아 놓은 trajectory일 가능성이 높다. 따라서 이번 task의 목표는 새로운 대형 추론기를 만드는 것이 아니라, 이미 있는 민건의 rule engine이 시작 상태와 LBA 해석 때문에 엉뚱하게 흔들리지 않도록 보정하는 것이다.

## 이번 task의 범위

포함한다.

- `parse_lba_range()` 강화
- `Length`/`Count` 기반 LBA end 계산
- `"LBA": "0x10-0x1F"`, `"LBA": "16~31"`, `"LBA": "16, length 8"` 같은 일반적인 숫자 추출
- `OpalState` 생성 직후 preconfig seed 적용
- 기본 Authority/C_PIN row, LockingGlobalRange/Range1, K_AES Global/Range1 key record seed
- 기존 `SetRule`이 Locking range row를 업데이트할 때 seed된 `active_key_uid`가 보존되도록 하는지 확인

포함하지 않는다.

- multi-session/open-session uncertainty
- `GenKey` stale PIN invalidation
- raw stale pattern forbidding
- MBR shadowing의 정교한 판정
- 새로운 LLM prompt 또는 langgraph 구조 이식
- hidden dataset 제출 자동화

## 왜 LBA parsing과 preconfig seed를 같이 묶는가

둘은 둘 다 raw I/O 판정의 앞단에서 실패를 만든다.

- LBA parsing이 약하면 `Read`/`Write`가 어느 범위에 걸리는지 모른다.
- preconfig seed가 없으면 나중에 `Set`으로 RangeStart/RangeLength만 바뀌었을 때도 기본 ActiveKey나 기본 row 지식이 비어 있다.

둘을 한 commit/한 제출 단위로 묶으면 raw I/O 계열 성능 변화가 “주소와 초기 상태 보강” 때문인지 확인하기 쉽다. 반대로 여기서 `GenKey stale`나 `multi-session`까지 섞으면 성능이 오르거나 내려도 원인을 읽기 어렵다.

## 참고할 roynine 코드

아래 코드는 그대로 복붙할 대상이 아니다. 민건은 이미 `OpalState`, `LockingRangeState`, `KeyState`, `ReadRule`, `WriteRule`, `parse_lba_range()` 구조가 있으므로, roynine의 아이디어를 민건의 자료구조에 맞춰 얇게 흡수한다.

### 1. LBA parsing 참고

파일:

- `student/roynine/26-1BasicsofDeepLearningTermProject/langgraph_combined/src/protocol_state.py`
- 함수: `lba_text`, `lba_range`

핵심 아이디어:

```python
def lba_text(step: NormalizedStep) -> str:
    return str(step.args.get("LBA") or step.args.get("lba") or "").strip()

def lba_range(step: NormalizedStep) -> tuple[int | None, int | None]:
    text = lba_text(step)
    nums = [as_int(part) for part in re.findall(r"0x[0-9a-fA-F]+|\d+", text)]
    nums = [num for num in nums if num is not None]
    if not nums:
        return None, None
    if len(nums) == 1:
        length = as_int(step.args.get("length") or step.args.get("Length") or step.args.get("count") or step.args.get("Count"))
        if length is not None and length > 0:
            return nums[0], nums[0] + length - 1
        return nums[0], nums[0]
    return min(nums[0], nums[1]), max(nums[0], nums[1])
```

민건 적용 방식:

- 현재 민건 위치: `mingeon/project/src/lib/utils.py::parse_lba_range`
- 현재 민건의 `parse_lba_range(text)`는 `~` 또는 단일 값만 처리한다.
- 함수 signature를 넓히는 것이 좋다.

예상 형태:

```python
def parse_lba_range(text: Any, length: Any = None, count: Any = None) -> Optional[Tuple[int, int]]:
    ...
```

적용 원칙:

- `text`가 `None`이면 `None`
- 문자열에서 `0x...` 또는 10진 숫자를 regex로 추출
- 숫자 1개 + `length` 또는 `count`가 양수이면 `[start, start + length - 1]`
- 숫자 1개만 있으면 `[value, value]`
- 숫자 2개 이상이면 첫 두 숫자를 사용하고 `min/max`로 정렬
- 기존 `~` 입력은 계속 동작해야 한다
- `parse_int()`의 기존 hex/decimal 정책을 재사용한다

`ReadRule`/`WriteRule` 적용:

- 현재 위치:
  - `mingeon/project/src/lib/commands/read.py::ReadRule._extract_lba_range`
  - `mingeon/project/src/lib/commands/write.py::WriteRule._extract_lba_range`
- `request.args.get("LBA") or request.args.get("lba")`만 넘기지 말고 `Length`, `length`, `Count`, `count`도 같이 넘긴다.

예상 형태:

```python
def _extract_lba_range(self, request: CommandInput) -> Optional[Tuple[int, int]]:
    text = request.args.get("LBA") or request.args.get("lba")
    length = request.args.get("Length") or request.args.get("length")
    count = request.args.get("Count") or request.args.get("count")
    return parse_lba_range(text, length=length, count=count)
```

### 2. Preconfig seed 참고

파일:

- `student/roynine/26-1BasicsofDeepLearningTermProject/langgraph_combined/src/state_reconstruction.py`
- 함수: `seed_preconfig_state`, `_seed_generic_tables`, `_seed_locking_active_keys`

핵심 아이디어:

```python
def seed_preconfig_state(state: SEDValidationState) -> dict[str, Any]:
    protocol_state = ProtocolState()
    protocol_state.credentials.authority_to_cpin.update(AUTHORITY_TO_CPIN)
    protocol_state.credentials.authority_enabled.update(AUTHORITY_ENABLED_DEFAULTS)
    protocol_state.locking.ranges = {
        uid: dict(cols) for uid, cols in LOCKING_RANGE_DEFAULTS.items()
    }
    ...
    _seed_generic_tables(protocol_state)
    ...
    return {"reconstructed_state": protocol_state}
```

그리고 `_seed_locking_active_keys`는 Locking range와 기본 K_AES key를 연결한다.

```python
defaults = {
    LOCKING_GLOBAL: K_AES_256_GLOBAL,
    LOCKING_RANGE1: K_AES_256_RANGE1,
}
for range_uid, values in LOCKING_RANGE_DEFAULTS.items():
    seeded = dict(values)
    key_uid = defaults.get(range_uid) or locking_range_to_default_key_uid(range_uid)
    if key_uid:
        seeded.setdefault(LOCKING_COL_ACTIVE_KEY, key_uid)
        state.io_crypto.active_key_by_locking_range[range_uid] = key_uid
        record = ensure_key_record(state, key_uid)
```

민건 적용 방식:

- roynine은 별도 `ProtocolState`를 만들어 반환한다.
- 민건은 `Solver.predict_one()`에서 `state = OpalState()`를 직접 만들고, 이후 `RuleEngine.apply_step()`에 같은 state를 넘긴다.
- 따라서 민건에서는 `OpalState()` 생성 직후 in-place로 seed하는 함수가 맞다.

권장 위치:

- 새 파일: `mingeon/project/src/lib/preconfig.py`
- 함수: `seed_preconfig_state(state: OpalState) -> OpalState`

호출 위치:

- `mingeon/project/src/solver.py::Solver.predict_one`

예상 형태:

```python
state = seed_preconfig_state(OpalState())
```

대안:

- `OpalState.__post_init__`에서 자동 seed하는 방식은 피한다. 테스트가 의도적으로 빈 state를 만들 때까지 seed되어 디버깅이 어려워질 수 있다.
- `RuleEngine.__init__`에 넣는 것도 피한다. engine은 stateless여야 하고 testcase별 state 초기화 책임은 solver 쪽에 두는 것이 낫다.

## 민건 상태 구조에 맞춘 seed 설계

### UID 형식 차이

roynine은 UID를 `"00 00 08 02 00 00 00 01"`처럼 space-separated uppercase byte 문자열로 다룬다.

민건은 `normalize_uid()`가 공백을 제거하고 `"0000080200000001"`처럼 compact uppercase 문자열로 저장한다.

따라서 seed에는 민건의 기존 UID 상수를 우선 사용한다.

- `ObjectUID.LOCKING_GLOBAL_RANGE`
- `ObjectUID.LOCKING_RANGE1`
- `ObjectUID.K_AES_256_GLOBAL_RANGE`
- `ObjectUID.C_PIN_SID`
- `ObjectUID.C_PIN_MSID`
- `AuthorityUID.SID`
- `AuthorityUID.ANYBODY`
- `AuthorityUID.ADMIN1` (roynine의 LockingAdmin1 역할)
- `AuthorityUID.USER1`

필요하면 `uids.py`에 이미 있는 상수를 확장하되, 이번 task에서 상수 확장은 최소화한다.

### Locking range seed

민건의 현재 구조:

- `OpalState.locking.ranges: Dict[int, LockingRangeState]`
- `LockingRangeState`는 `lr_id`, `start_lba`, `length_lba`, `rle`, `wle`, `rl`, `wl`, `active_key_uid`를 가진다.
- `OpalState.find_locking_range(lba)`는 `length_lba == 0`인 range는 건너뛴다.
- `SetRule.apply_input_and_output()`는 Locking row `00000802...`가 성공적으로 Set되면 `LockingRangeState`를 업데이트한다.

권장 seed:

- Global range:
  - `lr_id = 0`
  - `start_lba = 0`
  - `length_lba = 0`
  - lock bits all 0
  - `active_key_uid = ObjectUID.K_AES_256_GLOBAL_RANGE`
- Range1:
  - `lr_id = 1`
  - `start_lba = 0`
  - `length_lba = 0`
  - lock bits all 0
  - `active_key_uid = "0000080600030001"` if available, otherwise add `ObjectUID.K_AES_256_RANGE1`

주의:

- `length_lba = 0`인 기본 range는 실제 I/O range matching에는 쓰지 않는다.
- 하지만 나중에 `Set`으로 `RangeStart`/`RangeLength`만 들어올 때 기존 `active_key_uid`가 보존되어야 한다.
- 이 점이 이번 seed의 핵심이다.

### Key seed

민건의 현재 구조:

- `OpalState.keys: Dict[str, KeyState]`
- `KeyState.version` 기본값은 0
- `ReadRule`/`WriteRule`은 locking range의 `active_key_uid`를 통해 key version을 찾는다.

권장 seed:

- `ObjectUID.K_AES_256_GLOBAL_RANGE` -> `KeyState(type="K_AES_256", version=0)`
- Range1 key -> `KeyState(type="K_AES_256", version=0)`
- 필요하면 AES-128 global/range1도 seed하되, 이번 task에서는 `Set`/`GenKey`가 참조할 가능성이 높은 UID만 최소 추가한다.

### Authority/C_PIN row seed

민건의 `AuthenticateRule`은 `_default_authority_info()`가 꽤 강해서 모든 Authority row를 seed하지 않아도 된다.

그래도 seed하면 좋은 최소 row:

- `AuthorityUID.SID`
  - Enabled true
  - Operation PASSWORD
  - Credential `ObjectUID.C_PIN_SID`
- `AuthorityUID.ANYBODY`
  - Enabled true
  - Operation NONE
- `AuthorityUID.ADMIN1` (roynine의 LockingAdmin1 역할)
  - Enabled true
  - Operation PASSWORD
  - Credential `ObjectUID.C_PIN_LOCKING_ADMIN1`
- `AuthorityUID.USER1`
  - Enabled false
  - Operation PASSWORD
  - Credential matching User1 C_PIN if constant exists
- `ObjectUID.C_PIN_SID`, `ObjectUID.C_PIN_MSID`, `ObjectUID.C_PIN_LOCKING_ADMIN1`
  - TryLimit 0
  - Tries 0

주의:

- PIN 값 자체는 seed하지 않는다.
- MSID PIN을 아무 값으로 추정하지 않는다.
- 이번 task는 stale PIN 문제가 아니므로 `GenKey`에 따른 PIN invalidation은 건드리지 않는다.

### Table/row seed

권장 구현:

- `state.get_or_create_table(TableUID.AUTHORITY)` 후 Authority row들을 `set_row_by_uid`
- `state.get_or_create_table(TableUID.C_PIN)` 후 C_PIN row들을 `set_row_by_uid`
- `state.get_or_create_table(TableUID.LOCKING)` 후 Locking range row들을 `set_row_by_uid`
- `state.get_or_create_table(TableUID.K_AES_256)` 후 key row들을 `set_row_by_uid`

row column key는 민건 `SetRule`/`AuthenticateRule`이 이미 읽는 형태를 따른다.

- Authority Enabled: `"5"`
- Authority Operation: `"a"` or `"10"`
- Authority Credential: `"b"` or `"11"`
- C_PIN TryLimit: `"5"`
- C_PIN Tries: `"6"`
- Locking RangeStart: `"3"`
- Locking RangeLength: `"4"`
- RLE/WLE/RL/WL: `"5"`, `"6"`, `"7"`, `"8"`
- ActiveKey: `"a"` or `"10"`

## 구현 단계

### Step 1. LBA parser 확장

수정 파일:

- `mingeon/project/src/lib/utils.py`

작업:

- `import re` 추가
- `parse_lba_range(text, length=None, count=None)`로 확장
- 기존 caller가 `parse_lba_range(text)`만 호출해도 동작 유지
- `0x...`/decimal 숫자 추출
- `length`/`count` 양수 처리

완료 기준:

- `parse_lba_range("10") == (10, 10)`
- `parse_lba_range("10~20") == (10, 20)`
- `parse_lba_range("20~10") == (10, 20)` 또는 최소한 read/write에서 동일하게 처리
- `parse_lba_range("0x10-0x1f") == (16, 31)`
- `parse_lba_range("LBA 16 len 8", length=None)`는 첫 두 숫자를 잡을 수 있으므로 정책을 명확히 한다
- `parse_lba_range("16", length=8) == (16, 23)`
- `parse_lba_range("16", count=8) == (16, 23)`
- invalid input은 기존처럼 `None`

### Step 2. Read/Write에서 Length/Count 전달

수정 파일:

- `mingeon/project/src/lib/commands/read.py`
- `mingeon/project/src/lib/commands/write.py`

작업:

- `_extract_lba_range()`가 `Length`, `length`, `Count`, `count`를 `parse_lba_range()`에 넘기게 한다.
- 이 변경은 expected/apply 양쪽 모두에 자동 반영된다.

완료 기준:

- `Write`가 `{"LBA": "100", "Length": 4, "pattern": "ABCD"}`를 `[100, 103]` segment로 저장한다.
- 이후 `Read`가 같은 range를 읽으면 pattern expectation이 유지된다.

### Step 3. Preconfig seed helper 추가

수정 파일:

- `mingeon/project/src/lib/preconfig.py`
- 필요 시 `mingeon/project/src/lib/__init__.py`
- `mingeon/project/src/solver.py`

작업:

- `seed_preconfig_state(state: OpalState) -> OpalState` 추가
- 함수는 idempotent해야 한다. 이미 있는 row/key/range를 덮어써서 trajectory evidence를 지우면 안 된다.
- seed 함수는 새 state 직후에만 호출되지만, 방어적으로 `setdefault`/존재 확인 기반으로 작성한다.
- `Solver.predict_one()`에서 `state = seed_preconfig_state(OpalState())`로 초기화한다.

완료 기준:

- 빈 testcase state에서도 기본 Locking range/key/Authority/C_PIN row가 존재한다.
- 기존 trajectory에서 `Set`이 만든 row나 media segment가 seed 때문에 사라지지 않는다.

### Step 4. Locking range active key 보존 확인

수정 파일:

- 가능하면 없음
- 필요하면 `mingeon/project/src/lib/methods/set.py`

확인 포인트:

- 현재 `SetRule.apply_input_and_output()`는 기존 `state.locking.ranges.get(lr_id)`가 있으면 그 객체를 재사용한다.
- 따라서 seed된 Range1의 `active_key_uid`는 `RangeStart`/`RangeLength`만 Set될 때 보존되어야 한다.
- 보존되지 않는 케이스가 발견될 때만 수정한다.

완료 기준:

- Range1 seed 후 `Set(RangeStart, RangeLength)`만 적용해도 Range1의 `active_key_uid`가 남아 있다.

## 구현 Agent 지침

구현 agent는 이 task에서 다음만 바꾼다.

- LBA parser
- `ReadRule`/`WriteRule`의 LBA arg 전달
- preconfig seed helper
- solver의 state 초기화
- seed와 parser를 검증하는 작은 테스트 또는 debug case

구현 agent는 다음을 하지 않는다.

- `GenKeyRule` 수정
- raw stale pattern rule 추가
- session model 변경
- hidden submission 반복
- LLM client/prompt 수정
- 기존 rule의 pass/fail 정책을 넓게 완화

구현 중 판단 기준:

- 기존 코드 스타일을 따른다.
- seed는 보수적으로 한다.
- 모르는 PIN/material은 만들지 않는다.
- 확실하지 않은 default는 row metadata 정도로만 넣고, validation decision을 강하게 바꾸지 않는다.

## 사람용 설명

이 plan은 민건 코드에 “OPAL이 원래 가지고 있다고 봐도 되는 기본 뼈대”를 넣는 작업이다.

예를 들어 hidden trajectory가 다음처럼 주어질 수 있다.

1. Range1의 `RangeStart`와 `RangeLength`만 `Set`
2. `Write`로 어떤 LBA에 pattern 기록
3. `Read`가 같은 LBA를 읽음

이때 민건이 Range1의 기본 ActiveKey를 모르면 media segment의 key evidence가 빈 상태가 된다. 당장은 pass처럼 보일 수 있지만, 뒤에 key 관련 변화가 들어오면 stale 여부를 판단하기 어려워진다. 그래서 이번 task에서 Range1과 기본 K_AES key를 미리 연결해 둔다.

LBA parsing도 비슷하다. hidden testcase가 `LBA="0x10-0x1F"` 또는 `LBA="16", Length=8`처럼 평범하지만 다양한 형식으로 주소를 줄 수 있다. 기존 민건은 `~` 형식과 단일 값만 잘 처리하므로, 이런 입력을 놓치면 Read/Write가 실제로 같은 영역을 다뤘는지 알 수 없다.

## Red-team Agent

역할:

- 구현이 plan 밖으로 벗어나는지 공격적으로 확인한다.
- 성능이 좋아질 것 같다는 이유로 scope creep이 들어가는 것을 막는다.

체크리스트:

- `GenKeyRule`을 수정했는가? 수정했다면 이번 task 위반이다.
- session 자료구조를 바꿨는가? 바꿨다면 이번 task 위반이다.
- raw stale pattern forbid 로직을 추가했는가? 추가했다면 이번 task 위반이다.
- PIN 값을 추정하거나 생성했는가? 그렇다면 위험하다.
- preconfig seed가 기존 state evidence를 덮어쓰는가? 덮어쓰면 안 된다.
- `Read`/`Write` mismatch를 무조건 pass로 완화했는가? 완화하면 안 된다.
- LBA parser가 너무 공격적으로 숫자를 잡아서 pattern 문자열 같은 값을 LBA로 오해하는가?
- `Length=0` 또는 음수 length를 잘못 허용하는가?
- Range length 0인 기본 Locking range를 실제 모든 LBA에 매칭시켜 버렸는가? 그러면 기존 behavior가 크게 바뀐다.

red-team verdict:

- PASS: 변경이 parser/seed 범위에 머문다.
- FAIL: GenKey/session/raw stale/prompt/광범위 validation 완화가 섞였다.
- NEEDS REVIEW: seed default가 OPAL spec 또는 기존 민건 default와 충돌할 가능성이 있다.

## Validation Agent

역할:

- 구현 후 동작이 plan대로만 바뀌었는지 확인한다.
- local score 변화뿐 아니라 작은 targeted case로 원인을 확인한다.

필수 확인:

- parser unit-style 확인
  - 단일 decimal
  - 단일 hex
  - `~`
  - `-`
  - `Length`
  - `Count`
  - malformed input
- preconfig state 확인
  - `seed_preconfig_state(OpalState())` 후 Authority/C_PIN/Locking/K_AES row 존재
  - seed를 두 번 호출해도 state가 중복/파괴되지 않음
  - Range1 active key가 seed됨
- replay 확인
  - Range1에 `RangeStart`/`RangeLength`만 Set한 뒤 active key가 남아 있음
  - `Write` with `Length` 후 `Read` same range가 같은 pattern을 기대함
  - 기존 simple `Read`/`Write` testcase가 깨지지 않음

권장 실행:

- `python -m pytest`가 있으면 관련 테스트만 먼저 실행
- 테스트 체계가 없으면 `python -m src.debug` 또는 기존 local evaluation entrypoint 사용
- `python evaluate.py`로 전체 public/local score 비교

보고 형식:

```text
Before score:
After score:
Changed cases:
- improved:
- regressed:
Parser targeted checks:
Preconfig targeted checks:
Red-team verdict:
Validation verdict:
```

## Acceptance Criteria

완료 조건:

- `06_05_1` 구현은 단일 commit으로 분리 가능해야 한다.
- branch를 새로 팔 경우 branch 이름은 `exp/06-05-1-lba-preconfig`처럼 task 번호를 포함한다.
- local evaluation 전후 결과가 기록되어야 한다.
- regression이 있으면 어떤 케이스가 왜 바뀌었는지 적는다.
- red-team agent와 validation agent 체크리스트를 둘 다 통과해야 한다.

## 예상 리스크

- preconfig seed가 너무 강하면 원래 unknown이어야 하는 object를 known으로 만들어 false pass를 만들 수 있다.
- LBA regex가 너무 넓으면 LBA가 아닌 숫자를 range로 오해할 수 있다.
- default Range length 0을 global all-range로 해석하면 Read/Write behavior가 크게 바뀐다.
- seed를 `OpalState.__post_init__`에 넣으면 isolated state test가 어려워질 수 있다.

## 최종 권장 구현 순서

1. `parse_lba_range()` 확장
2. `ReadRule`/`WriteRule`에서 `Length`/`Count` 전달
3. `seed_preconfig_state()` helper 추가
4. `Solver.predict_one()` 초기 state에 seed 적용
5. targeted checks 작성 또는 debug snippet 실행
6. local evaluation 전후 비교
7. red-team checklist 통과 여부 기록
8. commit
