# TCG core selected documentation

## 3.2.4.1. Method Overview

메서드 호출은 크게 두 부분:

```text
[Method Header] + [Method Parameters]
```

---

**Method Header.** Header는 누구의 어떤 메서드를 호출하는지 정함. 즉, 다음 두 개로 구성:

```text
InvokingID + MethodID
```
- InvokingID: “어느 객체에 대해 메서드를 호출하는가?”
- MethodID: “어떤 메서드를 호출하는가?”

**Special InvokingIDs.**
- (a) Session 내부 호출
    ```text
    00 00 00 00 00 00 00 01
    ```
    이 값은 현재 세션의 Security Provider(SP)를 의미.
- (b) Session Manager Layer 호출
    ```text
    00 00 00 00 00 00 00 FF
    ```
    Session Manager 자체에 대한 호출
- (c) 일반 객체 호출
    ```text
    0x1234567890ABCDEF
    ```
    같은 8바이트 UID 사용.

---

**Method Parameters.** 함수 인자로 required/optional 두 종류가 있음.

- Required Parameters
    * 항상 먼저 나와야 함
    * 정의된 순서대로 와야 함
- Optional Parameters
    * required 뒤에 와야 함
    * 정의된 순서 유지해야 함

    옵션 파라미터는 이름=값 형태이미잔 TCG에서는 숫자로 표현함에 유의

    예시

    Python:

    ```python
    open(file, mode="rw", timeout=10)
    ```

    여기서:

    * mode
    * timeout

    은 optional.

    TCG 스타일로는:

    ```text
    0x00 = "rw"
    0x01 = 10
    ```

    이렇게 표현.

---

**Examples.** 메서드 시그니처:

```python
Authenticate(user, pass, timeout=None, flags=None)
```

라고 가정.

1. 예시 1

    ```python
    Authenticate("alice", "1234")
    ```

    → optional 없음.

    전송:

    ```text
    "user"
    "pass"
    ```

2. 예시 2

    ```python
    Authenticate("alice", "1234", timeout=30)
    ```

    전송:

    ```text
    "user"
    "pass"
    0x00 = 30
    ```

3. 예시 3

    ```python
    Authenticate("alice", "1234", timeout=30, flags=7)
    ```

    전송:

    ```text
    "user"
    "pass"
    0x00 = 30
    0x01 = 7
    ```

## 5.1.5. Method Status Codes

**`SUCCESS`**
* 메서드가 정상적으로 완전히 처리되었음을 의미
* 오류 없이 성공적으로 수행됨

**`NOT_AUTHORIZED`**
* 호출자가 해당 메서드를 수행할 권한이 없을 때 반환
    * `AccessControl` 테이블에 `InvokingID/MethodID` 조합이 존재하지 않음
    * ACL 조건을 만족하지 못함

메서드별 추가 조건은 다음과 같음:

- `GetACL`
    * AccessControl row 없음
    * `GetACLACL` 조건 불충족
    * AccessControl 테이블 이외의 `InvokingID` 사용

- `AddACE`
    * AccessControl row 없음
    * `AddACEACL` 조건 불충족

- `RemoveACE`
    * AccessControl row 없음
    * `RemoveACEACL` 조건 불충족

- `DeleteMethod`
    * AccessControl row 없음
    * `DeleteMethodACL` 조건 불충족

- `SyncSession`
    * `HostSigningAuthority.Operation = Password`
    * `HostChallenge` 값이 요구값과 불일치

**`SP_BUSY`**
* SP(Storage Provider)가 사용 중일 때 반환
    * 이미 세션이 열린 SP에 추가 RW(Read-Write) 세션 요청
    * RW 세션이 존재하는 SP에 RO(Read-Only) 세션 요청

**`SP_FAILED`**
* `Failed` 생명주기 상태의 SP에 세션 생성 시 반환 가능

**`SP_DISABLED`**
* `Issued-Disabled` 상태 SP에서 허용되지 않은 메서드 호출 시 반환 가능

**`SP_FROZEN`**
* `Issued-Frozen`
* `Issued-Disabled-Frozen`

상태의 SP에 세션 시작 시 `SyncSession` 응답으로 반환

**`NO_SESSIONS_AVAILABLE`**
* TPer에서 허용 가능한 최대 동시 세션 수를 초과했을 때 반환

**`UNIQUENESS_CONFLICT`**
* 유니크 제약 충돌 발생 시 반환

이미 존재하는:

* `Name`
* `CommonName`
* `TemplateID`

조합으로 테이블 생성 시도 등.

**`INSUFFICIENT_SPACE`**

공간 부족 시 반환
* SP 생성 실패
    * TPer 공간 부족
* 테이블 생성 실패
    * SP 내부 공간 부족
* c. Row 추가 실패
    * 테이블 허용 크기 초과

**`INSUFFICIENT_ROWS`**
* 메타데이터/지원 테이블 row 생성 불가 시 반환 가능

**`INVALID_PARAMETER`**
* 메서드 파라미터가 잘못된 경우 반환

**`TPER_MALFUNCTION`**
* TPer 내부 동작 오류 발생
* 운영 실패로 메서드 수행 불가

**`TRANSACTION_FAILURE`**
* 트랜잭션 컨텍스트 문제로 메서드 실패
    * 트랜잭션 내 처리 가능한 데이터량 초과

**`RESPONSE_OVERFLOW`**
* 응답 데이터 + 프로토콜 오버헤드가 응답 버퍼 크기 초과

**`AUTHORITY_LOCKED_OUT`**

`SyncSession` 또는 `Authenticate`에서 반환 가능:
* Password authority 인증 시:
    * `C_PIN.Tries == TryLimit`
    * 단, `TryLimit != 0`
* 사용 횟수 제한 도달:
    * `Uses == Limit`
    * 단, `Uses != 0`

**`FAIL`**
* 다른 어떤 상태 코드에도 해당하지 않는 일반 실패

## 5.3.3. Methods

1. Properties
    ```text
    ThisSMUID.Properties[ HostProperties = list [ name = value ... ] ]
    =>
    [ Properties : list [ name = value ... ], HostProperties = list [ name = value ... ] ]
    ```
    - 서로의 속성을 조회하는 메서드.
    - 입력은 HostProperties.
    - 리턴은 Properties와 HostProperties.
    - 리턴되는 HostProperties는 입력된 HostProperties를 포함해야 함.

1. DeleteSP
    ```text
    ThisSP.DeleteSP[]
    =>
    [ ]
    ```
    - 이 함수는 현재 SP를 삭제함.
    - 입력 없음.
    - 리턴은 빈 리스트. 

## Command

1. read
2. write