# 4단계 CPU 세션과 함수 실행

[사용 안내](usage.ko.md) · [앞 단계](stage-3.ko.md) · [다음 단계](stage-5.ko.md)

## 시작 범위와 입력

**Emulate Function**은 현재 함수, **Emulate Basic Block**은 현재 기본 블록을
대상으로 삼는다. **Run Selection Once**는 선택 구간을 한 번 실행한다.
**CPU** 탭에서 세션을 전환하거나 종료한다. 세션을 만들 때 선택한 모드는
해당 세션에 고정한다. `System` 선택만으로 장치나 커널을 에뮬레이션하지 않는다.

[호출 규약 확인][abi]은 Ghidra가 실제로 할당하는 정수 인자와 반환값 저장소를
검사한다. 위치 인자는 System V AMD64의 `gcc`와 AAPCS64의 `default`를 지원한다.
확인하지 못한 규약, 가변 인자나 사용자 지정 저장소라면 레지스터를 직접 입력한다.
Windows x64, 부동소수점 인자와 구조체 전달 규칙은 자동으로 추정하지 않는다.

**CPU**에서 다음과 같이 입력할 수 있다. 각 예시는 독립적이다.

| 입력란 | 예시 | 의미 |
| --- | --- | --- |
| Integer arguments | `1 0x5000` | 함수에 정수 두 개 전달 |
| Memory | `0x5000 256 rw 7465737400` | 256바이트 매핑과 초기 5바이트 |
| Watch | `x 0x401008 1 stop` | 해당 주소를 실행하기 직전에 정지 |
| Watch | `w 0x5000 8 log` | 해당 범위의 쓰기를 기록 |
| Calls | `0x401100 local 1` | 지정한 함수에서 1을 반환하는 스텁 |

**Apply and reset**은 입력과 매핑을 반영하고 실행을 초기화한다. 감시 규칙만
바꿀 때는 **Update watches**를 쓴다. 주소와 값은 십진수 또는 `0x` 접두사가 있는
16진수로 입력한다. 메모리 초기값과 스텁의 쓰기는 항목당 최대 8바이트다.

## 복원과 외부 호출

- 열 수 있는 CPU 세션은 16개다. **Save checkpoint**로 세션당 최대 32개를
  저장한다. 전체 체크포인트의 추정 저장 비용 한도는 256 MiB다. **Compare**는
  현재 상태와 차이를 보여 준다. **Restore**는 새 실행에서 복원하고
  **Fork**는 독립 세션을 만든다.
- 수동 실행은 5초와 요청당 최대 50만 단계를 기준으로 중단을 확인한다.
  세션에서 보관하는 실행 기록은 합계 10만 단계까지다. 기본 메모리 예산은 64 MiB다.
- 선언한 스텁이 [내장 처리][builtin]보다 우선한다. 내장 처리 대상은
  `malloc`, `rand`, `memset`, `memcpy`, `atoi`, `getenv`, `strlen`, `puts`,
  `snprintf`, `exit`다. 예를 들어 `snprintf`는 `%u`만 지원하고
  `getenv`는 합성 `LANG`을 사용한다. 호스트 라이브러리를 호출하지 않는다.
- 자동 함수 분석은 첫 정수 인자 후보 0과 1을 독립 워커에서 시험한다.
  실행당 최대 64단계와 500ms의 협력적 취소 기준을 사용한다. 처리하지 못한
  입력이나 제한에 도달한 결과는 부분 분석으로 남긴다.

## 재현 검사

```sh
./scripts/sh/verify.sh rust-tests
./scripts/sh/verify.sh java-tests
./scripts/sh/verify.sh package-smoke
```

[메모리 경계 시험][memory]과 [외부 호출 시험][calls]이 범위·권한과 복원을
점검한다. [Ghidra 시험][host]에서 감시점, 겹치는 메모리의 마스크 보존,
호출 전 복원과 자동 분석의 세션 분리를 검증한다.

[abi]: ../extension/src/main/java/ghidrarax/infrastructure/guest/Convention.java
[builtin]: ../crates/rax-core/src/domain/instruction/builtins.rs
[memory]: ../crates/rax-core/tests/sandbox.rs
[calls]: ../crates/rax-core/tests/runtime.rs
[host]: ../extension/src/hostTest/java/ghidrarax/infrastructure/guest/InstructionTest.java
