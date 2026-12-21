# 6단계 경로 분석과 후보 입력 재실행

[사용 안내](usage.ko.md) · [앞 단계](stage-5.ko.md) · [다음 단계](stage-7.ko.md)

## 분기 비교

1. 조사할 입력 레지스터를 명시하고 분기가 포함된 구간을 실행한다.
   AArch64에서 `CBZ W0`를 시험한다면 `X0=0`으로 시작할 수 있다.
2. **Paths**에서 **Register**에 `X0`, **First value**에 `0`,
   **Count**에 `2`를 입력하고 **Compare paths**를 누른다.
3. 관측한 분기 주소와 목적지, 조건식, 입력 의존 여부를 확인한다.
   후보가 있으면 별도 실행에서 앞선 단계와 처음 갈라지는 분기를 대조한다.
   수동 실행의 입력과 PC는 바꾸지 않는다.

## 판정 범위

[분석기][symbolic]는 Ghidra가 디코딩한 p-code의 지원 연산을 비트 폭에 맞게
계산한다. 한 번에 값이 알려진 64비트 레지스터 하나만 바꾼다. 최대 256개의
연속 후보를 조사한다. 1~64단계의 기록을 첫 순번부터 모두 읽을 수 있어야 한다.
호출 가로채기가 설정된 실행은 비교하지 않는다.

[재실행기][runner]는 후보 입력으로 실행했을 때도 관측한 경로의 앞부분과
분기 지점이 일치하는지 확인한다. `Unresolved`는 이 범위에서 대안을 확인하지
못했다는 뜻이다. 지원하지 않는 연산, 취소, 제한 도달을 도달 불가능의 증거로
사용하지 않는다.

## 재현 검사

```sh
./scripts/sh/verify.sh rust-tests
./scripts/sh/verify.sh java-tests
./scripts/sh/verify.sh package-smoke
```

[조건식 시험][cases]에서 분기와 간접 목적지, 폭에 따른 계산과 앞선 조건의
보존을 확인한다. [세션 시험][scope]은 입력 범위를 검사한다. [호스트 시험][host]의
`replaysTheAlternativeUsingRealPcodeOnBothGuests`에서 두 게스트의 실제 p-code와
후보 결과를 비교한다.

[symbolic]: ../crates/rax-analysis/src/domain/symbolic.rs
[runner]: ../extension/src/main/java/ghidrarax/infrastructure/analysis/PathRunner.java
[cases]: ../crates/rax-analysis/tests/paths.rs
[scope]: ../crates/rax-application/tests/path_scope.rs
[host]: ../extension/src/hostTest/java/ghidrarax/infrastructure/guest/InstructionTest.java
