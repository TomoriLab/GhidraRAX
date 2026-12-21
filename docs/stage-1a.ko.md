# 1a 단계 검증

이 문서는 첫 라이브러리 도입 당시의 기준이다. 확장과 워커를 함께 검사할 때는
[1b 실행 안내](stage-1b.ko.md)를 따른다.

[rax-core](../crates/rax-core/src/lib.rs)는 Ghidra 없이 시험할 수 있는 Rust 라이브러리다.
[제품 버전](../Cargo.toml)은 `0.1.0-dev`다. 통신과 저장 형식의 초기 버전은 각각
`1`이다. 설치 ZIP과 실행 파일은 만들지 않는다.

## 실행

Linux x86-64에서 [공통 준비 사항](stage-0.ko.md#처음-실행할-때)을 확인한다.
처음에는 저장소 루트에서 도구를 설치한 뒤 전체 검사를 실행한다.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

이미 설치했다면 변경한 부분부터 검사할 수 있다.

```sh
./scripts/sh/verify.sh preflight
./scripts/sh/verify.sh rust-tests
./scripts/sh/check-semantics.sh
./scripts/sh/verify.sh coverage
./scripts/sh/check-version.sh
./scripts/sh/check-architecture.sh
./scripts/sh/check-licenses.sh
./scripts/sh/lint.sh
./scripts/sh/verify.sh verification-tests
```

`check-version.sh`는 버전 규칙을 따로 확인하는 명령이다.
전체 검사에서는 `preflight`가 선언과 잠금 파일을, `rust-tests`가 Cargo가 해석한
버전과 타깃을 대조한다. `verification-tests`는 잘못된 버전과 패키지 예제를 검사한다.

## 값과 실행 상태

- [값](../crates/rax-core/src/domain/value/masked.rs)은 1~64비트다.
  `bits()`는 확정된 1만 돌려준다.
  정수를 읽을 때는 `require_known()`을 사용한다. 누락된 비트가 있으면
  `MissingInput`으로 멈춘다. 명세상 미정의인 비트에 의존하면
  `UndefinedDependency`를 우선한다. 두 사유의 범위는 진단에서 따로 볼 수 있다.
- [QEMU 이식 코드](../crates/rax-core/src/domain/instruction/qemu.rs)는
  AND·OR·XOR의 확정 범위를 계산한다.
  같은 명령 직전의 저장소, 비트 범위와 쓰기 버전이 일치해야 같은 입력으로 인정한다.
  예를 들어 미초기화된 W0을 자신과 XOR하면 결과는 0이다. W1의 마스크가 W0과
  같아도 W0과 W1의 XOR 결과를 0으로 확정할 수는 없다.
- [세션](../crates/rax-core/src/domain/execution/session.rs)은 현재 실행의 연속된 순번만 확정한다.
  일시 정지 후 재개하면 실행 ID를 유지한다. 초기화와 재실행은 새 ID를 발급한다.
  취소 확정 후 도착한 완료 응답과 이전 실행의 응답은 거부한다.

[이식 출처](../ci/third-party.toml)는 QEMU 11.1.4의 `tcg/optimize.c`에서 사용한
구간을 기록한다. 전체 원본과 선택 구간, 이식 파일의 SHA-256과 원본 고지문을 확인한다.
TCG의 임시값 복사 추론과 부호 반복 정보는 사용하지 않는다.

## 정확성과 커버리지

[비트 연산 시험](../crates/rax-core/tests/bitwise.rs)은 6비트 입력의 각 자리에
0, 1, 미확정 상태를 배정한다. 두 독립 입력의 조합마다 가능한 실제 정숫값을 모두
열거해 세 연산의 결과와 확정 마스크를 구한다. 총 `729 × 729 × 3 = 1,594,323`건이다.
동일 입력 판정과 미확정 사유, 폭 경계는 별도 사례로 검사한다.

[계약 시험](../crates/rax-core/tests/ports.rs)은 Rust로 컴파일한
[명령 표](../crates/rax-core/src/domain/instruction/contracts.rs)를 [고정 기대값](engine-port-matrix.csv)과
대조한다. x86-64 8개와 AArch64 2개의 명령 효과와 목표 호출 수를 확인한다.
[0단계 참조 시험](stage-0.ko.md#필요한-작업만-실행하기) 4,416건도 유지한다.
실제 명령의 Rust 계산과 Java 반영 횟수는 2단계에서 검증한다.

안정판과 계측용 nightly에서 [필수 시험 목록](../ci/stage.toml)을 대조한다.
`coverage`는 매번 새 빌드 경로에서 제품 파일별 줄·함수·영역·분기를 집계한다.
각 지표의 미실행 수가 0이어야 한다. 시험과 오프라인 시안은 별도로 검사한다.

## PR에서 실패 재현

일반 검사는 `quality-gate`를 포함해 9개다. 제품 코드나 시험, Cargo 선언,
잠금 파일 또는 [실패 재현 설정](../ci/red.toml)을 바꾼 PR은 `red-proof`도 실행한다.
필수 상태 검사 이름은 `checks / quality-gate`다.

1. 첫 도입 PR은 기준 커밋 위에 빌드 가능한 골격과 실패하는 시험을 먼저 둔다.
   `crates/rax-core/Cargo.toml`을 처음 추가한 커밋이 `RED`다.
   구현 커밋과 합치면 이력을 재현할 수 없다.
2. 구현 후에도 테스트와 고정 입력, Cargo 선언·잠금 파일은 그대로 유지한다.
   [재현 검사](../scripts/python/cargo_red.py)는 Git 객체를 별도 경로에 풀어
   지정된 단언만 골라 실패 위치와 진단을 확인하고 병합 후보에서 다시 실행한다.
   빌드 오류나 시험 미발견은 실패 증거로 인정하지 않는다.
3. 기존 동작을 바꾸는 PR은 `mode = "existing"`으로 설정하고 해당 시험과 단언을
   지정한다. 검사기는 기준 커밋의 제품 코드에 새 시험과 고정 입력만 적용한다.

실제 병합 후보를 체크아웃한 뒤 기준과 PR 마지막 커밋의 전체 SHA를 지정해 재현한다.
작업 트리의 미커밋 파일은 Git 이력 검증에 쓰이지 않는다.

```sh
./scripts/sh/verify.sh red-proof --event pull_request \
  --base "$BASE_SHA" --head "$PR_HEAD_SHA"
```

## 보고서

`.ci-results/quality-gate.json`에서 대상 커밋, 작업 트리 변경 여부,
제품 소스 해시, 작업별 결과와 커버리지를 확인한다. `rax-core-llvm.json`은
원본 계측값이고 `coverage/html/index.html`과 `missing-lines.log`에서 파일별 결과를
확인할 수 있다. `rust-tests.log`와 `semantic-rust.log`는 시험별 출력을 담는다.
PR의 `red-*.log`와 `green-*.log`에는 재현 명령과 실제 진단이 남는다.

1b 단계에서 응용 서비스와 Java 어댑터, 저장·복원 및 화면 연결을 검증한다.
[배포 조건](implementation-plan.ko.md#단계별-필수-작업)은 2단계부터 적용한다.
