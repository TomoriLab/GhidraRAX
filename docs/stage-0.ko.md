# 0단계 검증

현재 버전의 제품 검사와 보고서는 [1b 단계 검증](stage-1b.ko.md)에 정리했다.
아래 내용은 0단계에서 도입한 공통 도구와 당시의 판정 기준이다.

이 단계에서는 제품 구현을 시작하기 전에 검사기가 올바른 결과를 통과시키고
잘못된 결과를 거부하는지 확인한다. 시험용 예제로 만든 바이너리는 임시 디렉터리에서
삭제한다. 제품 커버리지는 미측정이며 태그를 붙여도 배포할 수 없다.

## 처음 실행할 때

Linux x86-64에서 Git, curl, tar, xz, rustup, uv 0.14.0, Node.js 26.15.1과
npm을 준비한다. Rust 링커와 C 컴파일러, `xmllint`, `llvm-mc`도 필요하다.
지원 버전은 [도구 목록](../ci/toolchains.toml)과
[Rust 검사 설정](../.cargo/ci.toml)을 참조한다.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

설치 단계가 고정 버전의 JDK, Rust 도구, 브라우저와 참조 라이브러리를 받는다.
시스템에 브라우저 실행용 공유 라이브러리가 없다면 설치 과정에서 표시하는 패키지를
확인한다. 일반 검증은 관리자 권한 없이 실행한다.

Python은 루트의 `pyproject.toml`과 `uv.lock`을 사용한다.
`uv sync --locked --no-build`로 개발용 환경을 동기화한다.
잠금 파일은 의존성을 의도적으로 변경할 때만 `uv lock`으로 갱신한다.
Node 도구는 `scripts/js/package-lock.json`을 기준으로 `npm ci`로 설치한다.

## 필요한 작업만 실행하기

```sh
./scripts/sh/verify.sh preflight
./scripts/sh/check-architecture.sh
./scripts/sh/check-version.sh
./scripts/sh/check-licenses.sh
./scripts/sh/lint.sh
./scripts/sh/check-semantics.sh
./scripts/sh/verify.sh verification-tests
```

- `preflight`는 선언된 단계, 필수 파일, 합성 입력 해시와 실제 소스를 대조한다.
- `check-architecture.sh`는 Cargo 의존성과 Java 바이트코드를 검사한다.
- `check-version.sh`는 시험용 Cargo 선언, 태그 순서와 ZIP 식별값을 대조한다.
- `check-licenses.sh`는 두 엔진의 고정 원본과 승인 범위 예제를 검사한다.
- `lint.sh`는 워크플로, 셸, Python, JavaScript, Markdown, SVG와 HTML을 검사한다.
- `check-semantics.sh`는 합성 입력, 독립 정수 계산과 참조 실행 결과를 대조한다.
- `verification-tests`는 버전, Red, 커버리지, 린트, 화면과 인수 검사를 시험한다.

0단계의 `quality-gate`는 앞선 여섯 작업의 결과와 커밋, 단계, 실행 종류,
정책 해시와 검사 수를 대조한다. `.ci-results/`에서 판정과 진단을 확인한다.
각 작업의 `counts`에는 검사별 건수를 저장한다. 전체 건수와 함께 개별 항목도 대조해
한쪽의 누락과 다른 쪽의 중복이 합계에서 가려지지 않도록 한다. 서로 다른 작업의
건수는 합산하지 않는다.

[입력 기준](../tests/fixtures/smoke.toml)에 고정한 바이트와 레지스터를 확인하고,
Capstone의 역어셈블 결과를 CSV와 대조한다. [산술 기대값](../tests/fixtures/step-values.csv)은
명세 판본·항목을 기록한다. `integer-spec`은 명세 기반 정수 계산이다.
Unicorn과 QEMU는 같은 계통으로 센다. 필수 10개 형식에서 참조 시험은 총 4,416건이다.
`ADD EAX,0x20`에는 하위 32비트가 `0xffffffe0`인 입력도 포함한다.

## 디렉터리와 변경 기준

- [scripts/sh](../scripts/sh/verify.sh)는 로컬과 CI가 공유하는 진입점이다.
- [scripts/python](../scripts/python/checks.py)은 검증 규칙과 실행 순서를 관리한다.
- [scripts/java](../scripts/java/ArchiveMetadata.java)는 ZIP의 속성을 JDK로 판독한다.
- [scripts/js](../scripts/js/links.mjs)는 문서 링크 검사와 Node 도구를 관리한다.
- `tests/python/`과 `tests/js/`는 언어별 시험을, `tests/fixtures/`는 공용 입력을 담는다.
- [ci](../ci/stage.toml)는 단계, 계층, 출처와 도구 설정을 담는다.
- [.cargo/config.toml](../.cargo/config.toml)은 공통 Cargo 명령을 정의한다.
  rustup이 자동으로 읽는 `rust-toolchain.toml`은 루트에 둔다.
- `.cargo/local/`, `.ci-tools/`, `.venv/`와 `scripts/js/node_modules/`는
  다시 설치할 수 있는 로컬 도구 경로다.

검증표를 고칠 때는 명세 근거와 기존 결과의 차이를 기록하고 입력 해시를 검토한다.
검사기는 기대값을 자동으로 갱신하지 않는다. 실제 제품 모듈을 추가하는 변경에는
[다음 단계에 필요한 검사](implementation-plan.ko.md#단계별-필수-작업)를 함께 도입한다.

## 배포 차단 확인

```sh
./scripts/sh/verify.sh --event workflow_dispatch
./scripts/sh/verify.sh preflight --event tag --ref v0.1.0-rc.1
```

첫 명령은 검사를 실행하고 게시하지 않는다. 둘째 명령은 0단계에서 종료 코드 1과
`publishing requires stage 2 or higher`를 반환해야 한다.
실제 태그나 릴리스는 만들지 않는다. PR과 병합 대기열의 필수 상태 검사 이름은
`checks / quality-gate`다. [호출 작업](../.github/workflows/ci.yml)의 이름과
[재사용 워크플로](../.github/workflows/verify.yml)의 작업 이름을 합친다.
보호 규칙을 적용하기 전에 실제 PR에서 보고된 이름과 일치하는지 확인한다.
