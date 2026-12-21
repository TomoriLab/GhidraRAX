# GhidraRAX 작업 지침

## 시작할 때

- `git status --short --branch`로 기존 변경을 확인하고 작업 범위를 구분한다.
  사용자의 변경을 덮어쓰거나 요청 없이 스테이징·커밋·푸시하지 않는다.
- [구현 계획](docs/implementation-plan.ko.md)에서 변경할 기능의 통과 조건을 읽는다.
  현재 단계와 필수 작업은 [ci/stage.toml](ci/stage.toml)에서 확인한다.
- 현재 8단계는 Rust 패키지 6개와 Java 확장을 검증한다. [사용 안내](docs/usage.ko.md)에서
  각 단계의 지원 범위와 시험을 확인한다. 변경한 기능과 단계별 문서를 함께 갱신한다.
- Ghidra는 임시 프로필에서 시험한다. 승인한 x86 정적 링크는 워커의 로컬 검증용이다.
  검증 ZIP과 대응 소스를 함께 확인하고 별도 배포 승인 없이 공개하지 않는다.

## 코드 배치

- 셸 진입점은 `scripts/sh/`, Python 검사기는 `scripts/python/`,
  JavaScript 도구는 `scripts/js/`, JDK 검사 도구는 `scripts/java/`에 둔다.
  공통 규칙을 셸과 YAML에 중복 구현하지 않는다.
- Rust는 `crates/rax-*/src/` 아래에서 계층과 도메인별로 나눈다. 통합 시험은 각
  패키지의 `tests/`에 둔다. Java는 `ghidrarax.<계층>.<기능>` 경로를 사용한다.
  제품 의존성을 추가하거나 이식 범위를 바꿀 때는 출처와 검증 기준을 확인한다.
- 검사기 시험은 `tests/python/`과 `tests/js/`에 둔다. 검토한 합성 입력과 기대값은
  `tests/fixtures/`에 보관한다. 필수 테스트 목록은 `ci/stage.toml`과 함께 관리한다.
- Python 개발 의존성은 `pyproject.toml`과 `uv.lock`으로 관리한다.
  패키지 변경은 `uv add --dev`나 `uv remove --dev`를 사용한다.
  Node 도구와 잠금 파일은 `scripts/js/`에서 관리한다.
- Cargo 명령은 [.cargo/config.toml](.cargo/config.toml)에 둔다.
  Rust 전용 검사 설정은 `.cargo/ci.toml`, 안정판 선언은 루트
  `rust-toolchain.toml`에서 관리한다. 나머지 도구는 `ci/toolchains.toml`을 따른다.
- 식별자는 영어로 쓰고 주석에는 설계 이유를 적는다. 제품 의존성을 추가하기 전에는
  승인을 받는다. 로컬 캐시와 생성된 보고서는 버전 관리에서 제외한다.

## 구현과 검증

먼저 기존 진입점에서 실패를 재현한다. 고정 입력과 기대값, 실패한 단언을 기록한 뒤
최소 변경으로 같은 시험을 통과시킨다. 컴파일 실패나 테스트 미발견은 Red로 인정하지 않는다.
리팩터링 후에도 같은 기준을 적용한다.

최초 설치와 전체 검증은 Linux x86-64에서 저장소 루트를 기준으로 실행한다.
[현재 실행 안내](docs/usage.ko.md)에 설치 조건과 PR의 실패 재현 절차가 있다.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

변경에 맞는 검사부터 실행한다.

| 대상 | 명령 |
| --- | --- |
| 단계와 파일 목록 | `./scripts/sh/verify.sh preflight` |
| Rust 라이브러리 | `./scripts/sh/verify.sh rust-tests` |
| Java 확장 | `./scripts/sh/verify.sh java-tests` |
| 프로세스와 화면 | `./scripts/sh/verify.sh integration` |
| ZIP과 설치 | `./scripts/sh/verify.sh package-smoke` |
| Rust·Java 커버리지 | `./scripts/sh/verify.sh coverage` |
| Rust·Java 의존성 | `./scripts/sh/check-architecture.sh` |
| 버전과 패키지 구성 | `./scripts/sh/check-version.sh` |
| 원본과 배포 조건 | `./scripts/sh/check-licenses.sh` |
| 문서·스크립트·워크플로 | `./scripts/sh/lint.sh` |
| CPU 입력과 명령별 비교 | `./scripts/sh/check-semantics.sh` |
| 브라우저와 검사기 자체 시험 | `./scripts/sh/verify.sh verification-tests` |

## 정확성과 다음 단계

- 대상 게스트는 x86-64와 AArch64다. [이식 표](docs/engine-port-matrix.csv)와
  [합성 사례](docs/cpu-smoke-cases.csv)를 비교한다. 오류가 발생해도 실행기 출력으로
  기대값을 자동 갱신하지 않는다. 사용자 바이너리와 분석 기록을 CI에 올리지 않는다.
- 정상 완료한 이식 명령마다 Rust 계산 1회, Ghidra 실행 0회, Java 반영 1회를 확인한다.
  실제 쓰기와 보존, 미확정 사유를 구분한다. 같은 PC를 방문한 단계는 순번으로 구별한다.
- [계층 규칙](ci/architecture.toml)을 유지한다. 이식 코드는 원본 파일과 커밋,
  라이선스와 변경 범위를 [출처 목록](ci/third-party.toml)에 연결한다.
  원본 해시 일치만으로 출하를 승인하지 않는다.
- 이식 코드의 원본 고지를 소스 상단과 [라이선스 디렉터리](licenses/README.ko.md)에
  모두 유지한다. 출처와 변경 범위, 전문을 갱신하면 설치 ZIP과 워커 대응 소스 ZIP의
  동일 경로에 같은 고지가 포함되는지 검사한다.
- 제품 PR의 시험과 지정 단언은 [ci/red.toml](ci/red.toml)에 기록한다. 새 모듈의
  골격과 구현은 서로 다른 커밋으로 검증한다. 기존 동작은 기준 커밋에서 재현한다.
- 기능과 검사, 워크플로와 단계별 문서를 함께 관리한다. 단계만 올리거나 검사 대상을
  줄이지 않는다. 도입한 모듈의 각 커버리지 지표가 100%여야 한다.
- 작업을 마칠 때 변경 경로와 실행한 명령, 실제 결과와 미검증 범위를 보고한다.
  로컬 검사, GitHub 호스팅 러너, 제품 실행과 배포 판정을 구분한다.
