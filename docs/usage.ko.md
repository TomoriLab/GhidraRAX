# GhidraRAX 사용과 검증

현재 [검증 단계](../ci/stage.toml)는 **8**이다. 제품 버전은 `0.1.0-dev`,
통신 규약과 저장 스키마는 각각 `1`이다. Linux x86-64에서 Ghidra 12.2와
로컬 Rust 워커를 사용한다. GPUI Inspector는 필요한 경우에만 연다.

## 단계별 문서

| 단계 | 기능과 검증 범위 |
| --- | --- |
| [0](stage-0.ko.md) | 검사기, 시안과 합성 입력 |
| [1a](stage-1a.ko.md) | 비트 마스크와 명령 계약 |
| [1b](stage-1b.ko.md) | 도메인 경계, 세션과 화면 연결 |
| [2](stage-2.ko.md) | 선택 실행, x86-64와 AArch64 이식 경로 |
| [3](stage-3.ko.md) | 함수, 제어 흐름과 분기 근거 |
| [4](stage-4.ko.md) | 호출 규약, 스텁, 메모리, 감시점과 복원 |
| [5](stage-5.ko.md) | 이름·주석·반환 타입 검토와 Undo |
| [6](stage-6.ko.md) | 제한된 입력 범위에서 경로 비교 |
| [7](stage-7.ko.md) | 가상 Linux ELF 실행과 참조 대조 |
| [8](stage-8.ko.md) | 기록 검색, 재생, 두 프로그램 비교와 보고서 |

## 단계별 로컬 검사 기록

2026년 12월 21일 각 단계를 처음 통과한 시점의 시험 수다. 1a는 9개 작업,
1b부터는 12개 작업을 실행했다. 각 단계에서 측정한 제품 모듈의 커버리지 지표는
모두 100%였다. 표의 시험 수는 당시의 값이며 이후 추가한 회귀 시험은 현재
[검증 목록](../ci/stage.toml)과 최신 보고서에서 확인한다.

| 단계 | Rust 시험 | Java 시험 | 통합 검사 |
| --- | ---: | ---: | ---: |
| 1a | 16 | 도입 전 | 도입 전 |
| 1b | 38 | 17 | 22 |
| 2 | 60 | 41 | 24 |
| 3 | 60 | 45 | 24 |
| 4 | 76 | 63 | 24 |
| 5 | 76 | 74 | 24 |
| 6 | 85 | 79 | 24 |
| 7 | 108 | 82 | 26 |
| 8 | 109 | 89 | 26 |

단계별 시험 수는 합산하지 않는다. 각 단계가 앞 단계의 시험도 실행하기 때문이다.
통합 검사는 화면과 프로세스 동작을 검사하며 Rust·Java 단위 시험과 집계 기준이 다르다.

## 빌드와 실행

호스트에서 Git, curl, tar, xz, dpkg-deb, binutils, C 컴파일러, rustup,
uv 0.14.0, Python 3.13~3.15, Node.js 26.15.1, npm, xmllint와 llvm-mc를
준비한다. GPUI에는 XCB, xkbcommon, Wayland, Vulkan, fontconfig, OpenSSL
개발 파일이 필요하다. 화면 시험은 Xvfb, Weston, xdotool, xclip, Mesa의
lavapipe, DejaVu와 Noto CJK 글꼴을 사용한다. 브라우저와 호스트 의존성은
[워크플로][workflow]의 설치 목록과 [고정 버전][tools]을 참고한다.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

첫 명령은 도구와 참조 파일을 준비한다. Python 패키지는 루트의
`pyproject.toml`과 `uv.lock`을 사용한다. 안정판 Rust 1.100.1로 제품을 빌드하고
별도 nightly로 분기 커버리지를 측정한다. Gradle Wrapper는 JDK 25로 실행한다.
합성 ELF의 QEMU 시험에는 격리 가능한 Bubblewrap 또는 Docker가 필요하다.
지정한 Debian Ghidra가 없는 환경에서는 설치 시험용 Docker도 필요하다.

전체 검사는 `extension/dist/`에 검증 ZIP을 만들고 별도 프로필에 설치한다.
공식 Ghidra 12.2와 Debian `12.2+ds3-1`에서 플러그인 검색, CodeBrowser 실행과
주소 이동을 확인한다. 테스트는 사용자 설정과 프로젝트를 변경하지 않는다.

직접 시험하려면 별도 Ghidra 프로필의 **File → Install Extensions**에서
`GhidraRAX-0.1.0-dev-ghidra12.2-linux_x86_64.zip`을 추가하고 다시 시작한다.
CodeBrowser에서 새 플러그인 설정을 열어 **GhidraRAX**를 활성화한다.
검증한 ZIP과 `.ci-results/sources/`의 워커 대응 소스 ZIP은 한 쌍이다.
[사용자 승인 범위][review]는 워커에만 정적으로 연결한 구성의 로컬 시험까지다.

## 첫 실행

1. Listing에서 지원하는 명령을 온전히 선택한다. 우클릭 메뉴의
   **GhidraRAX → Emulate Selection**을 누른다.
2. **Inputs**에서 값을 지정하고 **Apply and reset**을 누른다. **Step**은
   한 명령, **Run**은 정지 조건까지 진행한다. 미확정 비트는 `?`로 표시한다.
3. 실행 표를 선택하면 **Step evidence**에서 바이트와 쓰기, 마스크와 사유를
   확인할 수 있다. **Changes since entry**는 진입 시점과 비교한다.
   **Go to Listing**을 눌러야 원본 주소로 이동한다.
4. **Inspector**에서 방향키로 한 단계씩, Page Up·Down으로 32단계씩 이동한다.
   Home은 첫 단계, End는 현재 실행의 최신 단계로 이동한다.
   P는 분기 근거, Tab은 근거 펼치기, Enter는 Listing 이동이다.
   C는 단계 복사, I는 빌드 정보 복사, T는 밝은 테마와 어두운 테마 전환,
   Esc는 창 닫기다.
5. **About**에서 빌드 정보와 지원 범위를 확인한다. 저장할 기록은
   **Records**에서 직접 선택한다.

## 판정과 보고서

`./scripts/sh/verify.sh`의 로컬 필수 작업은 12개다. 주요 결과는
`.ci-results/`에 남는다. 개별 검사만 실행하면 이전 종합 판정이 지워진다.

| 파일 | 확인 항목 |
| --- | --- |
| `quality-gate.json` | 단계, 빌드와 소스 식별자, ZIP 해시, 공개 배포 상태 |
| `coverage.json` | Rust 모듈별 LLVM 측정과 Java JaCoCo 측정 |
| `semantic-checks.json` | 명령 형식과 합성 대조 건수 |
| `analysis.json` | 아키텍처·기능별 정밀도와 재현율 |
| `process-reference.json` | 합성 ELF와 QEMU의 대조 결과 |
| `host-*.log` | 설치 경로, CodeBrowser와 Inspector 시험 |
| `relink.json` | 워커의 오프라인 재빌드와 수정한 AF 결과 |

동작 변경 PR에서는 [지정한 단언][red]의 실패와 통과를 실제 Git 이력에서
추가 검증한다. 모듈 골격과 구현은 서로 다른 커밋이어야 한다. 로컬의 임시
이력 시험은 실제 PR의 증명으로 쓸 수 없다. 문서와 코드의 의존 경계는
[계층 규칙][layers]과 [구현 계획][plan]을 따른다.

**About → Licenses**에는 두 이식물의 저작권자와 전문 경로가 있다.
원본 고지는 Rust 소스와 [라이선스 디렉터리](../licenses/README.ko.md)에 보존한다.
설치 ZIP과 워커 대응 소스 ZIP은 `THIRD_PARTY_NOTICES`와 `licenses/`를 공유한다.
`pathfinder_geometry`와 `seahash`의 저작권 자료를 보완한 경위는
[보완 목록](../ci/cargo-notices.toml)에서 확인한다.

가상 화면 결과와 실제 KDE Plasma 인수는 구분한다. 별도 X11·Wayland 세션의
한글 입력, 배율과 포커스 복귀는 사람이 확인해야 한다. 수동 인수의 환경과
승인자 설정은 [인수 절차][acceptance]에서 확인한다. 현재 개발판은 태그 게시를
차단한다. 워크플로에 공개 배포 권한이 없다.

[workflow]: ../.github/workflows/verify.yml
[tools]: ../ci/toolchains.toml
[review]: ../ci/third-party.toml
[red]: ../ci/red.toml
[layers]: ../ci/architecture.toml
[plan]: implementation-plan.ko.md
[acceptance]: implementation-plan.ko.md#인수-기록-제출과-검증
