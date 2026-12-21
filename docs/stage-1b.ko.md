# 1b 단계 실행과 검증

이 문서는 통신 시험을 도입한 시점의 기록이다. 현재 실행 방법은
[사용 안내](usage.ko.md), 실제 게스트 실행은 [2단계](stage-2.ko.md)를 참고한다.

이 단계에서는 Ghidra 도킹 패널에서 Rust 워커와 GPUI Inspector를 연결한다.
선택한 주소를 시작점으로 삼아 두 개의 합성 레지스터에 XOR을 적용한다.
`fixture`로 표시한 결과는 플러그인의 통신과 복원을 확인하는 시험 자료다.
실제 게스트 명령을 검증하는 단계는 [선택 실행](implementation-plan.ko.md#실행-경로와-증거)이다.

## 모듈 경계

| 기능 | Rust | Java의 `ghidrarax` 패키지 |
| --- | --- | --- |
| 값·명령·세션 불변식 | `rax-core/src/domain` | `domain.value`, `domain.session` |
| 확정된 단계의 근거 | `rax-analysis/src/domain` | 읽기 전용 결과만 표시 |
| 실행과 저장 순서 | `rax-application/src/application` | `application.execution` |
| 메시지 형식 | `rax-protocol/src/transport` | `infrastructure.ipc` |
| 워커와 실행기 | `rax-worker/src/infrastructure` | `infrastructure.guest` |
| 화면과 검토 위치 | `rax-ui/src/presentation` | `presentation.execution` |
| 구성 요소 조립 | `rax-worker/src/bootstrap` | `bootstrap` |

[허용된 의존 방향](../ci/architecture.toml)을 Cargo 메타데이터와 JAR의
`jdeps` 결과로 검사한다. Java 도메인과 응용 코드는 `java.base`만으로 컴파일한다.
Rust 도메인에서는 GPUI, IPC 코덱, 파일이나 워커를 참조하지 않는다.

## 환경과 명령

[공통 도구](stage-0.ko.md#처음-실행할-때)를 설치한 Linux x86-64에서 실행한다.
Gradle Wrapper는 JDK 25를 사용한다. 가상 화면 검증에는 Xvfb, Weston, xdotool,
Mesa Vulkan 소프트웨어 드라이버, DejaVu 글꼴이 필요하다. GPUI 빌드에는
XCB, xkbcommon과 Wayland 개발 파일이 필요하다. `objcopy`는 binutils에 들어 있다.
도구와 호스트의 고정 버전은 [도구 목록](../ci/toolchains.toml)에 있다.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

전체 검사는 각 단계의 결과를 대조한 뒤 설치용 구조를 갖춘 검증 ZIP을 빌드한다.
개발자 개인 Ghidra 프로필에는 설치하지 않는다. 다음 명령은 개별 검사용이다.

```sh
./scripts/sh/verify.sh rust-tests
./scripts/sh/verify.sh java-tests
./scripts/sh/verify.sh integration
./scripts/sh/verify.sh coverage
./scripts/sh/verify.sh package-smoke
```

- `integration`은 소켓 단절, 잘못된 빌드, 권한 없는 요청, 그래픽 실패와 자식 회수를
  검사한다. X11과 Wayland에서 실제 프레임 표시와 재열기를 확인한다.
- `coverage`는 임시 경로에 빌드한 Rust 모듈별 LLVM 수치와 공식판 JVM의 JaCoCo
  수치를 검사한다. 각 지표의 미실행 수가 0이어야 한다.
- `package-smoke`는 별도 빌드 ID를 부여하고 ZIP의 해시와 실행 권한을 확인한다.
  Ghidra의 `SecureZipExtractor`로 임시 프로필에 풀어 플러그인을 불러온다.
  `ProgramDB`와 `PluginTool`을 사용하고 이동 요청은 `GoToService` 대역으로 확인한다.
  시험이 끝나면 프로필과 이 플러그인이 띄운 자식만 정리한다.

## 실행 순서와 장애 복원

워커가 확정한 단계만 두 화면에 게시한다. `Step`으로 한 단계씩 진행하거나
`Run`으로 여러 단계를 한 번에 저장한다. 저장 응답이 사라지면 묶음의 처음과 끝
순번으로 저장 여부를 조회한다. 저장이 거부되면 Java가 게스트를 복원하고 워커가
마지막 확정 순번과 PC를 다시 확인할 때까지 다음 명령을 막는다.

Inspector에서 방향키로 행을 검토한다. Enter와 더블클릭은 선택한 단계의 주소로
이동하고 End는 최신 단계로 돌아간다. 과거 실행의 행을 고정해도 현재 실행의
카운터는 바뀌지 않는다. 이전 프로그램이나 다른 실행으로 이동하는 요청은 거부한다.

## 결과 확인

`.ci-results/quality-gate.json`은 모듈별 측정값과 설치한 ZIP의 빌드 ID,
SHA-256을 포함한다. `coverage/html/index.html`과 `coverage/java/index.html`에서
미실행 경로를 확인한다. `host-*.log`와 `profiles-*.json`은 호스트와 창별 증거다.

동작 변경 PR에서는 [실패 재현 설정](../ci/red.toml)에 지정한 모듈별 골격을
이력에서 읽는다. PR 기준, 골격, 구현의 조상 관계를 확인하고 동일한 시험 코드로
실패와 통과를 재현한다. 실패 시험을 구현 커밋과 합치면 이 검사를 통과할 수 없다.
일반 검증은 12개 작업, 동작 변경 PR은 13개 작업을 실행한다.
필수 상태 검사 이름은 `checks / quality-gate`다. 공개 배포 권한은 부여하지 않는다.
