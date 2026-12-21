# GhidraRAX 구현 계획

**GhidraRAX는 Unicorn과 QEMU에서 선별한 명령 연산을 Rust로 이식한다.** 첫 배포 `0.1.0`에서는 x86-64와 AArch64의 [필수 인코딩 10개](#첫-배포의-이식-대상)를 Rust가 직접 계산한다. Java는 Ghidra의 디코딩과 게스트 상태 관리를 맡는다.

사용자는 Ghidra의 Swing 도킹 패널에서 실행하고 별도 GPUI 창에서 상세 기록을 검토한다. [Hex-Rays Assist](https://docs.hex-rays.com/add-ons/assist/overview)의 에뮬레이션과 프로그램 분석·편집 기능을 참고한다. 모든 분석과 기록 저장은 로컬에서 처리한다.

| 사용자가 하려는 일 | 화면 | 책임 |
| --- | --- | --- |
| 선택 영역 실행, 한 단계 진행, 취소, 입력 수정 | Ghidra CodeBrowser · Swing | Listing과 Decompiler를 유지한다. 선택 범위와 다음 PC, 정지 이유, 마지막 변경을 보여 준다. |
| 실행 경로 검토, 레지스터·메모리 변화와 분기 근거 확인 | GhidraRAX Inspector · Rust GPUI | 같은 실행의 기록을 탐색한다. 필요한 단계만 조회하고 사용자가 요청할 때 원래 Listing으로 이동한다. |
| 프로그램에 이름·타입·주석 적용 | Ghidra · Swing | 변경 전후 값을 확인하고 선택한 항목을 트랜잭션으로 반영한다. |

Ghidra 12.2의 [ComponentProvider](https://ghidra.re/ghidra_docs/api/docking/ComponentProvider.html)는 도킹할 Swing `JComponent`를 반환한다. GPUI의 [`run_embedded`](https://docs.rs/gpui/latest/gpui/struct.Application.html#method.run_embedded)는 외부 이벤트 루프에서 앱의 수명을 관리한다. Swing 도킹을 직접 제공하지 않으므로 첫 배포에서는 [독립 창](https://docs.rs/gpui/latest/gpui/struct.WindowOptions.html)을 쓴다. 상세 창을 한 번도 열지 않아도 구간 실행을 끝낼 수 있어야 한다.

[도메인 주도 설계와 계층 구조](#도메인-주도-설계와-계층-구조)를 기준으로 실행 규칙과 화면, 통신을 분리한다. 0단계부터 의존성 검사와 [린팅 검증](#린팅-검증)을 도입하고 첫 제품 코드부터 테스트 주도 개발(TDD)을 적용한다. **[정확성 검증](#정밀성과-엄밀성-보장-기준), 계층 규칙, 린팅과 필수 테스트를 통과하고 [도입된 배포 모듈](#단계별-필수-작업)의 각 커버리지 지표가 100%여야 병합과 배포를 허용한다.** PR과 릴리스는 [GitHub Actions CI/CD](#github-actions-cicd)에서 [단계별 필수 작업](#단계별-필수-작업)을 공유한다. [버전 관리](#버전-관리)는 0단계에 도입하고 첫 배포는 `0.1.0`을 목표로 한다.

**현재 구현은 [8단계](stage-8.ko.md), 제품 버전은 `0.1.0-dev`다.** [사용 안내](usage.ko.md)에 설치와 검증 방법, 단계별 지원 범위를 정리했다. [1a](stage-1a.ko.md)의 비트 연산과 [1b](stage-1b.ko.md)의 통신 시험을 거쳐 [선택 실행과 이식](stage-2.ko.md), [함수 분석](stage-3.ko.md), [CPU 세션](stage-4.ko.md), [변경 검토](stage-5.ko.md), [경로 분석](stage-6.ko.md), [가상 Linux](stage-7.ko.md), [기록과 보고서](stage-8.ko.md)를 연결했다.

[검증 목록](../ci/stage.toml)은 Rust 패키지 6개와 Java 확장에 적용한다. [0단계 검사](stage-0.ko.md)의 합성 자료와 시안, 실제 CodeBrowser에서의 명령 실행과 위치 이동을 각각 확인한다. 이 문서의 배포 목표와 현재 구현의 범위는 다르다. 로컬 검증을 통과해도 실제 PR 이력, GitHub 호스팅 러너, KDE 인수와 [출시 조건](#정확성-검사와-배포-차단)은 별도 확인이 필요하다.

## 정밀성과 엄밀성 보장 기준

**어떤 바이트를 어떤 조건에서 실행했고 결론을 뒷받침하는 증거가 무엇인지 확인할 수 있어야 한다.** 보장 범위는 시험한 명령 형식, 실행 문맥, 입력 조건과 도구 버전으로 한정한다. 코드 커버리지 100%와 [명령별 정확성](#명령별-정확성-검증)은 각각 검사한다.

[x86-64의 보조 캐리 플래그 오류](#산술-경계값과-보조-캐리-플래그)는 2단계의 필수 회귀 시험이다. Ghidra 12.2에서는 `SUB EAX,ECX`로 0에서 1을 빼면 목적지 값은 맞아도 `AF`가 이전 값으로 남을 수 있다. [후속 명령 시험](#플래그를-읽는-후속-명령)에서 관측한 차이를 바탕으로 Rust 이식 경로의 `AF`와 `LAHF`가 읽은 결과를 함께 검증한다.

### 기록과 결론의 구분

| 판단할 대상 | 확정할 수 있는 내용 | 확인할 근거 |
| --- | --- | --- |
| 실행 기록 | 워커가 해당 단계까지 저장했다. | `StepRef`, 바이트와 문맥, 실행 전후 상태, 저장 확인 순번 |
| 명령 결과 | 명세가 정한 출력 비트와 부수 효과가 해당 입력에서 검증된 규칙을 만족한다. | 명령 형식, 유효 비트, 적용 규칙과 검증 버전 |
| 분석 결론 | 확인한 범위에서만 결론을 내린다. 한 경로의 관측으로 모든 입력의 동작을 단정하지 않는다. | 원본 주소 또는 근거 단계, 추론 과정, 가정, 조사 범위와 반례 |

분석 결과에는 **직접 읽음**, **실행 관측**, **계산**, **추정** 중 근거의 종류를 표시한다. 파일의 원래 바이트와 로드·재배치·편집 후 메모리 바이트를 구별한다. 에뮬레이터에서 관측한 동작에는 실행 조건이 붙는다. 디컴파일러가 붙인 타입이나 이름은 추정으로 시작한다.

가정한 값이나 스텁에 의존하면 파생 결과에도 **가정 사용**을 표시한다. 입력의 영향을 받지 않는다는 근거가 있을 때만 그 의존성을 지운다. 근거가 없거나 서로 충돌하면 해당 결론을 보류한다. 시간 한도에 도달하면 조사한 범위와 남은 범위를 함께 표시한다. 예를 들어 한 번의 실행에서 분기가 성립했다면 ‘이 입력에서 성립’까지 보고하고 반대 경로의 도달 가능성은 열어 둔다.

## 도메인 주도 설계와 계층 구조

도메인 주도 설계(Domain-Driven Design, DDD)의 [계층형 아키텍처(Layered Architecture)](https://www.domainlanguage.com/wp-content/uploads/2016/05/DDD_Reference_2015-03.pdf#page=17)를 적용한다. **도메인은 실행을 허용할 조건을 정하고 응용 계층은 실행 절차를 조율한다.** 화면이나 저장 방식이 바뀌어도 실행 규칙은 유지한다. [논리 계층과 배포 단위](https://learn.microsoft.com/en-us/dotnet/architecture/microservices/microservice-ddd-cqrs-patterns/ddd-oriented-microservice)를 구분해 기존 계획의 JVM, 워커, Inspector 세 프로세스를 유지한다.

### 도메인 경계

[바운디드 컨텍스트](https://martinfowler.com/bliki/BoundedContext.html)는 같은 용어와 규칙을 공유하는 범위다. GhidraRAX에서는 실행, 분석, 편집으로 나눈다. 각 영역은 독립된 프로세스를 요구하지 않는다.

| 영역 | 결정할 사항 | 다른 영역과 주고받는 정보 |
| --- | --- | --- |
| 실행 세션 · 핵심 도메인 | 어떤 명령을 수락할지, 어디까지 실행 결과로 확정할지, 언제 멈출지 결정한다. | Ghidra에서 고정한 프로그램과 입력을 받고 확정한 단계와 정지 사유를 내보낸다. |
| 기록 분석 | 확정된 기록에서 분기 조건, 값의 출처, 문자열과 타입 후보를 찾는다. | 읽기 전용 관측값을 받아 근거 단계가 붙은 분석 결과를 반환한다. 실행을 직접 재개하거나 원본을 편집하지 않는다. |
| 프로그램 편집 | 어떤 변경을 사용자가 승인했는지, 지금도 그 변경을 적용해도 되는지 판단한다. | 분석 근거와 사용자가 선택한 변경을 받는다. 실제로 반영되면 변경된 프로그램의 식별자와 변경 번호를 알린다. |

예를 들어 `CMP`가 `ZF`를 설정하고 `JZ`가 분기한 경우 실행 영역은 두 명령의 결과를 확정한다. 분석 영역은 두 단계를 연결해 분기 근거를 만든다. 사용자가 이 근거를 주석으로 남길 때만 편집 영역에서 별도 변경을 시작한다.

### 공통 용어와 불변식

[공통 언어](https://martinfowler.com/bliki/UbiquitousLanguage.html)는 화면, 테스트, 코드에서 같은 뜻으로 쓴다.

| 용어 | 식별자 또는 값 | 지켜야 할 규칙 |
| --- | --- | --- |
| 프로그램 기준점 | `ProgramRevision` | 열린 프로그램의 인스턴스 ID와 Ghidra 변경 번호를 묶는다. 이름과 주소가 같아도 다른 인스턴스의 결과를 가져다 쓰지 않는다. |
| 세션 | `SessionId` | 프로그램 기준점, 언어, 시작 문맥과 선택 범위를 고정한다. 범위나 기준점이 바뀌면 새 세션을 연다. |
| 실행 | `RunId` | 초기 입력을 고정한 한 번의 시도다. 일시 정지 후 이어서 실행할 때는 ID를 유지한다. 초기화·재실행·과거 체크포인트 복원은 새 ID를 한 번만 발급한다. |
| 단계 참조 | `StepRef` | 세션 ID, 실행 ID와 1부터 시작하는 순번을 묶는다. 같은 주소를 반복 방문해도 구분하며 화면 행 번호는 저장하지 않는다. |
| 명령 요청 | `RequestId` | 사용자 동작 하나에 부여한다. 같은 동작의 재전송과 그 동작에서 파생된 명령·묶음은 이 ID를 유지한다. 사용자가 `Step`을 두 번 누르면 요청도 두 개다. |
| 저장 묶음 | `BatchKey` | 세션·실행·요청 ID와 연속된 첫 순번·끝 순번으로 [저장 단위](#재전송과-중복-판정)를 구분한다. PC가 같은 두 단계도 순번이 다르다. |
| 세션 버전 | `SessionVersion` | 저장소에 상태 변경을 반영할 때 증가한다. 단계가 늘지 않는 취소 요청에도 버전은 바뀐다. Ghidra의 변경 번호와 구분한다. |
| 값과 확정 범위 | `MaskedValue` | 비트 폭, 값, 확정 마스크와 [미확정 범위별 사유](#미확정-입력-판정)를 함께 갖는다. 미확정 비트를 0으로 간주하지 않는다. 입력 누락과 명세상 미정의는 값과 마스크가 같아도 다르게 처리한다. |

[애그리거트](https://martinfowler.com/bliki/DDD_Aggregate.html)는 함께 일관성을 지켜야 하는 상태를 묶는다. 각 영역의 상태 변경은 해당 애그리거트 루트의 메서드를 거친다.

| 루트 | 함께 지키는 규칙 | 경계 밖에 두는 데이터 |
| --- | --- | --- |
| Rust `ExecutionSession` | 활성 실행은 세션당 하나다. 현재 실행의 연속된 단계만 확정한다. 취소가 확정된 실행은 늦게 온 완료 응답으로 다시 열지 않는다. | 전체 실행 기록, 게스트 메모리와 체크포인트 본문은 별도로 두고 마지막 확정 순번과 참조만 보관한다. |
| Java `ChangeSet` | 같은 프로그램 기준점에 속한 변경만 묶는다. 대상·이전 값·새 값 중 하나라도 바뀌면 승인이 무효다. 이미 적용한 변경을 다시 쓰지 않는다. | Swing 선택 상태, Ghidra `Program` 객체, 트랜잭션 핸들은 포함하지 않는다. |

분석 결과 `Finding`은 불변 값이다. [근거의 종류](#기록과-결론의-구분), 결론, 전제와 적용 범위, 사용한 규칙의 버전을 담는다. 동적 근거는 하나 이상의 `StepRef`로, 정적 근거는 `ProgramRevision`과 주소 공간·바이트 범위로 연결한다. 재검증 시 이전 결론을 덮어쓰지 않고 새 근거와 결과를 연결한다. 기록을 읽거나 필터를 바꾸는 데 세션 루트의 변경 권한은 필요하지 않다.

### 네 계층의 책임

| 계층 | GhidraRAX에서 맡는 일 | 의존성 규칙 |
| --- | --- | --- |
| 표현 · Presentation | Swing과 GPUI가 입력을 받고 상태를 표시한다. 검토 행과 스크롤을 관리한다. | 로컬 응용 인터페이스나 원격 호출용 어댑터로 요청한다. 세션 상태를 직접 바꾸지 않는다. |
| 응용 · Application | 선택 실행, 한 단계 진행, 취소, 기록 조회, Listing 이동, 변경 적용의 순서를 조율한다. | 도메인 규칙을 호출한다. 외부 실행·저장·탐색에 필요한 인터페이스를 이 계층에 선언한다. |
| 도메인 · Domain | 실행 상태 전이, 값의 확정 여부, 분석 근거와 변경 승인 조건을 판단한다. | Ghidra, Swing, GPUI, 소켓, 파일 형식과 직렬화에 의존하지 않는다. 시간과 실행 결과는 입력값으로 받는다. |
| 인프라 · Infrastructure | SLEIGH, PcodeEmulator, Ghidra 트랜잭션, IPC, 프로세스와 저장소를 연결한다. | 응용 계층이 선언한 인터페이스를 구현한다. 시작 코드에서 구현체를 주입한다. |

### 구현 모듈과 허용한 의존성

응용 로직은 워커에서 분리해 `rax-application` 라이브러리에 둔다. [Cargo 워크스페이스](https://doc.rust-lang.org/cargo/reference/workspaces.html)의 `crates/` 아래에 라이브러리 4개와 실행 파일 패키지 2개를 둔다. 화살표는 코드를 가져다 쓰는 쪽에서 참조하는 쪽으로 향한다. 프로세스 사이의 메시지 흐름은 [프로세스와 상태 관리](#프로세스와-상태-관리)에서 다룬다.

```mermaid
flowchart LR
    ui["rax-ui"] --> protocol["rax-protocol"]
    worker["rax-worker"] --> protocol
    worker --> app["rax-application"]
    app --> core["rax-core"]
    app --> analysis["rax-analysis"]
```

| Rust 크레이트 | 역할 | 직접 의존할 수 있는 내부 크레이트 |
| --- | --- | --- |
| `rax-core` | `ExecutionSession`의 상태 전이, 비트·사유 판정, 인코딩별 출력 규칙, 이식한 순수 연산과 복원 유효성 | 없음 |
| `rax-analysis` | 확정한 단계와 원본의 읽기 전용 관측값에서 근거, 의존하는 가정과 후보를 계산하는 순수 함수 | 없음 |
| `rax-application` | 실행 경로 선택, 명령 전 입력과 반환된 상태 변화 대조, 저장과 복원 조율 | `rax-core`, `rax-analysis` |
| `rax-protocol` | 전송용 데이터 구조, 프레임, 버전과 오류 코드 | 없음 |
| `rax-worker` | 워커 시작, 응용 서비스 조립, 메시지 변환, 통신·저장·자식 프로세스 관리 | `rax-application`, `rax-protocol` |
| `rax-ui` | Inspector와 워커 통신 클라이언트, 읽기 전용 화면 상태 | `rax-protocol` |

`rax-application`은 세션 저장소(`SessionRepository`), 게스트 실행(`ExecutionPort`), 주소 이동(`ListingPort`) 인터페이스를 정의한다. `rax-worker`가 저장소와 Java 어댑터를 연결한다. 응용 서비스는 `rax-core`의 지원표로 경로를 정해 이식 연산을 호출하거나 `ExecutionPort`로 Ghidra 실행을 요청한다. 두 경로의 입력과 결과는 같은 값 타입을 쓴다. 도메인에 엔진 핸들이나 C 구조체를 넘기지 않는다. `rax-protocol`은 전송 형식과 버전을 검사하며, 요청 권한은 수신 채널과 세션 상태로 판단한다.

**첫 배포에서 게스트 상태를 쓰는 주체는 Java 하나다.** Rust는 명령 전 상태를 읽기 전용으로 받아 다음 PC와 변경분을 계산한다. Java가 이를 한 번 반영하고 재조회한다. Rust의 확정 기록은 조회와 복원에 사용한다. 원본 프로그램 편집은 게스트 실행과 분리된 Java 트랜잭션에서만 수행한다.

### 엔진 이식 범위와 판정

원본 함수와 이식한 Rust 함수, 제품에서 처리한 명령을 연결할 수 있어야 한다. 외부 실행기와의 비교, FFI 호출, 명세 기반 독립 구현, 이식 코드 실행을 구분해 집계한다. **결과값이 맞아도 이식 대상 명령을 Ghidra가 대신 실행하면 실패한다.**

| 단계 | 이식 단위와 담당 | 통과 기준 |
| --- | --- | --- |
| 0 | [필수 인코딩 10개](engine-port-matrix.csv)의 독립 기대값, 출처와 배포 조건을 고정한다. | 비교기는 계산 생략·중복과 금지한 쓰기를 검출해야 한다. 같은 계통의 비교만 있거나 근거가 없는 항목을 거부한다. |
| 1a | `rax-core`에 [QEMU의 AND·OR·XOR 비트 전파와 동일 피연산자 판정](#동일-피연산자와-이식-근거)을 이식한다. | 값·마스크·미확정 사유와 입력의 동일성을 구별한다. 이 단계는 연산 이식으로만 집계한다. |
| 1b | `rax-application`과 Java 어댑터가 명령 전 상태와 변경분을 교환한다. | 시험용 실행기로 같은 PC 재방문, 다중 묶음 재전송, 취소와 저장 실패를 주입한다. 복원한 상태와 마지막 확정 기록이 일치해야 한다. |
| 2 | x86-64 8개와 AArch64 2개를 실제 `rust_port` 경로에 연결한다. | 완료한 이식 명령마다 Rust 연산 1회, Ghidra의 해당 명령 실행 0회, Java 상태 반영 1회를 확인한다. 두 아키텍처의 회귀 시험을 통과한다. |
| 4 이후 | 호출·메모리·복원까지 범위를 넓히고 Rust가 상태까지 소유하는 실행기를 별도로 검증한다. | 상태 소유권은 새 세션에서만 선택한다. 양쪽 아키텍처에서 같은 입력으로 명령별 상태, 취소·복원과 시점 비교가 일치할 때만 기본 실행기를 전환한다. |
| 7 | CPU 명령 이식과 사용자 공간 로더·게스트 ABI 구현을 별도로 관리한다. | 게스트 시스템 호출의 호스트 전달 없이 합성 ELF의 입출력·종료·오류 처리를 검증한다. |

#### 첫 배포의 이식 대상

`0.1.0`의 최소 이식 범위는 **x86-64 8개와 AArch64 2개**다. [인코딩별 검증표](engine-port-matrix.csv)는 명령 하나를 한 행에 기록한다. 바이트는 메모리 순서다. 10개 모두 `rust_port` 경로로 실행한다. 다른 레지스터 조합·접두사·메모리 형식은 별도 검증 후 등록한다. 나머지 필수 회귀 사례도 지원표에 경로를 등록하고 명세대로 검증한다.

| 아키텍처 | 바이트 | 처리할 명령 | 확인할 효과 |
| --- | --- | --- | --- |
| x86-64 | `01 c8`, `29 c8` | `ADD EAX,ECX`, `SUB EAX,ECX` | 32비트 결과를 RAX에 0 확장한다. SF·ZF·CF·OF·PF·AF를 확인한다. |
| x86-64 | `48 01 c8`, `48 29 c8` | `ADD RAX,RCX`, `SUB RAX,RCX` | REX.W와 길이 3바이트를 확인한다. 64비트 결과 전체를 RAX에 쓰고 RCX를 보존한다. SF·ZF·CF·OF·PF·AF를 확인한다. |
| x86-64 | `39 c8`, `83 f8 65`, `83 f8 64` | `CMP EAX,ECX`, `CMP EAX,0x65`, `CMP EAX,0x64` | RAX 전체를 보존하고 여섯 플래그를 갱신한다. 같은 값을 다시 쓰는 경우도 목적지 쓰기로 검출한다. |
| x86-64 | `83 c0 20` | `ADD EAX,0x20` | 즉시값 해석, RAX의 상위 비트와 여섯 플래그를 검사한다. |
| AArch64 | `00 00 01 4a` | `EOR W0,W0,W1` | W0 결과를 X0에 0 확장한다. X1과 NZCV는 유지한다. |
| AArch64 | `00 00 00 4a` | `EOR W0,W0,W0` | 같은 시점의 동일 피연산자임을 입증하면 입력이 미지정이어도 X0을 0으로 확정한다. NZCV는 유지한다. |

`case_id`는 시험의 고정 식별자다. `source_rule`은 이식할 상위 함수나 분기, 마지막 세 열은 **완료한 명령 하나**의 기대 횟수다. 표는 검증 기준이며 제품의 지원 여부는 실제 구현과 시험이 결정한다. 0단계부터 명세와 독립 어셈블러·디코더로 바이트·길이·폭을 확인한다. `rax-core` 도입 후에는 런타임 지원표를 추출해 대조한다. 같은 검증표로 제품 구현과 기대값을 모두 생성하지 않는다.

[산술 시험](#산술-경계값과-보조-캐리-플래그)의 x86-64 레지스터 덧셈·뺄셈 네 형식에는 위 표를 적용한다. AArch64 `ADDS`·`SUBS`의 32비트 `00 00 01 2b`·`00 00 01 6b`와 64비트 `00 00 01 ab`·`00 00 01 eb`는 별도 `ghidra` 경로로 등록한다. 두 폭에서 목적지, 소스 보존과 NZCV를 검사한다. 이 네 형식은 필수 이식 수에 포함하지 않는다.

#### 실행 경로와 증거

`rax-core`의 지원표가 인코딩, 피연산자와 문맥에 따라 실행 경로와 읽기·쓰기·보존·미정의 비트를 결정한다. 호출 횟수는 **정상 완료한 명령 한 건**이 기준이다. 거부한 명령은 별도로 집계한다. 디코딩이나 실행 전 검사, 저장 확인의 재전송은 명령 실행으로 세지 않는다.

| 경로 | Rust의 역할 | 해당 명령의 Ghidra 실행 | 판정 |
| --- | --- | ---: | --- |
| `rust_port` | 이식한 연산을 거쳐 다음 PC와 명령의 변경분 전체를 계산 | 0회 | Rust 계산 1회와 상태 반영 1회가 확인될 때만 이식으로 집계 |
| `ghidra` | 실행 허용 여부와 결과 검증 | 1회 | 검증된 Ghidra 실행으로 집계 |
| `ghidra_corrected` | 허용한 보완만 계산하고 반영 후 재검증 | 1회 | 별도 보완 경로로 집계 |
| `synthesized` | 사전 등록한 독립 규칙으로 입력과 무관한 결과를 계산 | 0회 | 독립 계산으로 집계하며 필수 이식 경로를 대체하지 않음 |
| `unsupported` | 실행 전 거부 | 0회 | 변경분과 확정 단계 0건 |

이식 대상은 `rust_port`로만 통과한다. 실패하면 복원하고 중단한다. 다른 실행기로 자동 전환하지 않는다. 첫 배포는 기존 여섯 크레이트에 이식 모듈을 배치한다. 새 크레이트가 필요해지면 허용 그래프·버전·계측·패키징 목록을 같은 PR에서 갱신한다.

#### 명령별 호출 증거

실행 전 `SessionId`·`RunId`·`RequestId`와 예정 순번을 묶어 명령 하나를 식별한다. 판정 시점과 PC는 대조할 입력이다. 묶음이 저장되면 확정된 순번의 `StepRef`에 연결한다. 같은 PC를 다시 방문해도 예정 순번이 다르면 별도로 센다. 요청과 응답의 중복 판정은 [전송 규칙](#재전송과-중복-판정)을 따른다.

| 관측 지점 | 완료한 `rust_port` 한 건의 증거 | 거부하는 사례 |
| --- | --- | --- |
| Rust | 등록한 이식 연산의 실제 진입·반환 한 쌍과 실행한 원본 대응 분기, 입력·변경분을 기록한다. 하위 함수 호출은 같은 계산에 연결한다. | 경로 이름만 기록, 미리 만든 결과 주입, 같은 순번의 계산 반복, 필수 분기 생략 |
| Ghidra | 세션의 모든 실행 스레드에서 명령 실행 경계와 콜백을 계측한다. 해당 순번의 실행은 0회이고 관측기가 동작한 증거가 있어야 한다. | 다른 스레드에서 대신 실행, 콜백 미설치, 기록 누락을 0회로 처리 |
| Java | 변경분 전체에 대한 반영 시작·완료 한 쌍과 개별 쓰기 목록을 수집하고 PC·값·마스크·사유를 재조회한다. | 중복 적용, 일부만 쓰고 완료, 보존한 레지스터에 같은 값 쓰기, 정의된 쓰기 누락 |

0단계에서는 계측 자료를 합성해 비교기를 시험한다. 1b에서는 시험용 실행기로 전달·복원과 관측기 누락을 확인한다. 2단계에서는 실제 확장과 워커의 각 관측 지점에서 독립적으로 수집한 사건을 실행 기록과 대조한다. Ghidra 대조 명령을 실행해 관측기 작동도 확인한다. **Rust 계산 1회, Ghidra 실행 0회, Java 상태 반영 1회**를 순번별로 요구한다. 두 명령의 계산이 각각 0회와 2회면 합계가 2여도 실패한다. 실행 전 거부와 부분 실행 후 복원은 별도 진단에 남긴다. 저장 확인 재전송과 복원 쓰기는 새 실행이나 정상 반영으로 세지 않는다.

#### 동일 피연산자와 이식 근거

QEMU의 [`fold_xor`](https://github.com/qemu/qemu/blob/d82d183997549b1c62836a19621dad1cb48fbaf5/tcg/optimize.c#L3025-L3045)에서 일반 마스크 계산과 [`fold_xx_to_i`](https://github.com/qemu/qemu/blob/d82d183997549b1c62836a19621dad1cb48fbaf5/tcg/optimize.c#L1099-L1106)의 동일 입력 분기를 구분해 이식한다. [`args_are_copies`와 `ts_are_copies`](https://github.com/qemu/qemu/blob/d82d183997549b1c62836a19621dad1cb48fbaf5/tcg/optimize.c#L285-L309)의 판정 중 같은 원본을 읽는 경우를 사용한다. 첫 배포에서는 서로 다른 임시값 사이의 복사 관계를 추론하지 않는다.

- `EOR W0,W0,W0`은 명령 직전의 같은 저장소·비트 범위·쓰기 버전을 두 번 읽는다. 입력을 구체화하지 않고 이식한 동일 입력 분기에서 0을 계산한다. 이 분기와 Rust 함수의 대응을 기록한다. 별도로 만든 0 반환 함수만 호출한 경우는 이식 실적에서 제외한다.
- `EOR W0,W0,W1`은 독립 입력의 마스크 전파식을 쓴다. 두 입력의 값이나 마스크가 우연히 같더라도 동일 입력으로 보지 않는다. 같은 주소도 중간에 쓰기가 있으면 별도 입력이다. 결과를 확정할 수 없을 때는 [미확정 입력 판정](#미확정-입력-판정)에 따라 중단한다.
- 두 형식 모두 W0 쓰기의 X0 상위 32비트 0 확장과 X1·NZCV 보존을 별도로 검사한다. 플래그 보존에는 마스크와 사유도 포함한다. x86의 `xor eax,eax`는 독립 규칙인 `synthesized`로 유지한다.

#### Java 패키지 경계

Java 확장에서는 패키지별로 아래 참조만 허용한다. [Ghidra 어댑터](https://learn.microsoft.com/en-us/azure/architecture/patterns/anti-corruption-layer)는 `Program`, `Address`, `PcodeOp`에서 인스턴스 ID와 변경 번호, 주소 공간과 오프셋, 연산과 피연산자를 읽어 `application`이 정의한 입력값으로 전달한다. 응용 서비스가 이 값으로 `domain.ProgramRevision`을 만든다. 어댑터와 화면이 사용하는 인터페이스의 매개변수와 반환형에 도메인 타입을 노출하지 않는다.

| Java 패키지 | 역할 | 직접 참조할 수 있는 내부 패키지 |
| --- | --- | --- |
| `domain` | 1단계부터 `ProgramRevision`과 선택 범위의 유효성 검사, 5단계부터 `ChangeSet`과 원본 편집 규칙 | 없음 |
| `application` | 선택 실행과 변경 검토 절차, 워커 호출·원본 적용 인터페이스와 입출력 타입 | `domain` |
| `presentation` | Swing 패널, 입력과 사용자 승인 | `application` |
| `infrastructure` | Ghidra 프로그램 접근, 에뮬레이터, 트랜잭션과 워커 통신 | `application` |
| `bootstrap` | `ProgramPlugin`이 화면과 실제 어댑터를 조립 | `presentation`, `application`, `infrastructure` |

도메인과 응용 패키지는 Ghidra JAR와 Swing 없이 [`javac --release 25 --limit-modules java.base`](https://docs.oracle.com/en/java/javase/25/docs/specs/man/javac.html)로 독립 컴파일한다. 단순 조회는 확정된 기록의 읽기 전용 사본을 사용한다. 원본 편집은 Swing에서 검토한 뒤 Java 응용 계층을 통해서만 실행한다.

### Rust 이식과 라이선스 검증

저장소 자체 코드에는 [MIT 라이선스](../LICENSE)를 유지한다. 엔진의 선택된 부분은 원본 구현과 변경 이력을 추적해 Rust로 이식한다. 공개 명세로 직접 작성하는 검증기와 가상 OS 서비스는 이식 실적으로 집계하지 않는다. 파일별 허가 조건과 결합 범위가 확인되지 않은 이식물은 검증용으로만 남긴다.

| 구현 경로 | 적용 기준 |
| --- | --- |
| 명세 기반 독립 구현 | 공개 ISA·ABI와 관측 가능한 동작을 요구사항으로 작성한다. 원본 코드·주석·생성 테이블을 복사하지 않고 Rust 코드와 독립 기대값을 작성한다. 사용한 명세와 시험 출처를 남긴다. |
| 허용적 라이선스 파일의 직접 이식 | [QEMU 11.1.4의 `tcg/tcg.c`](https://raw.githubusercontent.com/qemu/qemu/v11.1.4/tcg/tcg.c)에는 MIT 조건이 명시돼 있다. 이식할 부분과 관련 헤더·매크로·생성 코드의 조건을 확인한다. MIT 부분은 저작권과 허가문, 보증 책임 제한을 포함한 원문을 보존한다. |
| LGPL 코드의 Rust 이식 | 원본이 허용하는 버전과 실제 적용할 버전을 각각 기록한다. 첫 배포의 x86 이식물은 [LGPL 2.1 제2·4·5·6조](https://spdx.org/licenses/LGPL-2.1-or-later.html)를 기준으로 라이브러리의 수정·배포, 워커와의 결합, 고지와 재링크 가능 여부를 검토한다. [승인 자료](#라이선스-검사)가 없으면 제품에 연결하지 않는다. |
| GPL 코드의 Rust 이식 | [GPLv2 제0~2조](https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html#section0)와 [FSF의 언어 이식 설명](https://www.gnu.org/licenses/gpl-faq.html#TranslateCode)에 따라 번역·수정한 코드는 원래 조건을 따른다. GPL이 적용되는 파생물은 MIT 단독으로 배포할 수 없다. 결합된 저작물의 범위를 확인하고 저작권·라이선스·보증 관련 고지와 수정 사실·날짜를 남긴다. 바이너리 배포 시 이 프로젝트는 [제3조](https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html#section3)의 방법 중 정확히 대응하는 소스와 빌드·설치 스크립트를 함께 제공하는 방식을 택한다. |
| 기존 엔진 연동 | Rust 바인딩이나 FFI로 링크할 때는 [정적·동적 링크에 관한 FSF 해석](https://www.gnu.org/licenses/gpl-faq.html#GPLStaticVsDynamic)을 검토한다. 외부 실행 파일을 호출할 때도 [통신 방식과 결합 정도](https://www.gnu.org/licenses/gpl-faq.html#MereAggregation)를 확인한다. 프로세스 분리만으로 독립 저작물이라고 가정하지 않는다. |

[Unicorn 2.1.4 본체](https://github.com/unicorn-engine/unicorn/blob/2.1.4/README.md#license)와 [Rust 워크스페이스](https://raw.githubusercontent.com/unicorn-engine/unicorn/2.1.4/Cargo.toml)는 GPLv2를 명시한다. [Rust 바인딩](https://raw.githubusercontent.com/unicorn-engine/unicorn/2.1.4/bindings/rust/unicorn-engine/Cargo.toml)도 이 설정을 상속한다. [Python 패키지](https://pypi.org/project/unicorn/2.1.4/)의 메타데이터에는 BSD라고 적혀 있지만 이 표기만으로 함께 배포되는 네이티브 라이브러리의 조건을 판단하지 않는다.

[QEMU 라이선스](https://www.qemu.org/docs/master/about/license.html)는 GPLv2를 기본으로 하되 [파일별 조건](https://raw.githubusercontent.com/qemu/qemu/v11.1.4/LICENSE)이 다르다. 예를 들어 [`linux-user/syscall.c`](https://raw.githubusercontent.com/qemu/qemu/v11.1.4/linux-user/syscall.c)는 GPLv2 또는 그 이후 버전을 허용한다. 일부 TCG 파일의 MIT 고지를 전체 에뮬레이터에 적용하지 않는다.

[Ghidra 12.2](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/LICENSE)의 Apache-2.0 코드와 GPLv2 전용 코드를 하나의 파생물에 넣을 때는 [라이선스 비호환 문제](https://www.apache.org/licenses/GPL-compatibility.html)가 있다. GPL 이식안은 결합 범위와 허용 버전을 검토한 뒤 배포 단위를 정한다. 조건이 해결되기 전에는 기본 ZIP에 포함하지 않는다. 시험 도구를 외부에서 실행하는 경우와 엔진 코드·라이브러리를 재배포하는 경우를 구분한다.

직접 이식하는 PR마다 원본 저장소·커밋·파일·함수와 SHA-256, 관련 헤더·매크로·생성 입력, 저작권자와 파일별 고지, 이식 범위와 수정일을 남긴다. 대응하는 Rust 모듈과 호출 시험, 링크 방식과 배포 파일을 [라이선스 검사](#라이선스-검사)에서 대조한다. 별도 시험용 소스가 제품에 자동으로 편입되지는 않는다.

- [QEMU 11.1.4의 `tcg/optimize.c`](https://github.com/qemu/qemu/blob/d82d183997549b1c62836a19621dad1cb48fbaf5/tcg/optimize.c)에서 MIT 고지를 보존하고 `fold_and`, `fold_or`, `fold_xor`의 데이터 비트 전파식과 [동일 피연산자 분기](#동일-피연산자와-이식-근거)를 이식한다. `fold_xx_to_i`와 입력 동일성 판정에 필요한 원본 함수의 사용 범위를 함께 기록한다. 내부 임시값의 부호 확장을 게스트 레지스터의 쓰기 규칙에 그대로 사용하지 않는다.
- [Unicorn 2.1.4의 x86 플래그 보조 함수](https://github.com/unicorn-engine/unicorn/blob/8028ec436f2d9376525352dd38ed9ed6b9f6be10/qemu/target/i386/cc_helper_template.h#L42-L94)는 `compute_all_add`와 `compute_all_sub`의 플래그 계산을 이식할 때 확인할 원본이다. 원본의 [파일 고지](https://github.com/unicorn-engine/unicorn/blob/8028ec436f2d9376525352dd38ed9ed6b9f6be10/qemu/target/i386/cc_helper_template.h#L1-L18)는 버전 2 또는 이후 버전을 허용한다. 원본 고지를 보존하고 이식 모듈의 검토 기준을 `LGPL-2.1-or-later`로 정한다. `rax-core` 안에서 이식 소스와 자체 코드를 파일 단위로 구분한다. 최종 결합 범위는 링크 결과와 의존 코드를 포함해 확인한다.
- `ci/third-party.toml`에 기본 ZIP, 검증 전용 코드, 별도 배포물의 구성을 구분한다. Ghidra 본체는 별도 설치하며 확장 ZIP에 동봉하지 않는다. 제품에 포함할 권리와 소스 제공 등 배포 조건이 확인되지 않으면 해당 모듈의 출하를 보류한다. 필수 대상을 제외하거나 다른 실행기를 대신 호출해 이식 완료로 처리할 수 없다.

## 구현 순서와 통과 조건

0단계에서 검사 체계를 갖추고 **첫 배포 `0.1.0`에는 1·2단계와 [필수 인코딩 10개의 Rust 실행](#첫-배포의-이식-대상)을 포함한다.** 각 단계의 통과 조건은 구현 전에 실패하는 테스트로 작성한다. `tests/fixtures/`에 언어·호출 규약별 입력과 결과, 실패와 복구 사례를 둔다. 1단계는 메모리 저장소와 시험용 실행기로 확정·복원 규칙을 검증한 뒤 기록 한 건으로 Swing → Rust → GPUI → Listing 왕복을 확인한다. 2단계에서는 Rust 이식 경로와 Ghidra 어댑터를 연결해 같은 시험을 반복한다.

| 순서 | 구현 범위 | 통과 조건 |
| --- | --- | --- |
| 0. 계층 규칙과 CI/CD 기반 | 의존성 허용 목록, 출처와 배포 조건, 명령별 기대값과 비교기, 버전 규칙, TDD·린팅·커버리지 검사와 배포 연습 | 시안 두 개의 오류와 경고를 0건으로 유지한다. 이식 표의 누락, 잘못된 분기와 중복 실행 기록을 거부한다. 새 모듈에서 [Red를 재현](#동작-하나를-변경하는-순서)하고 잘못된 기준이나 변경된 테스트를 거부한다. 금지한 의존성, 린팅 위반, 미실행 분기, 빈 보고서, 버전 불일치와 다른 커밋의 ZIP도 거부한다. 비교기는 [오류를 넣은 자료](#명령별-정확성-검증)를 모두 검출해야 한다. 초기 모듈 단독 검사, 단계 하향 거부와 제품 코드 부재 시 배포 차단을 시험한다. |
| 1. 세션과 두 화면 연결 | `ExecutionSession`, 응용 서비스, 메모리 저장소, Rust 이식 연산과 변경분 전달, Swing과 GPUI를 연결하는 워커와 설치 ZIP | 실행 16의 요청은 실행 17에 영향을 주지 않는다. 같은 요청의 여러 묶음과 중복 응답을 구별하고 [저장 실패와 응답 유실](#저장-실패와-응답-유실)을 구분한다. [상세 창을 다시 열면](#상세-창-다시-열기) 한 창에서 같은 실행과 검토 위치를 복구하고 Enter로 이동한다. [접이식 실행 내역](#접이식-실행-내역)과 Inspector에 같은 값, 마스크, 미확정 사유와 근거가 표시된다. 빌드가 섞이면 해당 연결만 거부한다. |
| 2. 선택 실행 | Rust 이식 명령과 Ghidra 실행기, 주소별 문맥, 명령별 판정과 복원 | [필수 시험](#정확성-검사와-배포-차단)에서 `Step`과 `Run`의 경로·결과·정지 사유가 같다. 10개 형식의 누락, 이식 우회, 중복 실행, 명세 불일치와 잘못된 확정이 각각 0건이어야 한다. 명령 중단과 저장 실패 시 상태를 복원하고 상세 창이 멈춰도 무한 루프 취소 후 1초 안에 제어가 돌아온다. 원본은 유지한다. |
| 3. 함수 분석 | 디스어셈블리, [디컴파일](https://ghidra.re/ghidra_docs/api/ghidra/app/decompiler/DecompInterface.html), 교차 참조, 문자열, 제어 흐름 그래프 | 분기 상세의 근거를 누르면 조건을 결정한 단계를 선택한다. [분석 정밀도와 재현율](#분석-정밀도와-재현율)을 기능별로 평가한다. Listing 이동은 별도로 실행한다. 디컴파일에 실패해도 Listing에서 분석을 계속할 수 있다. |
| 4. 함수 실행과 세션 | 호출 규약, 범위별 감시점, CPU 문맥과 메모리 복원, 스택 문자열, 외부 호출 처리와 자동 함수 분석 | 세션별 쓰기를 분리한다. 감시를 켜거나 꺼도 같은 입력에서 실행 결과가 같다. 복원 후 레지스터와 메모리, 마스크와 사유가 모두 일치한다. 미지원 호출은 호출 전으로 복원한다. 시간 초과와 캐시 무효화를 구분한다. |
| 5. 분석 결과 적용 | 타입 복원, 이름과 주석 편집, 변경 전후 비교, 재디컴파일 | 근거가 유효하고 사용자가 승인한 묶음만 한 번의 Undo로 복원한다. 외부 편집과 [트랜잭션이 겹칠 때](#변경-검토와-복원)는 적용을 보류하고 다른 작업을 보존한다. 거절·충돌·오류 시 플러그인의 변경이 남지 않는다. |
| 6. 경로 분석 | 입력 출처 추적, 심볼릭 실행, 간접 분기와 경로 비교 | 제한에 걸린 경로를 도달 불가능으로 표시하지 않는다. 후보 입력을 재실행하고 경로 조건과 관측한 단계를 대조한다. |
| 7. 프로세스 실행 | Linux ELF, 게스트 ABI와 가상 OS 서비스, 표준 입출력, 시그널·스레드·모듈 | 두 아키텍처에 같은 입력을 주고 [QEMU 사용자 모드와 대조](#프로세스-실행)한다. 가상 자원만 사용하며 고정한 환경과 실행 한도에서 관측 결과를 재현한다. |
| 8. 기록과 보고서 | 바이너리별 검색, 두 프로그램 비교, 표와 그래프, Markdown 내보내기 | 같은 주소에 있는 서로 다른 프로그램의 결과가 섞이지 않는다. 각 결과에서 원래 프로그램, 주소, 실행 순번과 판단 근거를 찾고 동일 입력을 재현할 수 있다. 이전 형식의 기록을 변환하고 실패 시 원본을 보존한다. |

## 버전 관리

**개발은 `0.1.0-dev`로 시작한다.** 1·2단계를 통과하면 `0.1.0-rc.1`을 시험하고 `0.1.0`을 첫 정식 릴리스로 배포한다. Java 확장과 Rust 크레이트 6개에 하나의 [SemVer 2.0.0](https://semver.org/spec/v2.0.0.html) 버전을 적용한다.

호환성을 판단할 때는 공개한 스크립트·명령행 인터페이스, 기존 기록 읽기, 내보내기 형식과 지원 환경을 확인한다. `0.y.z`는 초기 개발 기간이므로 정식 릴리스 사이에도 MINOR가 바뀌면 호환성이 깨질 수 있다.

### 버전 결정과 변경 기록

| 변경 | `0.y.z`에서 적용할 규칙 | `1.0.0` 이후 |
| --- | --- | --- |
| 기존 사용법을 유지하는 오류 수정 | PATCH · `0.1.1` | PATCH |
| 호환되는 기능 추가나 공개 기능의 사용 중단 예고 | MINOR · `0.2.0` | MINOR |
| 공개 인터페이스 제거, 이전 기록 읽기 중단, 지원 환경 축소 | MINOR · 변경 기록에 호환성 중단 명시 | MAJOR |

- 여러 변경을 함께 배포하면 MAJOR, MINOR, PATCH 순으로 우선한다. MAJOR를 올릴 때는 MINOR와 PATCH를, MINOR를 올릴 때는 PATCH를 0으로 돌린다. 공개 인터페이스와 지원 범위를 문서화하고 이전 기록의 변환과 복구 시험을 통과하면 `1.0.0`으로 전환한다.
- 평소에는 [`CHANGELOG.md`의 `Unreleased`](https://keepachangelog.com/en/1.1.0/)에 사용자에게 달라지는 점을 적는다. 릴리스 PR에서 버전, 날짜, 호환성 변경과 이전 방법을 확정하고 루트 `Cargo.toml`과 `Cargo.lock`을 함께 갱신한다.
- Git 태그에만 `v`를 붙인다. 개발 빌드에는 태그를 붙이지 않는다. 릴리스 후보는 `v0.1.0-rc.1`부터 번호를 올린다. 정식 릴리스는 `v0.1.0`처럼 접미사를 뺀 별도 태그에서 검증한다. 다음 개발 주기에는 다음 목표 버전에 `-dev`를 붙인다. 커밋과 빌드 ID는 버전 문자열 밖에 기록한다.

### 버전별 기준값과 호환성

| 구분 | 기준값 | 사용하는 곳 |
| --- | --- | --- |
| 제품 `product_version` | 루트 `Cargo.toml`의 `[workspace.package]`에 `version`을 한 번 선언한다. | 각 크레이트가 [`version.workspace = true`](https://doc.rust-lang.org/cargo/reference/workspaces.html#the-package-table)로 상속한다. Gradle, JAR, 두 실행 파일과 ZIP 이름에 같은 값을 쓴다. |
| 대상 Ghidra `ghidra_version` | 빌드 대상의 [`application.version`](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/application.properties) · 첫 대상 `12.2` | [`extension.properties`의 `version=@extversion@`](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Extensions/sample/extension.properties)을 유지한다. [공식 빌드 스크립트](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/RuntimeScripts/support/buildExtension.gradle)가 대상 Ghidra 버전을 채운다. |
| 통신 `protocol_version` | `[workspace.metadata.ghidrarax]`의 정수, 초기값 `1` | 두 IPC 경로에 공통으로 쓴다. 필수 필드 추가나 기존 필드의 의미 변경으로 호환성이 깨지면 1을 더한다. 선택 필드는 상대가 지원하는 경우에만 쓴다. |
| 저장 형식 `schema_version` | `[workspace.metadata.ghidrarax]`의 별도 정수, 초기값 `1` | 저장한 분석 기록의 구조나 필드의 의미가 바뀌면 1을 더한다. 읽을 수 있는 형식과 변환 경로를 버전별로 관리한다. |

첫 통신·저장 형식부터 범위별 미확정 사유와 근거 종류, 실행 경로와 규칙 버전, 활성 실행과 검토 대상 ID를 포함한다. 구현 후 이 필드의 해석이 바뀌면 위 기준으로 호환성을 판정한다.

[설치기](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Project/src/main/java/ghidra/framework/project/extensions/ExtensionInstaller.java)는 대상 Ghidra 버전이 다를 때 경고를 띄우고 설치를 계속할지 묻는다. CI에서는 대상과 다른 ZIP을 거부한다. 제품 버전을 올려도 통신과 저장 형식이 그대로면 두 번호는 유지한다. `SessionVersion`은 세션의 동시 수정 검사에 쓰고 `ProgramRevision`은 열린 프로그램의 변경을 감지할 때 쓴다.

### 빌드 식별과 화면 표시

1. [`cargo metadata --format-version 1 --locked`](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html)로 잠금 파일을 확인하고 워크스페이스 멤버의 버전과 설정을 읽는다. 제품 버전은 `workspace.package.version` 한 곳에서만 가져온다. 앞 표의 네 값과 커밋 전체 SHA(`source_revision`), 호스트(`target`)를 모은다. 빌드마다 새 `build_id`를 발급해 컴파일 전에 `data/build-info.json`을 한 번 생성한다.
2. Gradle은 제품 버전을 [JAR의 `Implementation-Version`](https://docs.oracle.com/en/java/javase/25/docs/specs/jar/jar.html)에 기록하고 `Rax-Source-Revision`, `Rax-Build-Id`, `Rax-Target`, `Rax-Protocol-Version`도 함께 넣는다. 두 Rust 실행 파일은 [`CARGO_PKG_VERSION`](https://doc.rust-lang.org/cargo/reference/environment-variables.html#environment-variables-cargo-sets-for-crates)과 빌드 정보를 내장한다. 그래픽 초기화 전에 `--version`으로 이름과 제품 버전, `--build-info`로 같은 JSON을 출력할 수 있어야 한다.
3. [ZIP 파일명](https://docs.gradle.org/current/dsl/org.gradle.api.tasks.bundling.Zip.html)은 `GhidraRAX-0.1.0-ghidra12.2-linux_x86_64.zip` 형식으로 한다. 마지막 부분은 설치할 호스트다. 같은 ZIP으로 두 게스트를 분석한다. 최상위 폴더는 `GhidraRAX/`로, 그 안의 JAR 경로는 `lib/GhidraRAX.jar`로 고정한다.
4. Swing과 Inspector의 **GhidraRAX 정보**에 제품 버전과 대상 Ghidra를 표시한다. **진단 정보 복사**로 빌드 식별자와 호환성 번호를 가져올 수 있게 한다. 분석 대상의 파일명, 경로와 메모리 값은 제외한다.

## 테스트 주도 개발과 100% 커버리지

### 동작 하나를 변경하는 순서

1. **Red에서는 먼저 실패를 재현한다.** 기존 진입점에서 테스트 이름, 고정 입력, 예상값과 실제 실패 진단을 기록한다. 예를 들어 현재 실행이 17일 때 실행 16의 이동 요청을 보내면 Listing 커서가 그대로여야 한다. 새 인터페이스는 테스트가 컴파일되는 최소 골격에서 요구 동작이 빠졌음을 확인한다.
2. **Green에서는 테스트를 통과시키는 최소 동작을 구현한다.** 위 사례에서는 이전 실행의 요청을 거부하고 현재 실행의 요청은 정확히 한 번 처리한다. 두 경우를 같은 테스트 묶음으로 실행한다.
3. **Refactor에서는 기대값과 검증 항목을 유지하면서 구조를 정리한다.** 같은 테스트를 다시 실행하고 린팅, 전체 회귀 테스트, 통합 시험과 커버리지 검사를 통과해야 한다.

동작이 바뀌는 PR은 기능별로 아래 방법을 적용한다. CI는 대상 브랜치의 기준 커밋(`BASE`), [PR의 마지막 커밋](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request)(`HEAD`)과 실제 병합 후보의 SHA를 구분해 기록한다. 기존 기능과 새 모듈이 섞인 PR은 테스트 ID별로 두 경로를 따로 판정한다. 한 경로의 성공으로 다른 경로의 실패를 덮지 않는다.

| 대상 | Red 재현 방법 | 거부 조건 |
| --- | --- | --- |
| 기존 기능 변경 | `BASE`에 테스트와 고정 입력 변경만 적용한다. | 제품 동작을 바꿔 실패를 유도하거나 새 모듈용 `red-commit`으로 대체한 경우 |
| 새 모듈·인터페이스 | 컴파일 가능한 최소 골격과 실패하는 테스트를 담은 구현 직전 커밋(`red-commit`, 이하 `RED`)을 지정한다. | 아래 이력·변경 범위 검사 중 하나라도 실패한 경우 |

1. **이력을 확인한다.** `red-commit` 방식에서는 `BASE`, `RED`, `HEAD`가 서로 달라야 한다. [`git merge-base --is-ancestor`](https://git-scm.com/docs/git-merge-base)로 `BASE`가 `RED`의 조상이고 `RED`가 `HEAD`의 조상인지 각각 확인한다. 이력이 부족하면 필요한 커밋을 가져와 다시 확인한다. 두 관계를 확인할 수 없거나 `RED`에 현재 `BASE`가 반영되지 않았으면 거부한다. 기준이 전진하면 이전 결과를 자동 승인하지 않는다. 새 기준 위에서 최소 골격과 동일한 테스트를 다시 검증해 새 `RED`를 지정한다. `merge_group`은 각 PR의 승인된 Red 증거와 실제 병합 후보에서의 Green을 구분한다.
2. **실패 원인을 분리한다.** `red-commit` 방식은 [`git diff BASE RED`](https://git-scm.com/docs/git-diff)에서 새 골격과 테스트, 고정 입력, 컴파일에 필요한 최소 모듈 등록과 잠금 파일 변경만 허용한다. 기존 제품 로직, 검사 규칙이나 기존 단언을 바꿔 만든 실패는 거부한다.
3. **같은 테스트를 비교한다.** 두 방법 모두 Red와 병합 후보에서 테스트 ID, 단언, 입력과 시험용 보조 코드가 같아야 한다. 독립 파일은 [`git ls-tree`](https://git-scm.com/docs/git-ls-tree)의 경로와 객체 ID를 대조한다. 제품 코드와 같은 파일이면 테스트 부분과 보조 코드의 해시를 비교한다. 동일성을 확인할 수 없으면 별도 테스트 파일에서 재현한다.
4. **예상한 실패와 통과를 확인한다.** 고정 입력, 예상값과 실제 진단을 기록한다. 지정한 단언만 예상한 이유로 실패하고 병합 후보에서는 통과해야 한다. 이미 통과한 테스트, 테스트 미발견, 빌드·의존성 오류와 시간 초과는 Red로 인정하지 않는다.

동작 변경이 없는 리팩터링은 변경 내용을 검토해 분류하고 기존 테스트가 전후 모두 통과해야 한다. PR에 붙은 분류만으로 검사를 생략하지 않는다.

### 구성 요소별 테스트

| 대상 | 먼저 고정할 동작 | 검증 방법 |
| --- | --- | --- |
| `rax-core` | 상태 전이, 인코딩별 실행 경로, 피연산자 동일성과 플래그 유효성 | Ghidra와 IPC 없이 전이 전후 상태와 `RunId`를 대조한다. 이식 연산은 명세 계산과 독립 자료로 검증하고 미확정 사유만 바꾼 경우도 검출한다. |
| `rax-analysis` | 분기 근거, 입력·가정의 전파, 문자열과 타입 후보 | 독립적으로 정답을 표기한 양성·음성 사례를 평가한다. 결과값이 맞아도 근거 종류·출처·순번이나 **가정 사용** 표시가 틀리면 실패한다. |
| `rax-application` | 명령별 실행 경로, 응답과 묶음 저장, 취소 경합, 저장 실패와 응답 유실 | 순번별로 이식 함수·Ghidra 실행·상태 반영 횟수를 대조한다. 사용자 요청과 저장 묶음의 중복을 따로 검사한다. 판정이 끝나기 전에 다음 명령을 실행하거나 저장에 실패한 결과를 노출하면 실패한다. |
| `rax-protocol` | `Hello`, 분할 수신, 길이·버전 오류, 명령 변경분과 실행 이력 전달 | Java와 Rust에서 요청·묶음 식별자와 순번, 실행 경로, 값·마스크·사유와 다음 PC를 왕복한다. 모르는 경로나 필수 필드 누락, 사유 범위 중복은 거부한다. |
| `rax-worker` | 요청별 권한, 느린 소비자, EOF와 자식 종료 | 실제 자식과 익명 소켓으로 연결 종료, 자식 회수, 새 연결의 `Hello`와 검토 위치 복구를 확인한다. |
| `rax-ui` | 선택·스크롤·최신 단계 추적, 창 재열기, 그래픽 초기화 실패 | [GPUI 테스트](https://docs.rs/gpui/latest/gpui/attr.test.html)로 상태를 확인하고 Wayland와 X11에서 실제 창의 시작·종료와 기록 조회를 시험한다. |
| Java 확장과 Swing | 선택 문맥, 부분 쓰기 복원, 외부 변경 감지, 5단계의 단독 편집과 Undo | JUnit과 임시 `ProgramDB`로 검증하고 별도 Ghidra JVM에서 도킹, 주소 이동과 설치한 확장의 동작을 확인한다. |
| 전체 연결 | Inspector를 닫거나 강제 종료해도 실행과 취소가 유지됨 | 같은 입력을 Ghidra 단독, Swing만 사용, Swing과 GPUI 동시 사용의 세 조건에서 비교한다. |

### 커버리지 판정

[단계별 필수 작업](#단계별-필수-작업)에 따라 도입한 제품 모듈의 전체 실행 코드를 검사한다. 첫 릴리스에는 직접 작성해 배포하는 Rust 크레이트 6개와 Java 확장을 모두 포함한다. 진입점, 오류 처리, IPC, Swing 이벤트 처리와 GPUI 렌더링도 포함한다. 새 배포 모듈은 추가한 PR부터 검사한다. 외부 라이브러리와 Ghidra 자체, 테스트 코드, 문서·로고·시안은 제품 코드 분모에서 분리한다. 오프라인 시안은 별도의 브라우저 회귀 시험을 거친다.

커버리지 보고서와 별도로 `semantic-checks`가 [명령별 비교](#명령별-정확성-검증)와 [분석 품질](#분석-정밀도와-재현율)을 판정한다. 실행한 코드의 비율로 정확성 검사를 대체할 수 없다. 파일·클래스별 분기 수와 전체 합계를 대조하고 JaCoCo의 메서드별 분기 수도 확인한다.

| 대상 | 계측 도구와 기준 환경 | 각 구성 요소에서 요구하는 수치 |
| --- | --- | --- |
| Rust | [cargo-llvm-cov 0.9.4](https://github.com/taiki-e/cargo-llvm-cov/tree/v0.9.4), `nightly-2026-12-20`, 같은 툴체인의 `llvm-tools-preview` | 실행 줄, 함수, 코드 영역, 계측된 분기 각각 **100%** |
| Java | [JaCoCo 0.8.16](https://www.jacoco.org/jacoco/trunk/doc/changes.html), JDK 25, 줄 번호를 포함한 클래스 파일 | 실행 줄, 메서드, JVM 명령어, 분기 각각 **100%** |

- **판정 단위**. Rust JSON에서 `count - covered`, Java XML에서 `missed`가 지표마다 0이어야 한다. 언어·모듈 간 평균이나 반올림한 백분율로 통과시키지 않는다. 변경분은 PR에서 별도로 보여 주되 전체 검사도 수행한다.
- **누락 방지**. 해당 단계의 배포 대상 소스·실행 파일·클래스 목록을 보고서와 대조한다. 필수 시험 0건, 실행 코드 분모 0, 보고서 손상·누락, 잘못된 SHA, 계측 실패는 모두 실패다. 분기가 실제로 없는 파일은 해당 지표를 ‘해당 없음’으로 표시한다. 알려진 두 갈래 분기를 가진 검사 예제로 분기 계측이 켜져 있는지 먼저 확인한다.
- **예외 관리**. 기존 수치를 맞추기 위해 파일, UI, 오류 경로나 미실행 코드를 제외하지 않는다. 계측을 끄는 속성, 제외 패턴, 조건부 컴파일과 생성 코드 경계 변경은 검토 대상으로 표시한다. 실행되지 않는 코드는 제거하거나 시험할 수 있게 분리한다.
- **검증 한계**. [Rust의 분기 계측](https://github.com/taiki-e/cargo-llvm-cov/tree/v0.9.4#readme)은 nightly가 필요하다. [JaCoCo](https://www.jacoco.org/jacoco/trunk/doc/counters.html)는 예외 처리를 분기로 세지 않는다. 입력 누락, 프로세스 단절, 시간 초과와 복원은 별도 테스트에서 결과와 부수 효과까지 검증한다.

### 여러 프로세스의 커버리지 수집

1. Rust 일반 빌드와 릴리스는 고정한 stable로 만든다. 계측용 nightly 작업에서는 새 `CARGO_TARGET_DIR`를 지정하고 [외부 실행용 계측 환경](https://github.com/taiki-e/cargo-llvm-cov/blob/v0.9.4/README.md#get-coverage-of-external-tests)을 먼저 설정한다. `cargo llvm-cov show-env --branch --sh`의 출력을 현재 셸에 적용한 뒤 `cargo llvm-cov clean --workspace`를 실행한다.
2. 같은 경로에서 단위·통합 테스트와 도입한 실행 파일을 빌드한다. 실행 파일이 있으면 `rax-worker`와 `rax-ui` 중 실제로 빌드한 대상까지 [`LLVM_PROFILE_FILE`](https://doc.rust-lang.org/rustc/instrument-coverage.html)을 전달한다. PID와 바이너리 식별자를 파일명에 넣는다. 정상 종료 후 프로세스별 프로파일과 계측한 실행 파일을 대조한다. `cargo llvm-cov report --branch --json --summary-only`로 수치를 판정하고 같은 데이터로 상세 HTML과 미실행 줄 목록을 만든다.
3. Java를 도입하면 Gradle 테스트 JVM에, Ghidra 통합 시험을 도입하면 해당 JVM에도 [JaCoCo 에이전트](https://www.jacoco.org/jacoco/trunk/doc/agent.html)를 연결한다. 실행별 `.exec`를 [병합](https://www.jacoco.org/jacoco/trunk/doc/cli.html)하고 [실행 때와 동일한 클래스 파일](https://www.jacoco.org/jacoco/trunk/doc/classids.html)로 XML과 HTML을 만든다. [Gradle의 검증 작업](https://docs.gradle.org/current/userguide/jacoco_plugin.html)은 `check`에 자동으로 연결되지 않으므로 병합 데이터를 입력으로 지정해 `jacocoTestCoverageVerification`을 명시적으로 실행한다.
4. 계측한 부모에 EOF·비정상 종료를 일으키는 시험용 자식을 연결한다. 부모가 단절, 복구와 종료 지연 분기를 거친 뒤 정상 종료해 프로파일을 남겨야 한다. 실제 `rax-worker`와 `rax-ui`를 강제 종료하는 통합 시험도 따로 실행한다. 강제 종료된 자식의 불완전한 프로파일에 의존하지 않는다.
5. 도입한 실행 파일마다 정상 종료 프로파일을 요구한다. 라이브러리만 있는 단계에서는 해당 라이브러리의 테스트 프로파일을 검사한다. 각 화면을 도입한 PR부터 GPUI 창 또는 `ProgramPlugin` 진입점을 포함한다. 커밋·툴체인·계측 바이너리가 다른 결과나 이전 실행의 프로파일을 섞지 않는다. UI와 오류 경로를 포함해 지표별 100% 기준은 유지한다. 화면별로 [CI 가상 화면 시험](#화면-시험과-데스크톱-인수)에 같은 계측 빌드를 사용한다. Wayland와 X11의 개별 프로파일을 확인한 뒤 병합한다. 한 환경의 누락, 테스트 미발견과 계측 누락은 실패다. 비계측 ZIP의 데스크톱 인수 결과는 커버리지에 합치지 않는다.

## 아키텍처 지원 기준

실제 구간 실행에서는 매 명령을 디코딩하기 직전에 그 PC의 [`ProgramContext`](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/listing/ProgramContext.java)를 읽는다. 주소별 지정값은 이전 주소에서 복사한 값보다 우선한다. 직전 명령이 다음 주소에 명시적으로 전달한 문맥과 지정값이 같은 비트에서 충돌하면 두 값을 기록하고 상태를 바꾸기 전에 중단한다. 실행에 필요한 문맥이 빠진 경우에도 독립 시험용 기본값으로 덮어쓰지 않는다. 분기 목적지와 캐시 재사용 시 같은 검사를 거친다. 함수 실행은 실제 [CompilerSpec](https://ghidra.re/ghidra_docs/api/ghidra/program/model/lang/CompilerSpec.html)과 호출 규약도 확인한다.

| 항목 | x86-64 | AArch64 |
| --- | --- | --- |
| Ghidra 언어 ID | [`x86:LE:64:default`](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Processors/x86/data/languages/x86.ldefs) | [`AARCH64:LE:64:v8A`](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Processors/AARCH64/data/languages/AARCH64.ldefs) |
| 첫 함수 호출 규약 | [System V AMD64](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Processors/x86/data/languages/x86-64-gcc.cspec) | [AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst) |
| 주요 검증 항목 | 가변 길이 명령어, RIP 상대 주소, AL·EAX·RAX 중첩, 조건 플래그, CALL과 RET | 4바이트 명령어 경계, Wn·Xn 중첩, SP와 영 레지스터, NZCV, BL·BLR과 RET |
| 호출 전 복원 대상 | RSP와 복귀 주소를 기록한 스택 영역 | X30과 호출 전 레지스터 상태 |

x86-64에서 아래 `MOV` 시험과 필수 x86-64 8개 형식의 [명령 시작 문맥](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Processors/x86/data/languages/x86-64.pspec#L9-L15)은 `longMode=1`, `opsize=1`, `addrsize=2`, `rexprefix=0`이다. 다른 조합은 별도 등록 전까지 `unsupported`로 거부한다. 인코딩 자체의 접두사는 이 검사 뒤에 해석한다.

- 접두사가 없는 여섯 이식 형식은 32비트 피연산자를 사용한다. `48 01 c8`과 `48 29 c8`의 [REX.W 해석](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Processors/x86/data/languages/ia.sinc#L2344-L2347)은 해당 명령에만 `rexprefix=1`, `rexWprefix=1`, `opsize=2`를 적용한다. 명령 길이 3바이트와 64비트 피연산자, RAX 전체 쓰기와 RCX 보존을 확인한다. 접두사를 별도 단계로 기록하거나 다음 주소에 전파하지 않는다.
- AArch64는 매 명령과 분기 목적지에서 PC의 4바이트 정렬을 확인한다. 두 아키텍처 모두 미등록 형식은 상태를 쓰기 전에 거부한다.

첫 배포에서 `longMode=0`, `compat32`, AArch32와 AArch64의 빅엔디언·[Apple Silicon](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Processors/AARCH64/data/languages/AppleSilicon.ldefs)·ILP32 변형은 지원하지 않는다. 지원하지 않는 언어나 문맥은 ID와 이유를 표시한다.

첫 배포는 일반 정수 명령어, 조건·간접 분기와 메모리 접근에 집중한다. 벡터, 특권 명령어, 프로세서별 사용자 연산은 개별 시험을 통과한 경우에만 지원을 표시한다. 미지원 연산을 건너뛰지 않는다.

### 명령별 정확성 검증

[검증표](cpu-smoke-cases.csv)는 Ghidra 동작의 회귀 시험에 쓴다. 정답은 [Intel 64 명령어 명세](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)와 [Arm A64 명령어 명세](https://developer.arm.com/documentation/ddi0602/latest/)에 따라 별도로 정한다. `tests/fixtures/`에 명세 판본과 항목, 언어 ID와 실행 모드, 명령 바이트, 피연산자 형식과 폭, 초기 상태, 기대한 상태 변화와 정지 사유를 고정한다. 결과를 비교할 비트와 제외 이유도 실행 전에 정한다.

1. **기대값을 독립적으로 만든다.** 명세로부터 손으로 계산하거나 제품 코드와 독립된 계산기를 쓴다. [검토한 기대값](../tests/fixtures/step-values.csv)의 `spec`은 [Intel SDM 093](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html) 2권의 ADD·SUB·CMP 또는 [Arm DDI 0602 2024-12](https://developer.arm.com/documentation/ddi0602/2024-12/)의 EOR (shifted register)를 지정한다. `oracle_sources`에는 독립 정수 계산과 참조 실행기를 구분해 기록한다. Ghidra나 플러그인의 출력을 그대로 기대값으로 갱신하지 않는다. 기대값·마스크·지원 범위를 바꾸는 PR은 변경 사유, 근거, 변경 전후 비교와 별도 검토를 요구한다.
2. **명령 경계부터 확인한다.** 동일한 바이트와 시작 문맥에서 [Capstone](https://www.capstone-engine.org/lang_python.html) 등 별도 디코더와 시작 주소, 길이, 연산, 피연산자 폭과 주소 지정 방식을 대조한다. 실제 접근 주소는 실행 기록에서 확인한다. 별칭과 출력 문법은 정규화하되 다른 연산이나 폭의 차이를 지우지 않는다.
3. **한 명령씩 대조한다.** 완전한 입력은 [Unicorn](https://www.unicorn-engine.org/docs/tutorial.html) 등 Ghidra와 다른 실행기에서도 실행한다. 각 단계의 PC와 다음 PC, 레지스터·플래그, 메모리 읽기와 쓰기의 순서·주소·폭·바이트, 예외와 중단 위치를 비교한다. 보존해야 할 상태와 예상 밖 쓰기도 검사한다. 최종 결과가 우연히 같아도 중간 차이를 실패로 처리한다.
4. **비교할 수 없는 경우를 구분한다.** 입력이 일부만 주어지면 누락된 비트를 임의로 채운 실행기와 대조하지 않는다. 명세가 허용한 결과 집합과 비트 마스크, 필요한 입력 범위, 부분 쓰기 복원을 검사한다. 참조 실행기가 지원하지 않는 필수 사례에는 검토한 독립 기대값이 필요하다.
5. **첫 불일치에서 멈춘다.** 원본 입력, 문맥과 도구 버전, 기대값과 실제값이 처음 달라진 단계와 비트를 남긴다. 같은 조건에서 재생한 뒤 가장 짧은 재현 사례를 고정한다. [Unicorn은 QEMU에서 출발했다](https://www.unicorn-engine.org/docs/beyond_qemu.html). 기대값의 출처와 코드 계보를 기록하고 이식 코드와 같은 계통의 실행기만 대조했으면 통과를 보류한다. CPU는 독립된 명세 계산, 프로세스는 검토한 ABI 기대값을 기준으로 삼는다. 실기 대조 여부는 별도로 기록한다.

`rax-core`가 [명령별 지원표](#실행-경로와-증거)를 관리한다. 인코딩, 피연산자 형태, 실행 문맥, Ghidra와 SLEIGH 언어 정의의 버전·해시, 이식 모듈과 규칙 버전, 검증 상태를 함께 고정한다. Java는 이 표에 따라 입력과 실제 쓰기 범위를 수집한다. 검증되지 않은 형식이나 버전은 실행 전에 거부한다. 외부 비교용 디코더와 실행기에는 합성 시험 입력만 전달한다.

고정 회귀 사례에 더해 작은 비트 폭은 가능한 입력을 전수 대조하고 32·64비트 연산은 경계값과 고정 시드로 생성한 입력을 함께 시험한다. 실패하면 시드와 생성기 버전, 축소 전후의 입력 바이트를 남긴다. 합성 프로그램에서 새 반례를 찾으면 독립 기대값을 검토한 뒤 필수 회귀 사례로 추가한다.

- 필수 x86-64 8개 형식마다 SF·ZF·CF·OF·PF·AF 초기값의 64개 조합을 고정 피연산자에 적용한다. 플래그별로 쓰기 전후의 값이 같은 경우와 가능한 양방향 전이를 확인한다. `ADD EAX,0x20`은 EAX가 `0xffffffe0`이면 결과가 0이므로 두 초기 ZF 값에서 모두 ZF=1이 돼야 한다. 고정 즉시값 때문에 불가능한 출력은 해당 인코딩에서 계산한 근거를 남긴다. 예를 들어 `ADD EAX,0x20`에서 하위 4비트의 합은 16 미만이므로 AF는 항상 0이다.
- 32비트 연산에서 RAX 상위 32비트에 `0x12345678`을 넣는다. `ADD`·`SUB`는 상위를 0으로 만들고 `CMP`는 RAX를 쓰지 않아야 한다. 64비트 연산은 상위 비트가 결과에 남는 입력과 오버플로 경계를 포함한다. `CF=1`에서 0으로 지우는 경우와 `0x7fffffff + 1`의 32비트 OF도 검증한다.
- 필수 AArch64 두 형식에는 NZCV 초기값 16개 조합을 적용한다. W0 쓰기 전후의 X0 상위 비트, X1 보존, NZCV의 값과 실제 쓰기 유무를 검사한다.

비교기 자체도 시험한다. PC나 플래그 한 비트, 분기 목적지, 메모리 주소와 바이트 순서, 중간 단계 누락, 중복 쓰기, 유효 마스크와 근거 순번을 각각 바꾼 대조군이 실패해야 한다. **값과 마스크를 고정하고 미확정 사유만 바꾼 경우**도 거부한다. 정상 자료와 명세가 허용한 결과는 통과시켜야 한다.

## CodeBrowser와 상세 창

[두 창 시안](ui-preview.ko.html)은 [합성 사례 18개](cpu-smoke-cases.csv)를 재생한다. **창 분리**로 상세 화면을 별도 브라우저 창에서 열고 닫아도 Swing의 실행 제어와 요약은 남는다. [실행 내역 시안](ui-run-history.ko.html)에서는 행을 펼쳐 변경된 레지스터와 원시 결과를 확인한다.

![왼쪽의 Ghidra Listing과 Swing 실행 패널, 오른쪽의 GPUI 상세 창이 같은 분기 기록을 표시하는 시안](ui-preview.ko.png)

### 로고와 아이콘

시안 왼쪽 위의 용을 누르면 [원형 엠블럼](../assets/ghidrarax.svg)이 열린다. 헤드폰을 쓴 독수리의 방패에는 [Ghidra 아이콘](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Framework/Gui/src/main/resources/images/GhidraIcon256.png)을 참고해 그린 붉은 용이 들어간다. 양옆의 금색 무한대는 [Ghidra 시작 화면](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/resources/images/GHIDRA_Splash.png)에서 따왔다.

| 용도 | 자산 | 표시 기준 |
| --- | --- | --- |
| 프로젝트 소개와 정보 창 | [엠블럼 SVG](../assets/ghidrarax.svg) · [투명 PNG](../assets/ghidrarax.png) | 256px 이상을 권장한다. 원형 띠의 글자는 경로로 저장해 별도 글꼴이 필요 없다. |
| 헤더 | [용 아이콘](../assets/ghidrarax-mark.svg) | 기본 38px, 좁은 화면에서는 30px로 줄인다. |
| 도킹 패널과 탭 | [16px 전용 아이콘](../assets/ghidrarax-mark-16.svg) | 눈과 턱 사이의 여백을 넓히고 갈기와 그림자를 단순화한다. |

용은 GhidraRAX를 식별하는 고정 표식이다. 밝은 테마에서는 `red-5`를 쓴다. 어두운 테마에서는 배경과의 대비를 유지하도록 헤더에 `red-4`를 쓰고 도킹 패널에는 `red-3`을 쓴다. 실행 결과에 따라 로고의 색을 바꾸지 않는다. 분기 아이콘은 실행 상태에만 쓴다.

### 선택하고 실행하기

1. Listing에서 연속된 명령어를 선택하고 **GhidraRAX → Emulate Selection**을 누른다. Swing 패널에 프로그램, 언어, 범위, 시작 PC와 명령어 수를 고정한다. 이때 GPUI 프로세스는 시작하지 않는다.
2. `Run`으로 구간을 실행하거나 `Step`으로 기계어 한 개만 진행한다. 패널에 마지막으로 완료한 단계, 변경 요약, 다음 PC와 정지 사유를 표시한다. 선택 밖 주소로 분기하면 해당 주소를 표시하고 그곳의 명령어는 실행하지 않는다.
3. 입력이 부족하면 같은 패널에서 `Inputs`를 열어 초기값을 바꾸고 재실행한다. 초기 스택, 직접 지정한 값, 미확정 값을 구별한다.
4. 전체 기록이 필요하면 **상세 보기**를 누른다. 이미 열린 Inspector가 있으면 그 창을 사용한다. 창을 닫았거나 연결이 끊겼다면 [새 연결로 검토 위치를 복구](#상세-창-다시-열기)한다. 상세 조회를 위해 명령어를 다시 실행하지 않는다.
5. 기록에서 행을 선택해 근거를 확인한다. `Enter`, 더블클릭 또는 **Listing 이동**을 선택할 때만 Ghidra 커서를 옮긴다. 다른 범위를 실행하려면 `Emulate Selection`을 다시 호출한다. 실행 중인 범위를 자동으로 교체하지 않는다.

`Window → GhidraRAX`로 빈 패널을 열면 선택 방법을 안내한다. 명령어 중간에서 잘린 선택과 불연속 범위는 문제가 된 첫 주소를 표시한다. 지원하지 않는 언어는 실제 언어 ID와 가능한 대상 두 개를 보여 준다.

### Swing 도킹 패널

Ghidra의 [Bookmarks 배치](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/bookmark/BookmarkProvider.java)를 참고해 처음에는 Listing 아래에 연다. 사용자가 옮긴 위치는 유지한다. 실행 중에도 전체 기록이 패널의 높이를 늘리지 않는다.

- 도구 모음에는 `Run`, `Step`, `Cancel`, `Reset`, `Inputs`와 **상세 보기**를 둔다. 실행을 완료하거나 취소하면 `Run` 버튼의 이름을 `Rerun`으로 바꾼다. 입력이 부족하면 같은 위치에 **입력하기**를 표시한다. 첫 배포의 수동 실행 요청은 이 패널에서만 보낸다.
- 상태 줄에 현재 실행 ID, 고정 범위, 확정 명령 수, 다음 PC, 정지 사유와 마지막 결과를 표시한다. 입력 누락, 명세상 미정의 값 의존, 미검증 명령과 검증 불일치를 구분한다. 패널을 숨기거나 내역을 접어도 실행은 계속된다. 다시 열면 현재 상태를 가져온다.
- [MarkerService](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/app/services/MarkerService.java)로 PC와 검토 주소를 일시 표시한다. 원본 주석이나 북마크는 만들지 않는다. 프로그램을 닫거나 결과가 무효화되면 표식을 지운다.

### 접이식 실행 내역

IDA Pro RAX의 작업 화면에서 한 줄 요약을 펼쳐 결과를 살펴보는 방식을 참고한다. Swing에는 실행 제어와 현재 상태를 위에 고정하고 그 아래에 실행 내역을 둔다. Inspector는 선택한 실행의 확정 기록과 단계별 근거를 보여 준다. **Inspector를 열지 않아도 Swing에서 요약을 확인하고 복사할 수 있어야 한다.**

같은 세션과 `RunId`에서 `Step`을 반복하거나 이어서 실행하면 한 행을 갱신한다. 새 실행은 맨 위에 추가한다. 처음에는 현재 실행만 펼친다. 여러 결과를 펼쳐 비교할 수 있게 하고 목록 위에 **모두 펼치기**와 **모두 접기**를 둔다. 이전 행을 검토하는 동안 새 기록이 들어와도 포커스나 스크롤을 옮기지 않는다. 행을 펼치는 동작은 실행, 주소 이동, 입력 변경이나 편집 승인을 일으키지 않는다. 워커는 실행을 제어하는 `active_run_id`와 읽기 전용으로 검토하는 `inspected_run_id`를 따로 관리한다. 과거 실행을 명시적으로 열면 그 실행을 고정한다. 사용자가 **현재 실행**을 선택할 때만 다시 따라간다.

| 위치 | 표시와 동작 |
| --- | --- |
| 접힌 행 | 왼쪽 세로선과 아이콘 옆에 작업 종류와 함수명 또는 `함수+오프셋`을 둔다. 이름이 없으면 시작 주소를 쓴다. 실행 ID, 아키텍처, 상태·정지 사유, 확정 명령 수와 펼침 버튼을 표시한다. |
| 펼친 요약 | **다음 PC**, **확정 명령**, **정지 사유**, **매핑한 메모리 / 한도**, **도달한 한도**를 표시한다. 선택한 명령 수와 실제 완료 수를 구분한다. 매핑량은 게스트에 매핑한 총 바이트 수다. 경과 시간과 메모리 사용량은 수집한 단위를 명시한다. 미수집 값은 ‘미수집’, 확인한 한도 초과가 없을 때만 ‘없음’으로 표시한다. |
| 레지스터 | 기본값은 **변경**이다. 실행 진입 상태와 마지막 확정 상태를 비교해 이전 값 → 현재 값을 표시한다. **전체**는 수집한 레지스터를 모두 보여 준다. 값이 같아도 마스크나 사유가 달라지면 변화로 센다. |
| 원시 결과 | 마지막 확정 명령의 순번, 주소, 명령 바이트, 피연산자, 접근 범위나 분기 목적지와 근거를 읽기 전용으로 표시한다. 지정 주소에 도달해 정지한 경우 그 주소는 아직 실행하지 않은 다음 PC다. 확정 명령이 0개면 **원시 결과** 대신 **중단 진단**을 표시한다. 미완료 명령의 값은 진단에만 남긴다. |
| 하단 동작 | 경과 시간과 **결과 복사**, **상세 보기**를 둔다. 복사는 사용자가 선택한 실행의 표시값·마스크·사유·근거를 함께 담는다. 전체 메모리와 파일 경로를 자동으로 포함하지 않는다. |

변경 수는 아키텍처의 기본 레지스터 단위로 계산한다. `EAX`와 `RAX`, `W1`과 `X1`처럼 겹치는 이름은 한 번만 센다. 하위 레지스터 쓰기는 상세에서 표시한다. PC와 플래그는 별도로 구분한다. 한때 달라졌다가 진입값으로 돌아온 레지스터는 최종 변경 수에 넣지 않는다. Inspector에서는 그 중간 단계도 조회할 수 있다.

**표시 예시**는 [AArch64 `stack` 사례](cpu-smoke-cases.csv)의 확정 기록이다. 화면 예시의 실행 ID는 `17`이며 `X0`, `X1`, `SP` 세 개를 수집했다. 게스트가 쓴 주소는 `0x70000004`이며 다음 PC와 마지막 명령의 주소가 다르다.

```text
실행 #17   AArch64   0x401000               선택 끝 · 2개 확정
다음 PC  0x401008      매핑  미수집         도달한 한도  미수집
진입 대비 변경 1     전체 3                 경과 시간  미수집
X1    0xffffffffffffffff → 0x0000000011223344
원시 결과    #02  0x401004  e1 07 40 b9  ldr w1,[sp,#4]
읽기         0x70000004~0x70000007        44 33 22 11
```

첫 배포는 실행 행부터 제공한다. 3단계의 함수·참조 조회는 결과 건수와 조회 범위를, 8단계의 저장 기록 비교는 양쪽 프로그램과 비교 기준을 표시한다. 다른 종류의 작업을 같은 목록에 넣더라도 실행 전용 수치는 붙이지 않는다. 이전 결과의 재개·주소 이동·적용 제한은 [실행 전이 규칙](#실행-전이와-취소-경합)을 따른다.

### GPUI 상세 창

제목과 상태 줄에 대상 프로그램, 아키텍처, 실행 ID와 정지 상태를 표시한다. **실행 기록**은 순번·주소·명령어·변경 요약을 보여 준다. **단계 상세**는 실행 전후 레지스터와 플래그, 접근한 메모리 범위와 바이트, 분기 조건을 만든 명령어를 보여 준다. **근거 보기**에서 원시 바이트, 비트 폭과 마스크, 사용한 규칙, 가정과 출처 단계를 확인한다. 함수 분석 단계에서 제어 흐름 그래프를 추가하고 세션 단계에서 체크포인트 비교를 추가한다. Swing의 **진입 대비 변경**과 Inspector의 **직전 단계 대비 변경**은 비교 기준을 제목에 명시한다. 과거 단계를 선택해도 실행 요약의 다음 PC와 변경 수는 달라지지 않는다.

- 실행 PC, 검토 단계, Listing 커서는 독립적이다. 반복 주소는 세션 ID, 실행 ID와 단계 순번을 담은 `StepRef`로 구별한다. 필터나 스크롤 위치가 바뀌어도 원래 순번을 유지한다.
- 행 클릭과 방향키는 검토 단계와 일시 강조만 바꾼다. 과거 행을 고르면 자동 스크롤을 멈춘다. `End` 또는 **최신 단계**를 누르면 다시 새 기록을 따라간다.
- 명시적 이동 요청은 응용 서비스에서 현재 세션의 확정 기록과 대조한다. Java가 활성 프로그램과 변경 번호, 실행 ID, 단계 주소를 다시 확인한 뒤 [GoToService](https://ghidra.re/ghidra_docs/api/ghidra/app/services/GoToService.html)를 호출한다. 이동 결과는 Inspector에 돌려준다. 포커스를 강제로 바꾸지 않는다. 같은 프로그램의 과거 실행도 조회와 결과 복사만 허용한다. 비활성 실행에서 온 이동·편집 요청은 거부하고 현재 실행으로 전환할 방법을 표시한다.
- 고정 높이 행은 [`uniform_list`](https://docs.rs/gpui/latest/gpui/fn.uniform_list.html)로 보이는 구간만 그린다. 긴 값과 여러 줄의 메모리 차이는 상세 영역에 둔다. 스크롤할 때는 보이는 구간과 인접한 기록만 요청한다.
- 상세 창을 닫으면 해당 창의 조회와 임시 강조만 정리한다. 현재 실행, 입력, PC와 누적 기록은 유지한다. 자동 함수 분석과 입력 오류가 새 창을 열거나 포커스를 가져가지 않도록 한다.

### 색으로 구분하는 실행 위치와 결과

x86-64 분기 성립 사례에서 다섯 번째 명령어인 `JZ`를 선택하면 Listing의 같은 명령어와 기록 행을 **파랑**으로 연결한다. 분기 뒤의 다음 주소 `0x401020`은 **주황 PC**로 남긴다. 분기 조건을 만든 `#04 CMP`에는 점선과 ‘분기 근거’를 표시한다. 이 상태에서 `#04`를 검토해도 PC는 이동하지 않는다.

[uchū Pastel](https://uchu.style/pastel.html)의 [공식 CSS](https://uchu.style/asset/style/uchu-pastel.css)에서 필요한 색만 시안에 포함한다. 아래 이름에는 공통 접두사 `--uchu-`를 생략했다. 시안은 원본 OKLCH 값을 쓰고 Ghidra에는 이를 sRGB로 변환한 8비트 색상값을 등록한다.

| 의미 | 밝은 테마 | 어두운 테마 | 표시하는 위치와 모양 |
| --- | --- | --- | --- |
| 검토 단계 · 파랑 | `blue-7` · `#325189` | `blue-2` · `#ACBFDD` | Listing과 기록의 같은 행에 옅은 배경, 왼쪽 세로선과 ◆ 표시 |
| 실행 위치 · 주황 | `orange-9` · `#825D45` | `orange-3` · `#E4BFA4` | 다음 주소 여백에 PC 표식. 선택 밖이면 마지막 행 아래에 주소와 ‘미실행’ 표시 |
| 검증된 변화 · 초록 | `green-9` · `#47724A` | `green-3` · `#A7D5AB` | 근거가 확인된 변경값은 굵게 표시하고 이 입력에서 지난 분기에 체크 표시 |
| 입력 필요 · 보라 | `purple-5` · `#674292` | `purple-2` · `#C3B2D5` | 물음표, 누락된 레지스터와 입력란 테두리. 0과 미확정 값을 구분 |
| 오류·이전 결과 · 빨강 | `red-6` · `#9B3B4B` | `red-2` · `#D9A8B4` | 느낌표, 오류가 난 칸이나 ‘다시 분석 필요’ 안내. 정상적인 분기 불성립에는 사용하지 않음 |

밝은 테마에서 패널은 `yang`, 본문은 `yin-9`를 쓴다. 선택 행은 `blue-1` 55%와 `yang` 45%를 sRGB로 섞어 초록 글자를 읽을 수 있게 한다. PC, 확정 결과, 입력, 오류의 배경은 차례로 `orange-1`, `green-1`, `purple-1`, `red-1`을 쓴다. 어두운 테마의 패널은 `yin-9`, 본문은 `yang`, 선택 행은 `blue-9`다. 실행 행에서도 같은 팔레트를 적용한다. 왼쪽 세로선은 검토 중인 행을 파랑, 입력 필요를 보라, 오류를 빨강으로 표시한다. 겹치면 오류와 입력 필요를 먼저 표시하고 선택 상태는 기호와 배경으로 구별한다.

색은 값의 의미가 있는 부분에만 쓴다. 증가와 감소, 참과 거짓에 성공·실패 색을 붙이지 않는다. 같은 주소에 표시가 겹치면 PC는 여백에, 검토 단계는 행 배경에, 변경값은 셀 안에 남긴다. 원본이 바뀌면 PC 표식을 먼저 지우고 이전 기록임을 알린다. 취소한 실행은 회색으로 ‘부분 완료’와 마지막 완료 순번을 표시한다. 이전 프로그램의 결과에는 출처와 이전 범위를 명시하고 초록색 강조를 걷는다. 기존 Listing의 구문 색과 사용자 선택 색을 덮어쓰지 않는다.

두 화면과 보고서는 [근거의 종류](#기록과-결론의-구분)와 **가정 사용**, **부분 완료**, **검증 불일치**를 문구로 표시한다. 낮은 4바이트만 아는 8바이트 입력은 메모리 미리보기에서 `0x????????11223344`로 표시한다. 읽기가 중단되면 목적지 레지스터에는 명령 전 값과 마스크가 그대로 보인다. 상세 화면에서 미확정 범위와 사유를 확인할 수 있다. 추정이나 가정에 의존하는 값에는 초록색 확인 표시를 붙이지 않는다.

두 화면은 색의 역할을 공유한다. Swing은 [테마 리소스](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Extensions/sample/data/sample.theme.properties)에 색을 등록하고 [GColor](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Gui/src/main/java/generic/theme/GColor.java)로 해석한 색상값을 사용한다. Java는 창이 연결되거나 테마가 바뀔 때 현재 팔레트를 워커를 통해 GPUI에 전달한다. 일반 배경과 선택 행 모두에서 [일반 텍스트 대비 4.5:1](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)과 [필수 표식 대비 3:1](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)을 목표로 한다. 고대비 테마에서는 시스템 색상과 실선·점선, 기호와 문구로 같은 판단을 할 수 있어야 한다.

### 정지 상태에서 다음 행동

| 상황 | 보존할 상태 | 다음 동작 |
| --- | --- | --- |
| 한 단계 완료 | 현재 PC와 직전 단계 | `Step`은 한 명령어, `Run`은 현재 PC부터 계속 실행 |
| 취소 대기·취소 완료 | 마지막 확정 단계까지의 기록 | 취소 대기 중에는 중복 요청을 막는다. 취소가 확정되면 `Rerun`으로 처음부터 다시 실행한다. |
| 입력 필요 | 실패한 명령과 부족한 레지스터 또는 주소 | 해당 입력 칸을 바로 열고 빈칸과 0을 구별한다. 폭을 넘는 값은 자르지 않고 오류를 표시한다. **입력 후 재실행**은 새 실행 ID로 처음부터 시작한다. |
| 선택 끝·영역 이탈 | 마지막 명령과 다음 주소 | 목적지로 이동하거나 `Rerun`으로 같은 입력을 다시 실행한다. `Reset`은 준비 상태에서 멈춘다. |
| 실행 한도·감시점 | 마지막 확정 순번과 다음 PC | 한도 도달 시 허용 범위에서 한도를 늘린 뒤 이어 간다. 실행 감시점은 해당 명령 직전, 읽기·쓰기 감시점은 접근을 완료한 직후의 PC를 보존한다. |
| 미지원 연산·잘못된 접근 | 마지막 확정 단계와 실패 위치 | 해당 명령으로 이동하거나 초기화한다. 명령을 건너뛰지 않는다. |
| 저장 결과 확인 중·복원 실패 | 워커가 확정한 기록과 실패 사유 | 확인 중에는 다음 실행을 막는다. 복원할 수 없으면 오류를 표시하고 `Reset`으로 새 실행을 준비한다. |
| 프로그램 변경·전환 | 기존 결과의 출처와 변경 전 기록 | 이전 결과에 **다시 분석 필요**를 표시하고 주소 이동, 실행 재개와 원본 반영을 막는다. 이전 요청의 응답은 폐기한다. 닫힌 프로그램으로 이동하지 않는다. |

`Reset`은 초기 입력을 보존하고 새 실행을 준비한다. `Rerun`은 같은 입력으로 처음부터 즉시 실행한다. 두 경우 모두 [실행 ID를 한 번만 발급](#실행-전이와-취소-경합)한다. 초기값을 편집하는 동안에는 `Run`과 `Step`을 비활성화한다. [어두운 테마의 입력 복구 예시](ui-input.ko.png)처럼 필요한 값과 재실행 버튼을 한곳에 둔다. ‘입력 후 재실행’으로만 새 값을 적용하며 `Esc`로 닫으면 직전 값을 유지한다. 초기 입력이 달라진 실행은 직전 실행과 입력, 정지 사유, 다음 PC를 비교할 수 있다. 시점 복원과 프로그램 편집은 별도 동작으로 둔다.

### 좁은 창과 키보드

- **Swing**에서는 패널 폭이 줄어도 실행 범위, 취소, 정지 사유와 상세 창 열기를 유지한다. [로컬 동작](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Docking/src/main/java/docking/action/DockingAction.java)으로 등록해 기존 디버거 단축키를 가로채지 않는다. `Esc`는 열린 입력 편집만 취소한다. 실행 내역의 펼침 버튼은 `Enter` 또는 `Space`로 조작한다. 좁은 폭에서는 대상과 정지 사유를 먼저 보여 주고 요약 필드를 다음 줄로 보낸다. 레지스터 열은 가용 폭에 따라 줄이고 긴 값은 복사할 때 원래 비트 폭을 유지한다.
- **GPUI**에서는 창의 실제 가용 폭에 따라 기록과 상세를 좌우 또는 상하로 배치한다. 요약은 한 행으로 유지하고 전체 값은 상세에서 복사할 수 있게 한다. `Tab`으로 기록과 단계 상세를 오간다. Listing 이동에 성공했지만 Ghidra가 전면에 오지 않으면 이동한 주소를 Inspector에 표시한다.
- 두 창은 [색 외에 기호나 문구](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html)를 함께 쓰고 [키보드 초점](https://www.w3.org/WAI/WCAG22/Understanding/focus-visible.html)을 표시한다. 글꼴과 창 크기는 각 화면의 배율에 맞춘다.

### 화면과 조작 검수

| 시험 | 통과 조건 |
| --- | --- |
| 빠른 실행 | 유효한 선택에서 `Emulate Selection`과 `Run`으로 결과가 나온다. Inspector가 없어도 입력 복구와 취소가 가능하다. |
| 창 열기와 닫기 | **상세 보기**를 반복해도 창은 한 개다. 같은 실행 중 다시 열면 최신 확정 순번과 과거 단계의 검토 위치를 함께 복구한다. |
| 접힌 실행과 펼친 결과 | `Step`을 두 번 눌러도 실행 행은 하나다. 두 번째 실행을 접고 첫 번째를 펼쳐도 현재 실행과 Listing 커서는 그대로다. 변경·전체 전환, 결과 복사와 상세 보기는 같은 행의 `RunId`를 사용한다. |
| 진입 대비 변화 | AArch64 `stack`에서 `W1` 쓰기는 `X1` 변화 한 건이다. 마지막 명령 주소 `0x401004`와 다음 PC `0x401008`을 구분한다. 중단된 쓰기와 미확정 단계는 수치에 넣지 않는다. |
| 이전 기록과 오류 | 이전 행을 펼쳐도 이동·적용 권한이 복구되지 않는다. 한도 초과·입력 누락·검증 불일치와 미수집 값은 단색과 키보드 조작으로도 구별할 수 있다. |
| 장애 격리 | `rax-ui`를 강제 종료하거나 그래픽 초기화를 실패시켜도 Swing의 실행과 취소가 동작한다. 워커를 종료했을 때는 단절을 알리고 이전 결과로 프로그램을 수정하지 않는다. |
| 대량 기록 | 합성 기록 10만 행에서 읽기를 지연시켜 단절을 유도한다. 화면에 보이는 행만 그리고 취소는 1초 안에 처리한다. 자식 회수 중 **다시 열기**를 반복해도 `rax-ui`는 최대 한 개다. |
| 탐색과 반복 주소 | `#05`에서 `#04`를 검토해도 PC와 Listing 커서는 그대로다. `Enter`로 주소를 옮겨도 실행 범위는 유지된다. 같은 주소를 세 번 지난 기록은 각각 따로 조회한다. |
| 입력 복구 | `입력 필요` 사례에서 `EDI`나 `W0`를 비워 두면 0으로 처리하지 않는다. 0을 넣으면 `0x401008`, 1을 넣으면 `0x401004`에 도달한다. 이전 입력과 현재 입력을 비교할 수 있다. |
| 취소와 이전 결과 | 취소 확정 뒤 늦은 응답이 도착해도 확정 단계가 늘지 않는다. 원본 변경 뒤 Enter·더블클릭·주소 링크·결과 적용으로 이전 데이터가 다른 프로그램에 반영되지 않는다. |
| 패널 크기와 키보드 | 패널 폭 720px과 1280px, 글꼴 배율 100%와 150%에서 실행·취소·정지 사유가 가려지지 않는다. 마우스 없이 단계 탐색, 입력 수정과 재실행을 마친다. |
| 색과 강조 | 두 테마에서 색상 범례, PC, 검토 단계, 실제 분기와 이전 결과 표시를 대조한다. 단색으로 보아도 실제 경로와 후보 경로가 구별된다. |
| 근거와 미확정 값 | 같은 숫자를 직접 읽은 사례와 가정한 사례가 구별된다. 같은 마스크라도 입력 누락은 입력란으로 안내하고 명세상 미정의에는 입력을 요구하지 않는다. 근거를 선택하면 해당 실행의 원래 단계와 바이트를 확인할 수 있다. |

시안에서 **창 분리**를 누른 뒤 Inspector의 **나란히 보기**로 돌아올 수 있다. **닫기**를 누르면 실행 요약만 남고 Swing의 **상세 보기**로 동일한 기록을 다시 연다. `원본 변경 시험`으로 두 창에 이전 결과 표시가 뜨는지 확인하고 `선택 다시 읽기`로 복귀한다. 사례 선택, 테마 전환과 나란히 보기는 검토용 기능이다. 실제 확장은 열린 프로그램과 Ghidra 테마를 따른다.

### 두 아키텍처에서 같은 분기 살펴보기

다음은 두 대상에서 같은 값을 비교하는 예다. 시작 주소는 `0x401000`이다. 마지막 행에 분기 성립, 다음 주소 `0x401020`, 선택 영역 이탈을 함께 표시한다.

| 단계 | x86-64 | AArch64 | 결과 |
| --- | --- | --- | --- |
| 초기화 | `mov eax, 0x10` | `mov w0, #0x10` | `0x10` |
| 덧셈 | `add eax, 0x20` | `add w0, w0, #0x20` | `0x30` |
| XOR | `xor eax, 0x55` | `mov w1, #0x55` 다음에 `eor w0, w0, w1` | `0x65` |
| 비교 | `cmp eax, 0x65` | `cmp w0, #0x65` | 두 아키텍처 모두 제로 플래그가 1 |
| 조건 분기 | `jz 0x401020` | `b.eq 0x401020` | `PC = 0x401020` |

## 프로세스와 상태 관리

한 CodeBrowser 도구에서 Java 플러그인이 `rax-worker` 하나를 관리한다. 사용자가 **상세 보기**를 누를 때만 워커가 `rax-ui`를 시작한다. 통신 경로가 하나 늘지만 창을 닫거나 그래픽 초기화에 실패해도 세션과 실행 기록은 남는다.

```text
Ghidra JVM
  Swing 도킹 패널 · Listing · 디코딩 · 게스트 상태 반영 · PcodeEmulator
         ↕ 표준 입출력
rax-worker  명령 경로 선택 · Rust 이식 연산 · 세션 · 기록 · 분석
         ↕ 전용 로컬 소켓
rax-ui      GPUI Inspector · 필요할 때만 실행
```

프로세스 경계에서만 전송용 데이터 구조(DTO)와 도메인 값을 변환한다. 워커는 `rax-application`을 연결하는 실행 파일이다. 실행 상태를 바꾸는 규칙은 `rax-core`에 한 번만 작성한다.

| 실행 위치 | 구성과 책임 |
| --- | --- |
| Ghidra JVM · `extension/` | [ProgramPlugin](https://ghidra.re/ghidra_docs/api/ghidra/app/plugin/ProgramPlugin.html)이 구성 요소를 조립한다. [ListingContextAction](https://ghidra.re/ghidra_docs/api/ghidra/app/context/ListingContextAction.html)으로 선택을 받고 Ghidra의 [프로세서별 상태 보정](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Emulation/src/main/java/ghidra/pcode/emu/ModifiedPcodeThread.java)을 Ghidra 실행 경로에만 적용한다. 이식 경로에서는 명령을 실행하지 않고 Rust가 계산한 변경분만 게스트에 반영한다. |
| 워커 · `crates/rax-worker/` | 응용 서비스에 메모리 저장소와 Java 호출 어댑터를 연결한다. 응용 서비스가 선택한 경로의 요청·응답을 전달하고 Inspector의 연결과 수명을 관리한다. |
| Inspector · `crates/rax-ui/` | [`gpui_platform::application()`](https://docs.rs/gpui_platform/0.3.0/gpui_platform/)과 `App::open_window`로 상세 창을 연다. 허용한 요청은 기록 조회, 검토 위치 통지, 명시적 Listing 이동뿐이다. 실행·편집 명령은 워커가 수신 단계에서 거부한다. |

### 요청부터 기록 확정까지

Java와 워커는 표준 입출력으로 통신한다. 워커와 Inspector는 Linux의 [`UnixStream::pair()`](https://doc.rust-lang.org/std/os/unix/net/struct.UnixStream.html#method.pair)로 만든 익명 소켓을 쓴다. Inspector에는 자신의 연결 끝만 상속한다. 리스닝 포트를 열지 않는다. UTF-8 JSON 앞에 본문 바이트 수를 4바이트 빅엔디언 정수로 기록한다. 길이가 상한을 넘으면 본문을 할당하기 전에 연결을 닫는다. 진단 로그는 표준 오류로 분리한다.

두 경로 모두 최초 연결과 재연결 때 `Hello`를 먼저 교환한다. 각 구성 요소는 빌드할 때 내장한 `product_version`, `build_id`, `target`, `protocol_version`과 지원 기능을 보낸다. 네 값이 모두 일치하고 상대가 필수 기능을 지원해야 프로그램 정보와 명령을 보낸다. 선택 기능은 양쪽이 지원하는 범위에서만 켠다. 불일치 시 Swing에 구성 요소별 기대값과 실제값을 표시하고 같은 ZIP으로 다시 설치하도록 안내한다.

1. Java가 프로그램 인스턴스와 [변경 번호](https://ghidra.re/ghidra_docs/api/ghidra/framework/model/DomainObject.html), 범위, 언어와 시작 문맥을 고정한다. 응용 서비스가 세션과 실행 ID를 발급한다. 상태를 바꾸는 요청에는 `RequestId`를 붙인다. 사용자 동작의 중복 여부는 [요청 키](#재전송과-중복-판정)로 판정한다. 같은 `Run`에서 보내는 여러 저장 묶음에는 각각 별도 키를 쓴다.
2. `ExecutionSession`이 명령을 허용하면 응용 서비스가 `ExecutionPort`를 호출한다. 응용 서비스는 `Step`에서 기계어 한 개, `Run`에서 기본 블록 안의 명령들을 처리한다. 두 방식 모두 [명령마다 판정을 마친 뒤](#명령별-판정과-묶음-저장) 다음 명령을 시작한다. `Run`에서는 완료한 결과를 묶어 저장한다. 실행마다 저장 확인을 기다리는 묶음은 최대 하나다. 확인 대기 중에는 취소와 상태 조회를 받되 다음 묶음을 실행하지 않는다.
3. 워커는 `Run` 한 번에 여러 묶음을 순차적으로 받는다. 각 묶음은 [`BatchKey`와 처리 이력](#재전송과-중복-판정)으로 재전송 여부를 먼저 검사한다. 처음 받은 묶음은 직전 확정 순번과 현재 세션 버전을 대조한 뒤 저장한다.
4. `rax-application`이 예상 `SessionVersion`과 다음 상태, 단계 기록, 서로 구분한 요청·묶음의 처리 이력를 `SessionRepository`에 넘긴다. 저장소는 버전이 일치할 때만 한 번에 반영한다. Java는 워커가 확정 순번을 회신할 때까지 해당 묶음의 결과와 복원 자료를 보관한다.
5. 저장이 성공하면 `StepsCommitted`나 `RunStopped` 같은 [도메인 이벤트](https://learn.microsoft.com/en-us/dotnet/architecture/microservices/microservice-ddd-cqrs-patterns/domain-events-design-implementation)를 전달한다. 응용 계층은 확정된 기록만 분석에 넘긴다. `RunId`와 마지막 확정 순번이 같은 하나의 읽기 전용 사본에서 두 화면의 PC, 변경 수와 원시 결과를 만든다. 확정 전에는 진행 상태만 바꾸며 실패한 명령의 변경값은 진단으로 분리한다. 이벤트와 IPC 메시지는 별도로 정의한다. 화면이 통지를 놓치면 마지막 확정 순번을 기준으로 기록을 다시 조회한다.
6. Inspector가 보낸 `StepRef`로 응용 서비스가 확정 기록의 주소를 찾는다. 행을 선택하면 워커가 실행별 검토 위치만 갱신한다. 사용자가 `Enter`나 더블클릭으로 이동을 요청할 때 `ListingPort`를 호출한다. Java가 활성 프로그램과 변경 번호를 다시 확인한다. 화면의 문자열이나 행 번호로 주소를 추정하지 않는다. 조회는 검토 ID를 사용하고 이동·변경 요청은 활성 ID와 프로그램 기준점을 모두 확인한다.

주소는 공간 ID와 폭을 보존한 16진수 오프셋으로 전달한다. [JSON의 정수 정밀도 제한](https://www.rfc-editor.org/rfc/rfc8259#section-6)을 고려해 64비트 주소와 값, 마스크는 고정 폭 16진수 문자열로 주고받고 비트 폭과 바이트 순서도 기록한다. 미확정 사유는 비트 범위와 사유 코드로 함께 보낸다. 폭을 넘는 입력이나 값·마스크·사유의 형식 오류는 수신 단계에서 거부한다. raw p-code는 원본 기준점, 주소, 명령 바이트와 문맥, 언어 정의가 같을 때만 재사용한다. Swing 이벤트 스레드와 GPUI 메인 스레드는 IPC나 에뮬레이션이 끝나기를 기다리지 않는다.

### 재전송과 중복 판정

`protocol_version=1`에서 사용자 요청, 명령 판정, 저장 묶음의 이력을 구분한다. 같은 키의 첫 입력을 보존하고 재전송은 그 입력과 대조한다. 모든 단계에서 현재 프로그램 기준점과 연결의 소유권부터 확인한다.

| 대상 | 중복을 판정하는 키 | 같은 키가 다시 도착했을 때 |
| --- | --- | --- |
| 사용자 동작 | `SessionId`, `RunId`, `RequestId` | 명령 종류와 옵션을 포함한 원 요청이 같으면 처리 상태나 기존 응답만 반환한다. 다른 요청은 거부한다. |
| 명령 판정 | 사용자 요청 키, 실행 내 예정 순번, 판정 시점 | PC·문맥·바이트·입력이나 대응 결과가 다르면 중단한다. 지연 응답은 현재 대기 중인 판정에만 연결하고 이미 계산하거나 반영한 단계를 반복하지 않는다. |
| 저장 | `BatchKey = (SessionId, RunId, RequestId, first_seq, last_seq)` | 직전 확정 순번, 원래 기대 버전과 단계별 전체 내용이 같으면 기존 확인 또는 처리 중 상태만 반환한다. 같은 키의 내용이 다르면 중단한다. |

범위는 양 끝을 포함한다. 새 묶음은 `first_seq = 직전 확정 순번 + 1`로 시작하며 `last_seq`까지 누락·중복 없이 이어져야 한다. 동일 키의 처리 이력을 먼저 조회한 뒤 새 묶음에만 현재 `SessionVersion` 검사를 적용한다. 다른 키가 이미 확정된 범위를 겹쳐 쓰면 거부한다. 앞 순번이 비면 실행을 진행하지 않고 누락된 기록을 요청한다. 저장 실패가 확정된 묶음의 재전송에는 실패 결과만 반환한다. 복원 뒤 사용자가 재개할 때는 새 `RequestId`로 미확정 순번부터 다시 시작한다.

예를 들어 요청 하나가 5~6단계와 7~8단계를 차례로 저장하고 5단계와 7단계의 PC가 같아도 두 명령은 구별된다. 8단계까지 저장한 뒤 첫 묶음을 다시 받으면 6단계까지의 기존 확인만 돌려주고 현재 확정 순번은 8로 유지한다. 늦게 온 5단계 판정을 7단계에 적용할 수 없다. 같은 키로 플래그 하나를 바꾸거나 6~7단계로 다시 묶어 보내면 거부한다. 재전송으로 버전·확정 순번·게스트 쓰기·분석 알림 횟수가 바뀌지 않아야 한다.

### 저장 실패와 응답 유실

Java는 묶음 시작 시점의 PC와 문맥, 변경 전 레지스터·플래그와 메모리, 초기화 여부, 확정 마스크와 미확정 사유를 복원할 수 있어야 한다. 명령 하나를 취소할 때는 그 명령의 변경만 되돌린다. **저장 실패가 확정되면 아직 확정하지 못한 묶음 전체를 역순으로 되돌린다.** 이 복원 자료는 1단계부터 필요하며 4단계의 사용자 체크포인트와 수명이 다르다.

아래는 워커가 4단계까지 확정한 뒤 Java가 5~6단계를 실행한 경우다. 복구 중에는 다음 실행과 초기화를 막고 마지막 확정 순번과 대기 사유를 표시한다. 취소는 접수하되 저장 결과를 확인한 뒤 [취소 순번](#실행-전이와-취소-경합)을 확정한다.

| 사건 | 처리 | 통과 조건 |
| --- | --- | --- |
| 저장소가 미반영을 확인 | Java가 묶음 시작 상태로 복원하고 워커와 실행 ID, PC, 확정 순번을 대조한다. 일치하면 일시 정지한다. 이미 취소를 수락했다면 마지막 확정 순번에서 종료한다. 복원·대조에 실패하면 오류로 종료한다. | 5~6단계는 분석과 화면에 나타나지 않는다. 재개는 4단계 복원 후 일시 정지한 경우에만 5단계부터 허용한다. 7단계로 건너뛰지 않는다. |
| 저장 결과 미확정 | 시간 초과만으로 실패를 단정하지 않는다. 같은 워커에 같은 식별자로 결과를 조회한다. 버전 충돌 시에는 이미 확정된 묶음인지 먼저 확인한다. | 조회 기한까지 확인할 수 없으면 해당 연결을 닫고 단절 규칙을 따른다. 결과를 추측해 재실행하거나 복원하지 않는다. |
| 6단계 저장 후 확인 응답만 유실 | Java가 같은 워커에 저장 결과를 조회하거나 같은 `BatchKey`로 보관한 묶음만 다시 보낸다. 워커는 기존 확정 순번을 회신한다. | 양쪽이 6단계를 유지한다. 명령 실행, 게스트 쓰기와 분석 알림을 반복하지 않는다. |
| 워커 종료·표준 입출력 단절 | 구체 실행을 멈춘다. 새 워커는 이전 메모리 저장소의 처리 결과를 알 수 없다. [단절 후 복구 규칙](#창과-프로세스의-수명)을 적용한다. | 이전 묶음이나 편집 명령을 새 워커에 자동 재전송하지 않는다. |

### 실행 전이와 취소 경합

| 현재 상태와 입력 | 허용하는 결과 |
| --- | --- |
| 준비·일시 정지에서 `Run` 또는 `Step` | 같은 `RunId`로 현재 PC부터 진행한다. `Step`은 명령 하나를 완료하면 일시 정지한다. 선택 끝이나 영역 이탈이 겹치면 실행을 종료한다. |
| 실행 한도 도달·감시점 정지 | 일시 정지한다. 한도에 걸린 미완료 명령은 복원하고 한도를 늘린 후 같은 ID로 재개한다. 실행 감시점은 정지한 명령부터, 데이터 감시점은 이미 확정한 명령의 다음 PC부터 진행한다. |
| 입력 필요·미지원 연산·미정의 값 의존·검증 불일치·잘못된 접근·실행 중 코드 덮어쓰기 | 실패한 명령 직전 상태에서 종료한다. 같은 ID로 재개하지 않는다. 입력 부족이면 누락된 범위를, 검증 불일치면 처음 어긋난 상태와 규칙을 표시한다. |
| 저장 결과 미확정·복원 실패 | [저장 결과](#저장-실패와-응답-유실)를 확인할 때까지 다음 실행을 보류한다. 복원 실패는 오류 종료다. |
| 실행 중 `Cancel` 수락 | 취소 대기로 전환한다. 기록 조회보다 취소를 먼저 처리하고 새 실행 요청을 막는다. |
| 취소 대기 중 Java가 마지막 완료 순번 `N`을 회신 | 미완료 명령은 복원한다. 이미 저장한 범위를 제외하고 취소 수락 후의 세션 버전으로 `N`까지 연속된 기록을 저장한 뒤 취소를 확정한다. `N` 이후의 결과는 거부한다. 저장 실패로 `N`까지 확정할 수 없으면 마지막 확정 상태로 복원하고 저장 오류를 알린다. |
| 정상 종료와 취소가 경합 | 세션별로 명령을 직렬화한다. 정상 종료가 먼저 확정됐으면 취소로 바꾸지 않는다. 취소 대기가 먼저 확정됐으면 늦은 정상 종료가 이를 덮어쓸 수 없다. |
| `Reset`·`Rerun`·입력 후 재실행·과거 시점 복원 | 요청을 수락할 때 새 `RunId`를 한 번 발급한다. `Reset` 뒤 `Run`은 준비된 ID를 사용한다. 복원 지점은 원래 `StepRef`로 연결한다. 이전 실행의 응답이 새 실행에 섞이지 않는다. |
| 프로그램 전환·수정·닫기 | 기존 세션을 무효화한다. 이미 확정한 기록은 이전 결과로 보존하고 실행 재개·주소 이동·원본 적용은 차단한다. |

명령의 허용 여부는 `rax-core`에서 결정한다. 실행 중이나 취소 대기 중에는 초기화·재실행·복원을 받지 않는다. 취소 대기 중 [저장에 실패](#저장-실패와-응답-유실)하면 실제로 저장한 마지막 순번까지만 보고한다. 저장소 장애로 종료 상태조차 기록할 수 없으면 실행을 차단하고 워커 단절 규칙을 따른다.

### 창과 프로세스의 수명

| 사건 | 기대 동작 |
| --- | --- |
| Java와 워커의 버전·빌드 불일치 | 연결과 실행을 중단한다. 이전 요청을 자동으로 재전송하지 않는다. |
| 워커와 Inspector의 버전·빌드 불일치 | 상세 연결을 닫고 해당 자식을 회수한다. Swing에서 진행 중인 실행과 취소, 확정된 기록은 유지한다. |
| Inspector 닫기 | `rax-ui`에 [`QuitMode::LastWindowClosed`](https://docs.rs/gpui/latest/gpui/enum.QuitMode.html#variant.LastWindowClosed)를 적용하고 워커가 자식을 회수한다. 검토 위치는 워커에 둔다. |
| GPU 초기화 실패·상세 창 비정상 종료 | 도킹 패널에 원인과 **다시 열기**를 표시한다. 실행·취소·요약은 유지한다. 오류가 반복돼도 자동 재시작하지 않는다. |
| Inspector가 기록을 제때 읽지 못함 | 별도 송신 작업과 크기를 제한한 큐를 쓴다. 중간 화면 알림은 최신 순번으로 합친다. 지연이 계속되면 상세 연결만 닫는다. 확정 기록과 취소·정지·무효화 결과는 워커에 보존한다. |
| 워커 종료·Java와의 통신 단절 | Java가 구체 실행을 멈추고 단절을 알린다. Inspector는 EOF를 받으면 종료한다. 양쪽이 확인한 체크포인트와 입력 기록이 남아 있고 프로그램 기준점이 같은 경우에만 새 실행으로 복원한다. 첫 배포에서는 새 세션으로 시작한다. Java는 저장 확인을 받지 못한 묶음의 로컬 변경을 역순으로 되돌린다. 복원에 실패하면 해당 게스트를 폐기한다. 단절된 실행을 이어 가거나 이전 명령을 자동으로 재전송하지 않는다. |
| 프로그램 변경·전환·닫기 | Java가 즉시 원래 대상의 마커와 이동 권한을 해제하고 취소를 요청한다. Inspector의 이전 기록에는 원래 프로그램 이름과 ‘다시 분석 필요’를 표시한다. 같은 주소가 있는 다른 프로그램으로 자동 연결하지 않는다. |
| CodeBrowser 종료 | 플러그인이 워커 종료를 요청한다. 워커는 Inspector를 종료하고 회수한다. 부모 연결의 EOF도 종료 신호로 처리한다. 종료가 지연되면 이 도구가 시작한 자식만 정리한다. |

### 상세 창 다시 열기

[`UnixStream::pair()`](https://doc.rust-lang.org/std/os/unix/net/struct.UnixStream.html#method.pair)는 이름 없는 두 소켓을 연결한다. 상세 창의 재연결은 다음 순서로 처리한다.

1. 연결이 끊기면 Swing에 단절 사유를 표시한다. Inspector는 EOF에서 창을 닫고 워커가 자식을 회수한다. 응답하지 않으면 종료 기한 후 워커가 시작한 해당 자식만 정리한다.
2. 사용자가 **상세 보기**나 **다시 열기**를 누르면 기존 자식 회수가 끝난 뒤 새 소켓 쌍과 `rax-ui` 하나를 만든다. 회수·시작 중 들어온 열기 요청은 하나로 합친다. 자동 재시작하지 않는다.
3. `Hello` 후 활성 실행과 검토 대상의 세션 ID·실행 ID를 각각 확인한다. 고정한 과거 실행이 남아 있으면 원래 `StepRef`를 복구한다. 최신 단계 추적 중이라면 현재 실행의 마지막 확정 단계를 표시한다. 보존 한도로 기록이 없어졌으면 그 사실과 **현재 실행** 동작을 표시한다. 다른 실행의 같은 순번으로 자동 이동하지 않는다.

### 실행 결과를 확정하는 규칙

- Listing의 [`Instruction.getPcode(false)`](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/model/listing/Instruction.java)는 정적 비교에 쓴다. Ghidra 실행 경로는 현재 문맥에서 해석한 [raw p-code](https://ghidra.re/ghidra_docs/languages/html/pcoderef.html)를 따른다. 흐름 재정의, 명령어 중간에서 끊긴 선택, 불연속 선택은 첫 버전에서 위치를 표시하고 거부한다.
- [Varnode](https://ghidra.re/ghidra_docs/languages/html/pcoderef.html)는 공간, 오프셋, 크기로 식별한다. 겹치는 레지스터는 같은 저장소를 공유한다. [메모리 접근과 분기](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html)에서 주소 단위 변환을 중복 적용하지 않는다. p-code 내부 상대 분기와 기계어 주소로의 분기를 구분한다.
- 명령 시작 시 PC와 문맥을 보관한다. 레지스터·플래그와 메모리는 처음 쓰기 전에 해당 범위의 값, 초기화 여부, 확정 마스크와 사유를 기록한다. Rust 변경분을 적용하거나 Ghidra가 같은 위치를 여러 번 써도 명령 직전의 첫 값을 유지한다. 완료한 명령의 변경 전 값은 [묶음 저장이 확인될 때까지](#저장-실패와-응답-유실) 보관한다.
- **취소·한도 도달·검증 불일치·미지원 연산·매핑 밖 접근·실행 중 코드 덮어쓰기**가 발생하면 진행 중인 명령을 중단한다. [`dropInstruction()`](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Emulation/src/main/java/ghidra/pcode/emu/PcodeThread.java)은 이미 쓴 값을 복원하지 않는다. Java 실행기가 부분 쓰기와 PC, 문맥, 초기화 여부를 직접 되돌리고 실패한 명령의 임시 연산 상태와 접근 기록을 버린다. 복원에 실패하면 해당 실행을 종료한다.
- 명령이 실제로 쓴 위치를 명세상 쓰기·보존·미정의 범위와 대조한다. 쓰기 전후 값이 같아도 필요한 쓰기가 있었는지, 보존할 위치를 다시 쓰지는 않았는지 확인한다. 정의된 출력이 누락된 경우에는 사전 승인된 `ghidra_corrected` 규칙만 보완할 수 있다. `rust_port`가 출력을 누락하면 `semantic_mismatch`로 중단한다.
- 모든 쓰기는 게스트 안에 한정한다. 오류가 발생한 단계는 진단용으로만 남기고 `StepsCommitted`에 포함하지 않는다. 이미 저장한 기록에서 뒤늦게 불일치를 발견하면 해당 단계부터 파생된 결론, 캐시와 원본 적용 권한을 무효화한다.

### 명령별 판정과 묶음 저장

`Run`은 저장 횟수를 줄이기 위해 완료한 단계들을 묶는다. **현재 명령의 출력이 다음 명령의 입력이 되기 전에 값과 마스크, 사유가 모두 동기화돼야 한다.** 판정 응답과 저장 확인 응답은 구분한다.

1. Java가 프로그램 기준점과 해당 주소의 문맥·바이트, 필요한 입력을 읽는다. `rax-core`의 지원표로 경로를 먼저 결정한다. `Step`과 `Run`은 매 명령에 같은 규칙을 사용한다. 미확정 비트가 있을 때는 임의의 숫자를 읽기 전에 [입력 판정](#미확정-입력-판정)을 거친다.
2. `rust_port`에서는 Ghidra의 해당 명령 실행을 건너뛰고 이식 함수가 다음 PC와 변경분을 계산한다. `ghidra`와 `ghidra_corrected`에서만 Ghidra가 실행하며 후자는 허용된 출력만 보완한다. 요청과 응답은 프로그램 기준점과 [명령 판정 키](#재전송과-중복-판정), PC와 입력을 대조한다. [명령별 호출 증거](#명령별-호출-증거)를 이 키와 연결한다.
3. Java는 **첫 쓰기 전**에 복원 자료를 확보한다. `rax-application`은 다음 PC, 레지스터·플래그·메모리 변경분, 마스크와 사유, 실행 경로를 반환한다. Java는 식별자와 취소 여부를 검사한 뒤 아직 반영하지 않은 변경만 적용한다. 쓰기 목록과 반영한 값을 재조회해 대조한다. 값, 마스크, 사유나 다음 PC가 다르면 복원하고 중단한다.
4. 대조가 끝나면 이 명령을 완료 목록에 넣고 다음 명령을 허용한다. 판정할 때마다 묶음을 저장할 필요는 없다. 워커가 묶음을 저장한 뒤에만 `StepRef`를 공개하고 분석·화면에 반영한다.
5. 판정 대기나 반영 도중 취소·단절·시간 초과·불일치가 발생하면 뒤 명령을 실행하지 않는다. 미완료 명령과 보완한 상태를 명령 직전으로 복원하고 늦은 응답을 버린다. 연결과 프로그램 기준점이 유효하면 묶음에서 이미 완료한 연속 구간을 반드시 저장해 확정한다. 첫 명령부터 실패하면 완료 수를 늘리지 않는다. 저장소가 미반영을 확인하면 미확정 묶음 전체를 역순으로 복원한다. 확인 응답 유실과 연결 단절은 [복구 규칙](#저장-실패와-응답-유실)을 따른다.

### 미확정 입력 판정

Java는 명령의 실제 읽기 범위를 확정하면서 비트별 마스크와 사유를 검사한다. 메모리는 유효 주소를 계산한 뒤 데이터에 접근하기 직전에 검사한다. 구체 저장소에는 값이 남아 있어도 의미상 미정의일 수 있다. [미초기화 읽기 콜백](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Emulation/src/main/java/ghidra/pcode/emu/PcodeEmulationCallbacks.java)은 추가 검출 수단이다. 진행 도중 입력 부족을 발견하면 부분 쓰기부터 복원한다.

구체 값이 없어도 결과를 확정할 수 있는 입력은 지원표에 미리 등록한다. `EOR W0,W0,W0`은 [QEMU에서 이식한 동일 입력 분기](#동일-피연산자와-이식-근거)로 계산한다. 이식 대상 밖의 `xor eax,eax`도 같은 시점의 동일 입력임을 증명하면 `rax-core`에서 독립 구현한 규칙으로 계산한다. 후자는 `synthesized`로 기록한다. 두 경우 모두 명령 전 상태를 기준으로 목적지, 보존 비트, 플래그별 값·마스크·사유와 다음 PC를 함께 반영하고 저장 실패 시 초기화 여부까지 복원한다. 중단된 명령에서 PC만 넘기지 않는다. `rax-analysis`는 확정 기록만 읽는다.

첫 배포에서는 다음 PC, 필요한 분기 조건과 접근 주소, 명령이 정의하는 쓰기 비트가 확정될 때만 결과를 반영한다. 미확정 비트에는 입력 누락(`missing_input`) 또는 명세상 미정의(`arch_undefined`) 사유를 붙인다. 비트 0은 최하위 비트다. 미확정 범위는 시작 비트와 길이로 표현하고 겹치거나 빠진 비트가 없도록 한다.

명세상 결과가 하나로 정해진 경우 비교기는 다음 세 조건을 모두 요구한다.

1. 비트 폭과 확정 마스크가 같다.
2. 각 미확정 비트의 사유가 같다. 같은 사유의 인접 범위를 합쳐 비교한다. 확정 비트에 사유가 붙거나 미확정 비트의 사유가 없으면 거부한다.
3. 알려진 비트에서 `((실제값 XOR 기대값) AND 기대마스크) = 0`이다.

값의 미확정 사유와 명령의 정지 사유는 구분한다. 예를 들어 `AF`의 마스크가 0으로 같아도 `arch_undefined`를 `missing_input`으로 바꾸면 비교에 실패한다.

| 비트 상태 | 저장과 다음 명령에서의 처리 |
| --- | --- |
| 보존 | 쓰지 않은 비트는 이전 값과 마스크, 미확정 사유와 출처를 유지한다. 상위 비트를 0으로 확장하는 쓰기는 보존에 포함하지 않는다. |
| 입력 부족 | 필요한 범위를 증명할 수 없으면 `missing_input`으로 멈춘다. 부족한 위치를 알려 주고 입력을 보충하면 새 실행으로 시작한다. |
| 명세상 미정의 | [x86 `XOR` 뒤의 `AF`](https://cdrdv2-public.intel.com/929356/334569-093-sdm-vol-2d.pdf#page=44)와 [`TEST` 뒤의 `AF`](https://cdrdv2-public.intel.com/782151/253667-sdm-vol-2b.pdf#page=706)는 확정 마스크를 지우고 `arch_undefined`로 기록한다. 정의된 출력은 유지한다. 이후 연산이나 제어 흐름이 이 비트에 의존하면 `undefined_dependency`로 멈춘다. 입력 보충을 요청하지 않는다. |
| 명세가 여러 결과를 허용 | 허용 집합과 그 조건을 기록하고 집합 밖 결과는 실패로 처리한다. 집합 안의 한 번의 관측을 모든 실행에 일반화하지 않는다. |
| 미구현·검증 불일치 | 검증 범위 밖이면 실행 전 `unsupported`로 거부한다. 지정된 경로의 실행과 허용된 보완을 마친 뒤에도 정의된 출력이 누락되거나 틀리면 `semantic_mismatch`로 중단한다. 실행기 오류는 미확정 사유로 저장할 수 없다. |

Java는 구체 값과 별도로 마스크와 사유를 유지한다. 미확정 부분과 무관하게 출력이 결정됨을 입증하면 [명령별 판정 절차](#명령별-판정과-묶음-저장)에 따라 반영한다. 그렇지 않으면 멈추고 복원한다. 입력 보충으로 해결할 수 없는 명세상 미정의 값에 의존하면 `undefined_dependency`를 우선 표시한다. 진단에는 관련 범위별 사유를 모두 남긴다.

[CSV 18건](cpu-smoke-cases.csv)과 별도로 아래 세 조건을 두 언어에서 각각 시험한다. CSV의 `clear`는 입력 레지스터의 모든 비트를 1로 초기화한 사례다.

| 조건 | x86-64 | AArch64 | 기대 결과 |
| --- | --- | --- | --- |
| 같은 미초기화 값 | `xor eax,eax` | `eor w0,w0,w0` | 두 피연산자가 같은 값임을 확인한다. 64비트 결과는 0이고 한 단계만 확정한다. x86의 `AF`는 `arch_undefined`다. |
| 서로 다른 미초기화 값 | `xor eax,ebx` | `eor w0,w0,w1` | 두 마스크가 같아도 값이 같다고 추정하지 않는다. 입력이 필요하며 PC와 목적지는 그대로다. |
| 8바이트 중 하위 4바이트만 초기화 | `mov rax,[rsp]` | `ldr x0,[sp]` | `missing_input`으로 중단한다. 상위 4바이트의 미확정 마스크와 사유는 소스 메모리와 입력 진단에 유지한다. 목적지, PC와 확정 순번은 바뀌지 않는다. |

경계 시험에는 `xor ax,ax`와 `xor eax,eax`의 상위 비트 차이, 일부만 알려진 값과 0의 AND, 같은 주소를 서로 다른 쓰기 전후에 읽는 경우를 포함한다. 결과가 0이라고 해서 이전 입력이나 보존한 비트까지 알려진 것으로 처리하지 않는다.

## Emulation 기능 설계

[Assist Emulation](https://docs.hex-rays.com/add-ons/assist/concepts/emulation)과 [기능별 지원표](https://docs.hex-rays.com/add-ons/assist/reference/requirements)를 기준으로 자동 함수 분석, CPU 실행, 프로세스 실행을 분리한다. Assist의 CPU별 지원 목록과 ARM 모드별 제약은 해당 제품의 동작이다. GhidraRAX는 두 대상의 실행 모드별로 메모리 기록과 감시, 문자열 추출을 직접 검증해 표시한다.

### Unicorn과 QEMU에서 가져올 기능

[Unicorn](https://www.unicorn-engine.org/)의 세밀한 CPU 제어와 [QEMU 사용자 모드](https://www.qemu.org/docs/master/user/index.html#user-mode-emulation)의 프로그램 실행 방식을 구분한다. Unicorn과 QEMU 원본 실행기에는 합성 시험 입력만 전달한다. 기본 ZIP에서 외부 원본 엔진과 바인딩은 제외한다. 제품에 포함할 Rust 이식 모듈은 [Rust 이식과 라이선스 검증](#rust-이식과-라이선스-검증)을 먼저 거친다.

| 단계 | 참고할 기능 | GhidraRAX에서 구현할 동작 |
| --- | --- | --- |
| 2 · 선택 실행 | [Unicorn의 명령·블록·메모리 훅](https://raw.githubusercontent.com/unicorn-engine/unicorn/2.1.4/include/unicorn/unicorn.h) | 주소 범위와 이벤트 종류를 선택한다. 블록 진입, 명령 시도, 읽기·쓰기·실행 접근, 매핑 누락과 권한 위반을 구분한다. |
| 4 · CPU 세션 | 레지스터 일괄 조회와 설정, 메모리 영역과 권한 관리, 실행 문맥 저장 | 여러 레지스터를 같은 시점에서 읽고 쓴다. 주소 공간별 읽기·쓰기·실행 권한을 검사한다. 체크포인트는 CPU 문맥, 메모리 변경분, 매핑과 권한, 마스크와 사유를 함께 복원한다. |
| 7 · 프로세스 실행 | [QEMU의 사용자 공간 로더와 시스템 호출 변환](https://www.qemu.org/docs/master/user/main.html) | ELF를 적재하고 게스트 ABI에 맞는 시작 상태를 만든다. 호출 번호와 인자를 해석해 가상 서비스에 전달한다. 시그널·스레드·모듈의 변화를 실행 기록과 연결한다. |

[QEMU의 실행 계측](https://www.qemu.org/docs/master/devel/tcg-plugins.html)에서도 명령 진입 시점에는 완료 여부를 알 수 없다. GhidraRAX는 진입과 메모리 접근 시도를 임시로 수집한다. [명령별 판정](#명령별-판정과-묶음-저장)을 거쳐 저장까지 성공한 접근만 완료 순번과 연결한다. 실패한 시도는 진단에만 남긴다. 상세 수집을 꺼도 접근 권한 검사, 판정, 복원과 취소는 유지한다.

블록 단위로 실행할 때는 CPU 종류와 기능, 시작 PC·문맥, 코드 바이트와 매핑·권한을 [변환 캐시](https://www.qemu.org/docs/master/devel/tcg.html)의 재사용 조건에 포함한다. 코드나 매핑이 바뀌면 영향을 받는 항목을 무효화한다. 첫 배포에서 실행 중 코드 덮어쓰기를 거부하는 규칙은 유지한다. 단일 단계와 결과가 일치하고 실제로 빨라지는 경우에만 최적화를 켠다.

### 자동 함수 분석

사용자가 Listing이나 Decompiler에서 **Analyze Function**을 선택하면 현재 함수를 백그라운드에서 분석한다. 자동 분석을 켜면 CodeBrowser에서 다른 함수로 전환할 때도 한 번 실행한다. 자동 분석은 별도 세션을 사용한다. 수동 실행의 입력·고정 범위·확정 순번이나 Inspector에서 검토 중인 단계를 바꾸지 않는다. 같은 함수 안에서 커서만 옮길 때는 다시 실행하지 않는다. 자동 분석을 꺼도 수동 실행은 사용할 수 있다. 전체 에뮬레이션을 끄면 정적 분석 결과만 보여 준다.

1. 함수의 p-code, 교차 참조, 호출부를 읽는다. 디컴파일 결과가 있으면 인자와 데이터 흐름 파악에 쓴다. 호출부에서 확인한 값, 사용자가 지정한 값, 추정한 입력을 구별한다.
2. 정적 조회와 여러 입력의 짧은 실행에 **합계 약 500ms**를 배정한다. 작업마다 남은 시간을 확인한다. 한도에 도달하면 완료한 범위와 정지 이유만 돌려준다. 이 값은 협력적 중단 목표이며 입력별로 새로 배정하지 않는다.
3. 캐시 키에는 [재현에 필요한 값](#기록과-비교)과 프로그램 기준점, 함수 진입점, 분석 규칙 버전과 한도를 넣는다. 같은 요청이 겹치면 한 번만 실행한다. 바이트·문맥 변경, Undo, 재분석, 도구나 규칙 변경 뒤에는 이전 결과를 재사용하지 않는다. 부분 결과를 완전한 결과로 반환하지 않는다.
4. 확인한 분기, 구성된 문자열, 읽거나 쓴 범위에 입력과 명령어 주소를 연결한다. 예산을 소진하면 **부분 완료**와 마지막 조사 지점을 남긴다. 분석하지 못한 범위는 ‘해당 없음’이나 ‘발견되지 않음’으로 집계하지 않는다.

### 일회 실행과 CPU 세션

일회 실행은 결과를 반환한 뒤 상태를 폐기한다. 세션은 초기 입력, 현재 위치, 메모리, 실행 모드와 분석 기록을 유지한다. 아래 도구명은 [공개 기능 목록](https://docs.hex-rays.com/add-ons/assist/reference/requirements)과의 대응을 나타낸다.

| 기능 | 구현 및 검증 기준 |
| --- | --- |
| `emulate`, `emulate_function` | 선택 영역, 기본 블록, 함수 진입점부터 실행한다. [CompilerSpec](https://ghidra.re/ghidra_docs/api/ghidra/program/model/lang/CompilerSpec.html)과 함수의 실제 호출 규약으로 인자·스택·반환 위치를 준비한다. ABI를 확정하지 못하면 인자를 임의 배치하지 않고 명시 입력을 받는다. |
| `emulate_start`, 단계 실행, 지정 주소까지 실행, 조회와 종료 | 지정 주소의 명령을 실행하기 직전에 정지한다. 단일 단계 반복과 연속 실행에서 같은 주소와 상태를 얻어야 한다. 종료하면 해당 세션의 가상 메모리와 자원을 해제한다. |
| 초기 상태와 모드 | 레지스터 값을 편집하고 메모리를 매핑해 읽고 쓴다. 영역 목록과 가상 주소 변환 결과를 표시한다. `system`은 CPU와 장치 에뮬레이션, `user`는 사용자 공간 실행에 쓴다. 처음 선택한 모드를 복원·분기한 세션도 상속한다. 인터럽트 주입과 MMIO는 대상 장치의 동작을 구현한 경우에만 허용한다. |
| `emulate_watch` | 주소 공간과 범위, 읽기·쓰기·실행, 기록 또는 정지를 선택한다. 실행 감시점은 해당 명령 직전에, 데이터 감시점은 접근한 명령을 확정한 직후에 멈춘다. 명시적으로 재개할 때 같은 실행 감시점에서 즉시 다시 멈추거나 쓰기를 중복하지 않아야 한다. |
| 체크포인트, 복원, 세션 분기, 비교 | PC와 문맥, 레지스터, 메모리 변경분, 확정 마스크와 범위별 미확정 사유, 입력의 출처, 심볼릭 제약, 가상 런타임 상태와 난수 시드를 함께 보존한다. 두 세션에서 입력을 달리해도 원본 스냅샷은 유지한다. 복원은 같은 세션의 새 실행으로 시작하고 분기는 원본을 참조하는 새 세션으로 시작한다. 변경된 영역만 복사해 두 시점의 차이를 표시한다. |
| `extract_strings` | 스택과 버퍼 쓰기를 시간순으로 모아 문자열과 생성 주소를 연결한다. 덮어쓰기와 널 종료를 검사한다. 결과가 비어 있으면 해당 입력과 경로에서 관찰되지 않았다고 표시한다. |
| 간접 분기와 경로 탐색 | 실제로 계산한 목적지, 대체 입력으로 확인한 경로, 조건식만 얻은 후보를 구분한다. 경로 수와 깊이, 반복 횟수, 풀이 시간을 제한한다. 새 입력은 구체 실행으로 다시 확인한다. 시간 초과나 탐색 한도는 ‘미확인’으로 남긴다. 불가능하다는 결론은 검증한 제약과 가정의 범위로 한정한다. |
| 입력 출처 추적(taint tracking)과 심볼릭 실행 | 레지스터·메모리의 입력 출처를 p-code 연산에 따라 전파한다. 비트벡터 제약과 선택적 Z3 연동을 추가한다. 가상 런타임이나 스텁을 거친 결과에는 입력 출처가 부정확할 수 있음을 표시한다. 초기에는 심볼릭 실행과 호출 가로채기를 함께 요청하면 실행 전에 거부한다. |

### 외부 호출과 복원

4단계에서 외부 호출을 처리할 때는 호출 명령이 스택이나 링크 레지스터를 바꾸기 **전**에 복원 지점을 잡는다. 외부 심볼에 사용자 지정 스텁이 있으면 우선 적용하고 없으면 내장 구현을 찾는다. 스텁에는 반환값과 허용된 메모리 변경을 선언한다. 내장 함수는 게스트 힙 할당, 메모리·문자열 처리, 변환과 서식 출력, 환경값, 시드 기반 난수, 종료 처리 순으로 추가한다.

스텁과 내장 구현이 모두 없거나 호출 도중 한도를 넘으면 호출 전 상태로 되돌리고 심볼과 정지 이유를 보여 준다. 호스트 라이브러리로 대체 실행하지 않는다. 스텁 우선순위, 일부만 쓴 뒤 실패하는 호출, 힙 한도 초과를 각각 시험한다. 복원 뒤 Java의 게스트 상태와 워커의 확정 순번이 호출 전과 일치하고 Inspector에도 같은 값이 표시돼야 한다.

### 프로세스 실행

`emulate_process`는 x86-64와 AArch64용 Linux ELF부터 지원한다. OS가 없는 대상은 CPU·장치 세션에서 다룬다. [QEMU 사용자 모드](https://www.qemu.org/docs/master/user/index.html#user-mode-emulation)는 같은 운영체제에서 다른 CPU용 프로그램을 실행할 수 있다. 이 방식의 ABI 처리를 참고하되 GhidraRAX는 게스트 자원을 자체 관리한다.

1. ELF의 적재 구간, 주소와 접근 권한을 검사하고 진입점, 초기 스택, `argv`·`envp`·보조 벡터를 구성한다. 정적 ELF로 시작한다. 동적 ELF는 사용자가 지정한 게스트 파일 트리에서 인터프리터와 의존 모듈을 찾고 적재 주소와 해시를 기록한다.
2. 시스템 호출을 게스트별 번호·레지스터·자료형·구조체 배치에 따라 해석한다. 가상 파일 기술자, 메모리 매핑, 표준 입출력과 종료부터 구현한다. 반환값과 오류를 해당 ABI대로 반영한다. 미지원 호출은 호출 주소·번호와 이유를 남기고 중단한다.
3. 시그널과 스레드는 가상 상태로 관리한다. 스레드별 레지스터와 시그널 마스크, 공유 메모리, 스케줄 순서를 기록한다. 지원하지 않는 원자 연산과 메모리 순서의 결과를 추정하지 않는다. 단일 스케줄의 일치를 모든 실행에 일반화하지 않는다.
4. Inspector에서 적재 모듈, 호출 순번, 스레드, 인자, 반환값, 표준 출력·오류와 종료 사유를 조회한다. 주소를 선택하면 해당 호출을 실행한 확정 단계로 연결한다.

[QEMU의 시스템 호출 변환](https://www.qemu.org/docs/master/user/main.html#system-call-translation)은 호스트 커널 서비스를 이용한다. [QEMU의 보안 범위](https://www.qemu.org/docs/master/system/security.html)에 따라 사용자 모드 자체에 격리를 맡기지 않는다. QEMU 비교 시험은 별도 시험 환경에서 직접 만든 합성 ELF만 사용한다. 실제 사용자 프로그램은 QEMU로 보내지 않는다. GhidraRAX는 게스트 명령이나 시스템 호출을 호스트에서 직접 실행하지 않으며 호스트 파일·네트워크·환경으로 자동 연결하지 않는다.

동일한 입력 파일·모듈 버전, 환경값, 가상 시각, 시드, 스케줄과 실행 횟수로 세 번 반복해 출력과 최종 상태를 비교한다. 실행기마다 달라지는 호스트 PID와 시간은 비교 필드에서 분리한다. Windows PE와 Darwin Mach-O는 각각의 ABI와 로더를 별도로 검증한 뒤 추가한다. 펌웨어는 CPU·장치 세션의 지원 조건을 적용한다.

### 자원 제한과 취소

다음은 [Assist의 공개 제한](https://docs.hex-rays.com/add-ons/assist/reference/requirements#emulation-resource-limits)을 참고한 초기 시험값이다. 실제 배포 기본값은 두 대상의 실행 시간과 메모리 사용량을 측정한 뒤 정한다.

| 항목 | CPU 세션 | 프로세스 세션 |
| --- | --- | --- |
| 동시 세션과 저장 상태 | 세션 16개, 세션당 체크포인트 32개, 전체 저장 상태 256 MiB | 세션 4개 |
| 게스트 메모리 | 기본 64 MiB, 최대 256 MiB | 기본 128 MiB, 최대 256 MiB |
| 기록과 실행량 | 세션 내 활성·과거 실행을 합쳐 기록 10만 건, 추적 시 명령어 50만 개, p-code 연산 수 별도 제한 | 콘솔 1 MiB, 기본 실행 단위 1만 회 |
| 수동 실행 시간 | 기본 5초 | 기본 5초 |

한도에 도달하면 확정한 기록을 임의로 덮어쓰지 않는다. 새 기록을 받기 전에 중단하고 사용자가 저장하거나 과거 기록을 닫을 수 있게 한다. 닫힌 기록의 식별자를 재사용하지 않는다.

명령어 내부 반복도 취소할 수 있도록 p-code 단계에서 한도를 검사한다. 실행 한도에 도달하면 미완료 명령을 복원하고 일시 정지한다. 이미 사용한 양과 남은 한도를 표시한다. 한도를 늘려도 같은 실행의 누적량과 순번은 유지한다. 저장된 세션을 임의로 삭제하지 않는다. 재현성 시험에서는 명령 수를 고정한다. 실제 시간 제한에 걸린 실행은 중단 지점을 따로 기록한다.

## Ghidra에서 분석하고 결과를 반영하는 방법

### 조회와 시각화

Listing과 Decompiler의 우클릭 메뉴에서 [분석 기능](https://docs.hex-rays.com/add-ons/assist/concepts/tools-and-actions.md)을 직접 실행한다. Swing에서 현재 함수와 선택 범위를 지정하고 GPUI에서 해당 세션의 기록과 근거를 검토한다. 조회 기능은 프로그램을 수정하지 않는다.

| 화면 | 동작 |
| --- | --- |
| 함수와 참조 | 디스어셈블리, 디컴파일 결과, p-code, 호출자와 피호출자, 교차 참조, 문자열, 가져오거나 내보낸 심볼과 지역 타입을 함께 조회한다. |
| 실행 기록 | 명령 순서에 따라 레지스터와 메모리 변화를 표시한다. 같은 주소를 반복 방문하면 순번을 구별한다. 감시한 값이 바뀐 단계에서 쓰기 명령으로 이동한다. |
| 분기와 데이터 흐름 | 제어 흐름 그래프에 실제로 지난 간선을 표시한다. 조건에 사용한 플래그와 피연산자를 마지막으로 기록한 명령어까지 추적한다. 계산한 후보와 실제 실행한 경로를 구분한다. |
| 타입과 메모리 | 같은 포인터를 기준으로 접근한 오프셋과 폭을 모아 구조체 필드 후보를 표시한다. 접근이 겹치거나 크기가 다르면 근거 주소를 나란히 보여 준다. 가상 함수 테이블과 복수 레지스터 반환은 호출부와 대조한다. |

### 분석 정밀도와 재현율

합성 프로그램의 양성·음성·경계 사례를 기능과 아키텍처별로 구분한다. 분석 결과를 보기 전에 정답과 일치 기준을 작성하고 검토한다. 규칙 개발에 사용한 프로그램과 그 변형은 평가 자료에서 분리한다. 예를 들어 분기 근거는 실행 순번과 조건을 만든 단계까지, 문자열은 시작 주소·길이·인코딩·바이트까지 일치해야 한다. 같은 주소를 여러 번 지난 기록은 단계별로 구분한다.

- 예측과 정답을 일대일로 대응시킨다. 값과 위치, [근거 종류와 가정](#기록과-결론의-구분), 출처와 근거 순번이 모두 맞아야 TP다. 잘못 보고한 항목과 중복 보고는 FP, 찾지 못한 정답은 FN이다. 잘못된 위치나 근거는 오탐과 누락을 함께 일으킬 수 있다.
- 양성과 음성을 함께 넣은 평가 자료에서 [정밀도와 재현율](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.precision_recall_fscore_support.html)은 각각 `TP / (TP + FP)`와 `TP / (TP + FN)`으로 계산한다. 건수와 완료·중단·보류 건수를 함께 표시한다. 분모가 0이면 ‘미측정’이다. 디컴파일 실패나 시간 초과로 놓친 정답도 FN에 남긴다.
- **잘못된 사실 확정, 근거 종류의 임의 변경과 가정 표시 누락은 각각 0건이어야 한다.** 스텁에서 온 값을 맞혔더라도 ‘실행 관측’만 표시해 가정을 숨기면 실패다. 명령 상태와 분기 근거처럼 정답이 결정된 필수 사례는 오탐과 누락도 허용하지 않는다. 중단이 기대 결과이면 위치와 사유를 대조한다.
타입 추정처럼 후보를 제안하는 기능에는 통합 지표와 별도로 다음 음성 검사를 적용한다.

| 음성 사례의 단위 | 판정 기준 |
| --- | --- |
| 이진 판정 단위와 전체 음성 수가 정해짐 | 실제 음성 중 잘못 양성으로 판정한 수를 `FP_neg`, 정확히 음성으로 판정한 수를 `TN`으로 센다. [오탐률](https://developers.google.com/machine-learning/crash-course/classification/accuracy-precision-recall) `FP_neg / (FP_neg + TN)`이 사전 상한 이하여야 한다. 미완료·보류는 TN으로 세지 않는다. |
| 가능한 음성 전체를 셀 수 없음 | 고정한 음성 사례마다 잘못 제안한 후보 수를 세고 사례별 상한을 적용한다. 임의로 TN을 정해 오탐률을 계산하지 않는다. |

예를 들어 양성 100건을 맞히고 이진 음성 5건을 모두 틀리면 정밀도는 약 95.24%, 재현율은 100%지만 음성 오탐률은 100%다. 판정기 시험에서 음성 오탐 허용치를 0건으로 두면 이 결과는 실패해야 한다. 이 수치는 예시이며 제품 측정값이 아니다.

기능 도입 전에 아키텍처별 최소 정밀도·재현율, 음성 검사 방법과 상한을 검토해 고정한다. 양성·음성 중 어느 한쪽이 없거나 필수 값이 미측정인 경우, 필수 음성 사례가 미완료인 경우, 한 기준이라도 충족하지 못한 경우 해당 기능의 배포를 막는다. 음성 전용 대조군은 오탐 검사로 판정하고 정밀도나 재현율의 분모가 0이라는 이유로 실패시키지 않는다. 전체 평가에는 양성과 음성이 모두 필요하다. 다른 아키텍처의 평균으로 미달을 상쇄하지 않는다. 사용자 프로그램에 벤치마크 수치를 개별 결과의 확률로 표시하지 않는다.

### 반복 작업과 내보내기

Ghidra 스크립트에서도 명시한 주소 목록을 같은 입력으로 반복 분석할 수 있게 한다. 항목마다 처리한 주소, 결과와 중단 사유를 기록한다. 함수 시그니처 대조, 구조체 필드 정리와 선택한 바이트의 YARA 규칙 내보내기는 미리보기와 함께 제공한다. 보고서에 넣을 화면은 사용자가 선택한다.

### 변경 검토와 복원

1. 분석 결과의 주소, 근거와 가정을 Ghidra 변경 검토 화면으로 가져온다. Java 응용 계층이 프로그램 기준점, 편집 대상, 현재 값과 새 값으로 `ChangeSet`을 만든다. 추정 후보는 미리 선택하지 않는다. 근거 종류·가정 표시가 원기록과 다르거나 근거가 빠진 결과, 무효화된 결과, 미확정 값과 검증 불일치에 의존하는 변경은 적용하지 않는다.
2. 승인할 때 선택한 항목, 근거와 적용 범위를 고정한다. 가정이나 추정에 의존하는 후보는 그 사실과 근거를 확인한 후 사용자가 개별 선택해야 한다. 승인은 분석 결과의 근거 등급을 올리지 않는다. 근거, 범위나 값이 달라지면 새로 승인받는다. Inspector에서 행을 고르는 동작은 편집 승인이 아니다.
3. [Ghidra 트랜잭션](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Project/src/main/java/ghidra/framework/model/DomainObject.java)이 이미 열려 있다면 쓰기를 보류한다. 다른 작업의 트랜잭션에 합류하지 않는다. 대기한 뒤에는 프로그램 기준점과 변경 전 값을 다시 대조한다. 달라졌으면 검토 화면으로 돌아가 새 승인을 받는다.
4. Ghidra 어댑터가 같은 프로그램의 편집을 조율해 **독립적인 트랜잭션**을 확보한 뒤 실제 쓰기 직전에 대상을 다시 확인한다. `getCurrentTransactionInfo()`를 한 번 조회한 뒤 다른 편집이 시작될 수 있다. 확인 시점부터 최종 커밋까지 다른 편집과 분리할 수 있음을 검증하기 전에는 해당 환경에서 미리보기만 제공한다.
5. 승인한 항목 중 하나라도 실패하면 독립된 변경 묶음 전체를 취소한다. `endTransaction`이 최종 커밋 성공을 반환한 경우에만 `ProgramEdited`를 한 번 알린다. 결과가 불분명하면 원본을 다시 조회하고 자동 재시도하지 않는다. Java는 영향받은 함수의 디컴파일 결과와 진단을 갱신한다. 응용 계층은 이전 기준점의 세션과 캐시를 무효화한다.

첫 배포에서는 **외부 편집과 Undo가 이전 결과를 무효화하는지** 확인한다. 재분석이나 외부 편집을 감지하면 이전 기준점의 세션과 분석 캐시도 무효화한다. 5단계부터 플러그인이 적용한 변경 묶음만 Undo 한 번으로 복원하는지도 확인한다. 게스트 체크포인트를 복원해도 원본 프로그램은 유지한다. 알림이 유실되면 재연결 시 프로그램 기준점을 대조한다. 분석 결과 저장과 파일 내보내기는 별도 작업이다.

### 기록과 비교

세션은 기본적으로 메모리에 둔다. 사용자가 저장한 [분석 기록](https://docs.hex-rays.com/add-ons/assist/concepts/memory)에는 결과뿐 아니라 다음 재현 조건을 포함한다.

- **분석 대상**은 프로젝트 식별자, 입력 파일의 SHA-256, 실제 로드한 범위의 바이트 해시, 이미지 베이스, 주소 공간과 매핑·재배치 정보로 식별한다. 원본 파일을 확인할 수 없으면 그 사실을 남긴다.
- **실행 조건**에는 언어 ID와 언어 정의 해시, 명령어 바이트와 시작 문맥과 실행 중의 문맥 변화, 호출 규약, 레지스터·메모리의 값, 확정 마스크와 범위별 미확정 사유, 입력 출처, 스텁, 실행 한도와 해당되는 경우 시드·가상 시각·스케줄을 포함한다.
- **검증 이력**에는 `schema_version`, 제품·빌드·Ghidra·분석 규칙 버전, 이식 모듈의 원본과 빌드 식별자, 명령별 실행 경로·호출 수, 실행 순번, 근거 단계와 종류, 가정의 출처, 검증 범위와 정지 사유를 기록한다. 재실행에 필요한 입력이 없으면 ‘재현 불가’로 표시한다.

다시 열 때 열린 프로그램의 바이트·문맥과 기록의 출처를 대조한다. 이전 프로그램 인스턴스 ID나 변경 번호를 재사용하지 않는다. 대상이나 검증 규칙이 달라졌으면 과거 기록을 보존하고 다시 검증하기 전까지 현재 결과로 적용하지 않는다.

기록을 열 때는 [저장 형식 번호](#버전별-기준값과-호환성)를 먼저 확인한다. 지원하는 이전 형식은 사본에서 순서대로 변환한다. 다시 읽어 실행 순번, 입력, [값·마스크·사유](#미확정-입력-판정), 근거 종류와 가정, 결과가 보존됐는지 검사한 뒤 새 파일로 저장한다. 미확정 사유를 복구할 수 없으면 추정해서 채우지 않는다. 미지원 형식과 변환 실패는 원본을 보존하고 이유를 표시하며 재실행과 적용을 차단한다.

열린 프로그램 두 개를 사용자가 직접 선택해 함수, 호출 관계, 문자열, 메모리 변경분을 비교한다. 주소만 같다는 이유로 두 함수를 연결하지 않는다. 보고서는 선택한 표, 제어 흐름 그래프, 바이트 비교, 실행 조건, 근거와 검증 한계를 묶어 Markdown으로 내보낸다.

## 검증 기준

### 버전과 패키징 실험

저장소 밖에서 임시 크레이트 6개와 Java 시험 클래스를 만들었다. JDK 25, Gradle 9.8.0과 Ghidra 12.2의 `buildExtension.gradle`로 `0.1.0-dev`, `0.1.0-rc.1`, `0.1.0`을 각각 패키징했다. 세 ZIP 모두 `extension.properties`에 `version=12.2`가 남았다. JAR에서 읽은 제품 버전과 디스플레이 없이 실행한 두 시험 프로그램의 출력이 빌드 정보와 일치했다.

기본 설정으로 만든 ZIP에서 두 실행 파일의 권한이 `0644`였다. 두 파일에만 `0755`를 지정한 뒤 다시 확인했다. 임시 검사기는 태그 판정 22건을 통과했고 잘못된 ZIP 13개를 모두 거부했다. 그중 세 건은 같은 커밋과 제품 버전으로 두 번 빌드한 뒤 JAR, 워커, Inspector를 각각 바꿔 끼운 사례다. 제품 버전은 같았지만 빌드 ID가 달랐다. 실제 플러그인 설치와 프로세스 간 버전 확인은 구현 후 검증한다.

Ghidra 12.2의 [압축 해제기](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Generic/src/main/java/ghidra/util/SecureZipExtractor.java)에 권한 확인용 파일을 넣은 ZIP을 전달했다. 상위 디렉터리 항목이 없는 ZIP은 새 경로에 풀리지 않았다. 디렉터리를 먼저 기록한 ZIP은 두 파일의 `0755`와 대조군의 `0644`를 유지했다. 실제 배포본도 파일 하나의 압축 전 크기가 100 MiB를 넘지 않는지 검사한다.

### 계층 의존성 검사 실험

저장소 밖에서 이 계획의 의존성 표로 임시 Rust 워크스페이스를 만들었다. 크레이트 6개와 허용한 직접 참조 5개가 `cargo check --workspace --locked`를 통과했다. `rax-core`에서 선언하지 않은 `rax-protocol`을 가져오면 컴파일러가 `E0432`를 반환했다. 금지된 직접 의존성을 추가한 다섯 경우도 검사 예제에서 검출했다. 그중 비활성 선택 의존성은 활성 그래프에 나타나지 않아 선언 목록까지 확인해야 했다.

Java 25의 컴파일러와 `jdeps`로 임시 패키지 다섯 개를 검사했다. 도메인 → Swing, 응용 → 인프라, 표현 → 도메인, 인프라 → 표현 참조를 모두 검출했다. 위반을 제거한 뒤 허용 경로 여섯 개만 남았고 두 내부 계층은 `java.base`만으로 컴파일됐다. 실제 제품 모듈과 GitHub Actions의 검증은 구현 후 수행한다.

추가로 `infrastructure.Adapter`가 `domain.ProgramRevision`을 반환하는 시험용 구현에서 `jdeps`가 두 패키지의 직접 참조를 검출했다. 어댑터가 `application.Port.Input`을 반환하고 응용 계층에서 도메인 값을 생성하자 어댑터의 도메인 참조가 사라졌다.

### 린팅 도입 전 확인한 결과

도입 전에는 문서와 시안 복사본, 별도 예제로 위반과 수정 결과를 대조했다. 0단계의 [린팅 회귀 시험](../tests/python/test_lint.py)은 임시 파일에 오류를 넣고 실제 검사 도구의 진단을 확인한 뒤 수정한 예제를 같은 도구로 다시 검사한다.

| 검사 환경 | 실패를 확인한 사례 | 수정 후 확인한 결과 |
| --- | --- | --- |
| actionlint 1.7.12 · ShellCheck 0.11.0 | 없는 작업을 참조하는 `needs`, 인용하지 않은 변수로 인한 `SC2086` | 의존성을 바로잡고 변수를 인용하자 워크플로의 `run`과 별도 셸 파일 모두 통과했다. |
| Rust 1.100.1 · rustfmt 1.11.0 · Clippy 0.1.100 | 포맷 차이, 통합 테스트의 `bool_assert_comparison` | 기본 설정과 `--all-features` 모두에서 Clippy가 통과했다. 포맷 검사와 통합 테스트도 통과했다. |
| JDK 25 · Gradle 9.8.0 · Checkstyle 14.5.0 | 제품 코드 예제의 미사용 import, 테스트의 중괄호 누락, 제네릭 타입 인수 생략 | `checkstyleMain`과 `checkstyleTest`가 각각 위반을 잡았고 컴파일 경고도 빌드를 중단시켰다. 수정 후 네 작업 모두 통과했다. |
| markdownlint-cli2 0.25.0 · Biome 2.6.11 | 제목 단계 건너뛰기, 버튼 유형 누락, 인라인 JavaScript 변수 재선언, CSS 속성 중복, 경고만 있는 입력 | 수정한 예제는 모두 통과했다. 오류 없이 경고만 있어도 Biome이 실패하는 것을 확인했다. |

README와 계획서는 [문서 규칙](#실행-환경과-규칙-관리)을 적용해 통과했다. 파일이 하나도 없는 경로를 넘겼을 때도 markdownlint-cli2의 종료 코드는 0이었다. 이 때문에 검사 대상 수를 종료 코드와 별도로 확인한다.

`docs/ui-preview.ko.html`의 수정 전 결과는 오류 14건과 경고 24건이었다. 버튼 12개의 유형과 두 그룹의 HTML 요소를 명시하고 CSS 선언 순서와 숨김 처리, 변수 선언을 정리했다. 같은 Biome 2.6.11 규칙으로 두 시안을 다시 검사해 **오류 0건, 경고 0건**을 확인했다. 정보 수준 제안은 두 창 시안 47건, 실행 내역 시안 22건이다. 두 파일을 모두 [필수 검사](#린팅-검증)에 유지한다.

### TDD와 커버리지 판정 실험

제품 소스가 없는 상태에서 검사 방식을 확인하기 위해 저장소 밖에 Rust와 Java 예제를 만들었다. 이전 실행의 이동 요청을 허용하는 결함을 넣었을 때 두 테스트 모두 `previous-execution` 단언에서 실패했다. 실행 ID가 다르면 거부하도록 수정한 뒤 같은 테스트가 통과했다. 조건문을 리팩터링한 뒤에도 테스트 파일의 해시와 결과가 같았다.

| 실행한 입력 | Rust 줄 | Rust 영역 | Rust 분기 | Java 줄 | Java 명령어 | Java 분기 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 현재 실행만 | 3/3 | 4/5 | 1/2 | 1/1 | 7/8 | 1/2 |
| 현재 실행과 이전 실행 | 3/3 | 5/5 | 2/2 | 1/1 | 8/8 | 2/2 |

첫 행처럼 줄 커버리지가 100%여도 분기는 절반만 실행될 수 있다. 임시 판정기는 이 보고서와 분모 0, 보고서 누락, 소스 누락, 분기 카운터 누락, 분기만 미달, 반올림된 100%, 클래스 누락, 손상된 XML을 모두 거부했다. 두 번째 행과 리팩터링 후 보고서는 통과했다.

별도 실험에서 Rust 부모와 자식의 프로파일 두 개를 모아 실행 파일 두 개와 공통 라이브러리가 모두 집계됐음을 확인했다. Java는 `javac --release 25`로 만든 동일 클래스에 대해 Java 25 JVM 두 개의 실행 데이터를 합쳤다. 이 결과는 계측 도구의 동작을 검증한다. 제품 커버리지는 첫 구현 이후 CI 보고서에서 확인한다.

기존 Git 이력에서 `BASE`, `RED`, `HEAD`의 조합 7건을 대조했다. 두 조상 관계를 만족한 2건만 통과했다. `RED`가 양 끝 커밋 중 하나와 같거나 PR 이력 밖에 있는 경우, 이전 기준에서 분기한 경우와 현재 기준보다 오래된 경우는 거부했다. 이 실험은 이력 판정만 다뤘다. 0단계의 [Red 검사](../scripts/python/red.py)는 임시 Git 이력에서 변경 범위와 시험 입력을 대조하고 rustc로 지정한 단언의 실패와 수정을 재현한다. 1a의 [Cargo 재현 검사](../scripts/python/cargo_red.py)는 [지정한 단언](../ci/red.toml)을 실제 제품 PR의 이력에서 확인한다. 0단계 예제는 병합 후보에 BASE와 HEAD가 모두 포함됐는지 검사한다. 새 모듈의 경우 기존 단언을 보존하고 컴파일러의 의존성 기록과 골격 복원 시험으로 대상 모듈과의 연결을 확인한다. 표준 출력에 찍힌 문구만으로 Red를 인정하지 않는다.

### GPUI 독립 창과 통신 실험

Linux x86-64의 KDE Wayland 세션에서 `gpui`와 `gpui_platform` 0.3.0을 사용했다. 저장소 밖에 복사한 [공식 창 예제](https://github.com/zed-industries/gpui/blob/531fd5df2f7fb9c6f8406f885c5254dfa5755ba9/crates/gpui_platform/examples/platform_smoke.rs)를 빌드했다. 같은 세션에서 Wayland와 X11 백엔드를 각각 시험했다. 두 경우 모두 두 번째 프레임 콜백에 도달한 뒤 창과 프로세스가 정상 종료됐다.

다음 명령은 `gpui_platform-0.3.0` 배포 소스 디렉터리에서 실행한다. 두 번째 실행에는 X11 디스플레이가 필요하다.

```sh
cargo build --locked --example platform_smoke --features wayland,x11
GPUI_SMOKE_COMPOSITOR=Wayland target/debug/examples/platform_smoke
env -u WAYLAND_DISPLAY -u WAYLAND_SOCKET GPUI_SMOKE_COMPOSITOR=X11 target/debug/examples/platform_smoke
```

별도의 임시 Rust 예제에서는 부모가 익명 소켓으로 고정된 실행 ID·변경 번호·단계 순번을 보내고 GPUI 자식의 응답을 대조했다. 두 백엔드에서 각각 두 번씩 창을 새로 열어 같은 식별자가 돌아오는지 확인했다. `420×260` 크기에 높이 26px인 합성 기록 10만 행을 지정했을 때 처음 요청한 인덱스는 0~9였다. 이 결과는 초기 표시 범위만 확인한 것이다. 전체 기록을 전송하는 비용, 스크롤 성능과 장애 복구는 따로 측정해야 한다.

별도 Rust 시험에서는 익명 소켓을 닫아 자식이 EOF를 받고 종료하는지 확인했다. 부모가 회수를 마친 뒤 새 소켓과 자식을 만들어 같은 순번을 전달했다. 두 차례 모두 자식을 회수했다. 느린 Inspector의 화면 상태 복구와 창 중복 방지는 통합 시험에서 확인한다.

### 오프라인 시안에서 확인한 동작

Firefox와 WebKit에서 [검증표](cpu-smoke-cases.csv) 18개 사례의 바이트, 완료 단계 수, 최종 PC를 대조했다. 상세 창 분리와 재결합, 검토 단계 복원, 실행 중 창을 닫은 뒤 재열기, 입력 누락 복구, 취소, 테마 동기화와 원본 변경 뒤 이동 차단을 검사했다. 새 창이 차단되면 기존 화면에서 기록을 계속 볼 수 있고 원래 페이지를 새로 고치면 분리된 창도 닫힌다. 두 브라우저에서 폭 320~1440px의 16개 지점과 글자 크기를 150%로 늘린 720px·1280px 화면을 확인했다.

두 창 시안의 완료 수와 다음 PC는 Chromium·Firefox·WebKit에서 두 테마로 다시 검사했다. 세 브라우저 모두 18건씩 두 번 재생한 결과가 검증표와 일치했다.

두 창 시안의 린트 수정 전후를 세 브라우저에서 각각 66개 상태로 대조했다. 테마별 사례, 뷰포트 크기와 글자 배율, 잘못된 입력, 원본 변경, 한 단계 실행, 창 재열기와 재결합을 포함했다. 요소 위치·크기와 표시 내용이 198개 상태에서 일치했고 전체 화면 캡처 30쌍도 같았다. 이 검사는 HTML 시안에 한정한다.

시안에 포함한 색상 정의 34개가 [uchū Pastel 원본](https://uchu.style/asset/style/uchu-pastel.css)과 일치했다. 두 테마에서 강조색 10개의 sRGB 값과 패널·선택 행 대비를 대조했다. 가장 낮은 대비는 밝은 테마의 선택 행에 놓인 초록색 글자로 약 4.68:1이었다. 실제 두 창에서는 테마 전환 뒤에 다시 측정한다.

시안은 저장된 데이터를 두 브라우저 창에 표시한다. 입력 복구는 0과 1만 재생하며 재생 시간은 성능 측정값으로 쓰지 않는다. 실제 Swing 도킹과 GPUI의 동시 동작, Ghidra의 키보드 포커스와 프로그램 전환, 반복 주소 추적은 통합 구현 후 검증한다.

[접이식 실행 내역 시안](ui-run-history.ko.html)은 합성 기록 네 건으로 검사했다. Chromium·Firefox·WebKit에서 320~1280px의 화면 폭 10가지와 글자 배율 100%·150%, 밝고 어두운 테마를 조합한 총 120개 조건에서 가로 넘침을 검사했다. 키보드로 행 열기·닫기, 변경·전체 전환, 상세 단계 선택과 복사 실패 시 직접 선택을 확인했다. 시험용 클립보드에 전달한 JSON은 세 브라우저에서 같았고 명령 주소·바이트, 다음 PC와 레지스터 변화가 검증 자료와 일치했다. 검증 불일치로 실행을 중단하는 행은 [`AF` 관측값](#플래그를-읽는-후속-명령)을 바탕으로 만든 설계 예시다.

### 실제로 확인한 Ghidra 동작

Linux x86-64에서 LLVM 24의 `llvm-mc`와 `llvm-objcopy`로 두 아키텍처의 명령열을 생성했다. [검증표](cpu-smoke-cases.csv)의 `code_bytes`는 메모리에 놓인 순서다. 재현 시험은 Debian Ghidra `12.2+ds3-1`과 OpenJDK `29-ea+3-1-Debian`에서 수행했다.

1. 사례마다 새 `PcodeEmulator`와 스레드를 만들고 `0x401000`에 명령어를 배치했다. `register_seeds`에 지정된 값만 초기화했다. 초기 스택 포인터는 `0x70000000`이다.
2. 프로그램이 없는 이 시험에서는 `overrideCounter`로 PC를 지정한 뒤 [`overrideContextWithDefault()`](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Emulation/src/main/java/ghidra/pcode/emu/DefaultPcodeThread.java)를 호출했다. `EXECUTE_READ`에서 미초기화 입력을 만나면 정지하는 콜백을 사용했다.
3. `stepInstruction`으로 진행하며 디코딩 결과, 완료 수, 정지 사유, 최종 PC, 레지스터·메모리 관측값과 읽기·쓰기 횟수를 대조했다.

| 시험 | x86-64 관측값 | AArch64 관측값 |
| --- | --- | --- |
| 비교값 `0x65`, 분기 성립 | 5개 명령어 후 `RAX=0x65`, `ZF=1`, `PC=0x401020` | 6개 명령어 후 `X0=0x65`, `Z=1`, `PC=0x401020` |
| 비교값 `0x64`, 분기 불성립 | `PC=0x401010` | `PC=0x401018` |
| 스택 쓰기와 읽기 | `[RSP+4]`에 쓴 `0x11223344`를 ECX로 읽음 | `[SP+4]`에 쓴 `0x11223344`를 W1으로 읽음 |
| 입력 0, 1, 미지정의 세 경우 | EDI에 따라 `0x401008`, `0x401004`, 읽기 중단 | W0에 따라 `0x401008`, `0x401004`, 읽기 중단 |
| 모든 비트가 1인 레지스터를 자기 자신과 XOR | `xor eax,eax` 후 `RAX=0` | `eor w0,w0,w0` 후 `X0=0` |
| 간접 분기 | `jmp rcx`로 `0x401020` 도달 | `br x1`로 `0x401020` 도달 |
| 직접 호출 | `RSP=0x6ffffff8`, 스택에 `0x401005` 저장 | SP 유지, `X30=0x401004` |

18건 중 16건이 완료됐고 2건은 예상대로 입력 부족으로 멈췄다. 기본 에뮬레이터는 EDI가 없는 `test edi,edi`에서 경고 후 분기를 진행했으므로 두 중단은 실험용 콜백의 결과다. [추가 입력 6건](#미확정-입력-판정)은 자기 자신과의 XOR까지 모두 읽기 단계에서 멈췄다. 이 중 같은 값의 XOR 두 건만 계속 실행하는지 `rax-core` 구현 후 검증한다.

임시 `ProgramDB`에서 x86-64 예제의 명령어 5개와 raw p-code 32개를 읽었고 조회 전후 변경 번호가 같았다. 다음 대조 시험은 Ghidra 자체의 동작을 확인했다.

| 조건 | 관측 결과 | 구현에서 확인할 사항 |
| --- | --- | --- |
| 독립 시험에서 기본 문맥 설정 생략 | 첫 x86-64 명령이 `MOV EAX,0x10` 대신 `MOV AX,0x10`으로 해석됐다. | PC를 정한 뒤 문맥을 적용한다. |
| 같은 언어 ID에서 프로그램의 `longMode`를 0과 1로 변경 | 기본 문맥은 두 경우 모두 1이었다. 프로그램 문맥을 적용하면 각각 0과 1이 유지됐다. | 실제 프로그램에서 0은 거부하고 1은 64비트로 해석한다. |
| x86-64 `CALL`의 `afterStore`에서 중단 후 `dropInstruction()` 호출 | PC는 `0x401000`이었지만 RSP가 `0x6ffffff8`로 바뀌고 스택에 반환 주소 `0x401005`가 남았다. | PC 외에 레지스터, 스택과 쓰기 전 초기화 여부까지 복원한다. |
| 단독 편집과 Undo | 변경 번호가 16 → 17 → 18로 증가했고 주석이 원래대로 돌아왔다. | 외부 변경과 Undo 모두 이전 결과를 무효화한다. |
| 기존 트랜잭션 안에서 두 번째 주석 편집 | 안쪽 편집을 취소하자 바깥 편집도 사라졌다. 둘 다 커밋하면 Undo 한 번으로 두 편집이 사라졌다. | 다른 작업과 독립적으로 커밋할 수 있을 때만 편집을 허용한다. |

### Rust 이식 경로의 대조 결과

저장소 밖의 시험 프로그램에서 x86-64 첫 명령 여섯 형식에 각각 피연산자 두 쌍과 초기 `AF` 0·1을 조합했다. 첫 명령을 처리한 뒤 [`LAHF`](#플래그를-읽는-후속-명령)는 세 경로 모두 Ghidra에서 실행했다. 같은 24건에 대해 실제 CPU에서 측정한 `AH`와 대조했다.

| 첫 명령을 처리한 경로 | 첫 명령의 Ghidra 실행 횟수 | 후속 `AH` 불일치 |
| --- | ---: | ---: |
| Ghidra 단독 | 24 | 12 / 24 |
| Ghidra 실행 뒤 Rust로 `AF`만 보완 | 24 | 0 / 24 |
| Rust가 첫 명령 계산, Java가 변경분 반영 | 0 | 0 / 24 |

마지막 경로에서 처음 관찰한 Ghidra 명령은 `LAHF`였다. 두 개선 경로 모두 같은 값을 반환했다. 이 초기 시험은 별도 프로세스와 임시 JVM에서 수행했다. 이후 [2단계](stage-2.ko.md)에서 제품용 IPC, 실제 확장의 상태 반영과 취소·저장 실패 복원을 검사한다. AArch64 실기 대조는 남아 있다.

- QEMU에서 이식한 비트 연산은 6비트 입력의 각 비트를 0·1·미확정으로 나눴다. 두 피연산자와 세 연산의 조합 1,594,323건을 가능한 구체 값과 전수 대조했다. 이 결과는 데이터 비트에 한정한다.
- Unicorn에서 이식한 플래그 연산은 8비트 덧셈·뺄셈·비교 196,608건, 16·32·64비트 경계 사례 2,493건을 독립 정수 계산과 대조했다. x86-64 실제 CPU의 목적지와 플래그 기록 200건에도 일치했다.
- 초기 `AF`를 바꿔 가며 `XOR` 또는 `TEST` 뒤에 `LAHF`를 실행한 네 경우 모두 Ghidra의 미초기화 읽기 콜백이 호출되지 않았다. 이전 값이 구체 상태에 남아 있어도 [명세상 미정의인 비트](#미확정-입력-판정)를 근거로 쓸 수 없다.
- 임시 `ProgramDB`의 두 번째 명령 주소에서 `longMode=1`을 유지하고 `opsize`만 바꿨다. 시작 문맥을 그대로 쓰면 `MOV EAX,0x10`으로 5바이트, 주소별 문맥을 적용하면 `MOV AX,0x10`으로 3바이트를 읽었다. 다음 PC도 `0x401006`과 `0x401004`로 달랐다. 이는 Ghidra 단독 관측이다. 같은 시험에 첫 배포의 문맥 조건을 적용한 별도 예제에서는 `opsize=1`일 때 두 명령을 완료했고, `opsize=0`일 때 `NOP`만 완료하고 `0x401001`에서 RAX를 보존했다.

#### 같은 결과를 내는 오류 주입

위 24건의 실험 사본에 호출 계측을 추가하고 한 번에 오류 하나만 주입했다. 아래 상태 반영 횟수는 Java가 첫 명령의 변경분 전체를 적용한 횟수다. 각 실험에서 해당 첫 명령의 Ghidra 실행은 0회였다.

| 입력 24건에 대한 실험 | Rust 계산 | Java 반영 | 기존 결과 비교 | 제품의 필수 판정 |
| --- | ---: | ---: | --- | --- |
| 정상 대조군 | 24 | 24 | 통과 | 순번별 증거와 쓰기 범위까지 맞으면 통과 |
| 계산을 생략하고 미리 기록한 값 반환 | 0 | 24 | 통과 | 거부 |
| 같은 계산 두 번 요청 | 48 | 24 | 통과 | 거부 |
| 같은 변경분 두 번 반영 | 24 | 48 | 통과 | 거부 |

기존 시험은 OF 반전과 `CMP`의 하위 비트 변조를 검출했다. 반면 RAX 상위 32비트가 모두 0이거나 CF 초기값이 0일 때는 상위 비트 제거와 CF 지우기 생략을 놓쳤다. RAX 상위에 `0x12345678`을 넣고 AF 이외의 플래그를 1로 시작하자 두 오류가 모두 검출됐다. 이 사본은 `CMP`에도 RAX를 다시 썼다. 제품에서는 [실제 쓰기 목록](#명령별-호출-증거)으로 같은 값의 재기록도 거부한다.

#### 64비트 산술과 AArch64의 독립 대조

[산술 경계값](#산술-경계값과-보조-캐리-플래그)과 [확장 산술 시험](#플래그를-읽는-후속-명령)에서 x86-64의 64비트 `ADD`와 `SUB`만 따로 집계했다. Ghidra 원시 결과는 각각 100건 중 50건, 1,108건 중 554건에서 AF만 달랐다. 두 시험군의 입력은 일부 겹친다. 시험용 Rust 드라이버에서 두 인코딩을 64비트 연산에 연결한 결과와 원시 결과의 AF 열만 대치한 값은 각각 독립 정수 계산과 모두 일치했다. AF 열을 대치한 실험에서는 Java에 결과를 반영하지 않았다. 첫 배포는 두 폭에 같은 이식 연산과 검증 절차를 적용하기 위해 두 인코딩 모두 `rust_port`로 고정한다.

AArch64는 두 `EOR` 형식, 입력 8쌍과 NZCV 16가지 조합으로 256건을 대조했다. Rust가 계산한 데이터, 독립 기대값과 Unicorn의 결과가 일치했다. Java가 X0과 다음 PC를 설정하고 X1·NZCV를 보존한 다음 Ghidra가 `ADD X2,X0,#1`을 실행했다. 일반 EOR 128건은 이식한 마스크 연산을 거쳤다. 자기 XOR 128건은 시험용 자체 함수만 호출했으므로 [QEMU 동일 입력 분기](#동일-피연산자와-이식-근거)의 이식 증거로 쓰지 않는다. 제품에서는 두 형식 모두 전체 명령의 실행과 상태 반영을 다시 검증한다.

### 독립 실행기와 비교한 결과

저장소 밖의 시험 프로그램으로 위 CSV를 다시 읽었다. Ghidra 12.2와 Capstone으로 명령 길이를 대조한 40회가 모두 일치했다. 완료한 명령 38개와 입력 부족으로 멈춘 2개를 포함한다. 이 대조는 **명령 경계**까지만 확인했다. Capstone은 Python 패키지 버전이 `5.0.9`이고 모듈의 `__version__`은 `5.0.7`이었다. 환경 해시 기록만 바꾼 임시 사본에서는 파일 무결성 검사가 실패해도 `--reproduce` 단독 실행은 성공했다. 해시 검사는 [실행 전 필수 검사](#정확성-검사와-배포-차단)로 분리한다.

완료한 16건만 Unicorn 2.1.4에서 독립 실행했다. Ghidra와 단계별로 대조한 결과는 다음과 같다. 입력 부족 2건은 구체 값을 주지 않고 Ghidra의 정지 위치와 사유를 따로 확인했다.

| 대상 | 완료한 명령 | 비교한 레지스터·플래그 값 | 메모리 읽기·쓰기 | 비교 범위의 불일치 |
| --- | ---: | ---: | ---: | ---: |
| x86-64 | 19 | 110 | 3 | 0 |
| AArch64 | 19 | 64 | 2 | 0 |

각 명령의 주소·길이·다음 PC와 해당 사례에서 선택한 값, 메모리 접근의 순서·주소·폭·바이트를 비교했다. 임시 비교기는 PC, 길이, 다음 PC, 플래그, 레지스터 상위 비트, 메모리 주소, 바이트 순서, 단계 누락, 중복 쓰기와 단계 추가 등 오류 10종을 각각 검출했다. 이 결과는 표의 입력과 비교 항목에 한정한다.

### Unicorn과 QEMU 대조 시험

- **CPU 문맥**. Unicorn 2.1.4에서 두 언어의 `stack` 사례에 블록·명령·메모리 훅을 등록했다. 각각 한 블록에서 명령 2개, 쓰기 1회, 읽기 1회를 관찰했다. [기본 CPU 문맥](https://raw.githubusercontent.com/unicorn-engine/unicorn/2.1.4/include/unicorn/unicorn.h) 복원 뒤 레지스터는 초기값으로 돌아갔지만 스택의 `44 33 22 11`은 남았다. 별도 메모리 복원 후 초기 상태와 일치했다. 이 관측은 기본 문맥 저장 방식에 한정한다.
- **프로세스 실행**. Debian `qemu-user 1:11.1.4+ds-1`에서 직접 작성한 정적 Linux ELF 두 개를 사용했다. `qemu-x86_64`의 `qemu64`와 `qemu-aarch64`의 `cortex-a53` 조건에서 각각 세 번 실행했다. 여섯 번 모두 `write`가 표준 출력에 `52 41 58 0a` 네 바이트를 쓰고 4를 반환했으며 종료 코드는 7이었다. 이 시험은 출력과 종료만 검증했다. 동적 로딩, 시그널, 스레드와 실제 플러그인 연동은 별도 시험 대상이다.

### 산술 경계값과 보조 캐리 플래그

**첫 배포 전 해결해야 할 불일치가 있다.** [Intel 명세의 `AF`](https://cdrdv2-public.intel.com/819711/253665-sdm-vol-1.pdf#page=78)는 덧셈에서 비트 3의 자리올림을, 뺄셈에서 해당 자리의 빌림을 반영한다. 이번에 사용한 Ghidra 12.2의 [x86 SLEIGH 산술 규칙](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Processors/x86/data/languages/ia.sinc#L2114-L2171)에서는 시험한 `ADD`와 `SUB`의 `AF`를 갱신하지 않는다.

두 아키텍처에서 32·64비트 레지스터 덧셈과 뺄셈을 시험했다. 폭 `w`마다 피연산자 두 개에 각각 `0`, `1`, `2^(w−1)−1`, `2^(w−1)`, `2^w−1`을 조합했다. 32비트 시험은 상위 32비트를 `0xABCDEF12`로 채워 목적지 상위 비트가 지워지고 소스 상위 비트는 보존되는지도 검사했다. 판정 기준은 Ghidra와 분리한 정수 계산이다.

| Ghidra 12.2 Debian 시험 조건 | 건수 | 기준과 다른 건수 | 관측 결과 |
| --- | ---: | ---: | --- |
| x86-64 `ADD`·`SUB`, 시작 `AF=0` | 100 | 32 | `AF`가 0으로 남음 |
| 같은 x86-64 입력, 시작 `AF=1` | 100 | 68 | `AF`가 1로 남음 |
| AArch64 `ADDS`·`SUBS` | 100 | 0 | 검사한 결과와 NZCV 일치 |

PC, 목적지와 소스 레지스터, x86의 SF·ZF·CF·OF·PF·AF 또는 AArch64의 NZCV를 대조했다. 불일치는 모두 `AF`에서 발생했다. x86-64의 두 초기값은 같은 피연산자 100쌍에 대한 대조 시험이다. 이 비율을 일반 바이너리의 오류율로 해석하지 않는다. Unicorn은 위 조건에서 정수 계산과 일치했다. 별도 Intel Core i9-14900K 시험에서는 고정된 덧셈·뺄셈만 컴파일해 x86 입력 200건의 목적지와 여섯 플래그를 대조했고 차이가 없었다. 사용자 바이너리는 호스트에서 실행하지 않는다.

**최소 회귀 사례**는 `EAX=0`, `ECX=1`, `AF=0`에서 `29 c8`을 실행하는 경우다. `EAX=0xffffffff`, `RAX=0x00000000ffffffff`, `AF=1`이어야 한다. `AF`를 1로 시작해도 결과는 같다. 반대로 `0 + 0`은 시작값에 관계없이 `AF=0`이어야 한다.

2단계에서는 명령 전 피연산자의 하위 4비트로 자리올림과 빌림을 검증한다. `ADD`는 두 하위 4비트의 합이 16 이상일 때, [`CMP`](https://cdrdv2-public.intel.com/868140/253666-089-sdm-vol-2a.pdf#page=280)와 `SUB`는 첫 피연산자의 하위 4비트가 두 번째보다 작을 때 `AF=1`이다. 그 외에는 이 세 연산의 `AF=0`이다. `CMP`는 차이를 목적지에 쓰지 않는다.

### 플래그를 읽는 후속 명령

[`LAHF`](https://cdrdv2-public.intel.com/868140/253666-089-sdm-vol-2a.pdf#page=642)는 `AF`를 `AH`의 비트 4로 복사한다. Ghidra 12.2의 [`CMP`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Processors/x86/data/languages/ia.sinc#L3036)와 [`LAHF`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Processors/x86/data/languages/ia.sinc#L3793)를 포함한 대조 시험에서 다음 차이를 확인했다.

| 명령과 시작 조건 | 정수 계산·실제 CPU·Unicorn | Ghidra 12.2 Debian |
| --- | --- | --- |
| `29 c8 9f` · `SUB EAX,ECX` 후 `LAHF` · `EAX=0`, `ECX=1`, `AF=0` | `AF=1`, `AH=0x97` | `AF=0`, `AH=0x87` |
| `83 f8 65 9f` · `CMP EAX,0x65` 후 `LAHF` · `EAX=0x65`, `AF=1` | `AF=0`, `AH=0x46` | `AF=1`, `AH=0x56` |

레지스터 간 `29 c8`, `01 c8`, `39 c8`과 CSV에서 사용하는 즉시값 형식 `83 f8 65`, `83 f8 64`, `83 c0 20`에 각각 `LAHF`를 붙였다. 여섯 형식에 피연산자 두 쌍과 초기 `AF` 두 값을 조합한 **24건 중 12건에서 `AH`가 달랐다.** 나머지 12건도 첫 명령의 p-code에 `AF` 쓰기가 없었다. 초기값이 기대값과 같아 값만 비교하면 차이가 드러나지 않았다. 별도 사본의 `fallthrough`에서 `CMP`의 즉시값만 `0x64`에서 `0x66`으로 바꾸자 최종 PC가 같아도 4·5단계의 `AF`가 달랐다.

추가 산술 시험에서는 기존 경계값 25쌍과 하위 4비트의 모든 조합 256쌍에서 중복 4쌍을 뺀 277쌍을 사용했다. 두 아키텍처, 두 폭, 두 연산에서 검사할 플래그를 모두 0 또는 모두 1로 시작했다. 총 **4,432건**을 비교했다. x86-64는 2,216건 중 1,108건에서 `AF`만 달랐다. AArch64는 2,216건 모두 일치했다. 이 시험은 정수 계산과 Unicorn을 대조군으로 썼다. 플래그마다 초기값을 독립적으로 조합한 시험과 AArch64 실기 시험은 수행하지 않았다.

**배포 전**에는 지원하는 인코딩마다 명세가 정의한 플래그를 올바르게 쓰는지, 다음 명령이 그 값을 읽는지 확인한다. 미검증 형식은 실행 전에 거부한다. Ghidra나 언어 정의가 바뀌면 보완 없이 먼저 대조한다. 보완이 필요하면 두 초기값 모두에서 반영·재조회·취소·복원과 다음 명령의 결과까지 검증한다. 이미 올바른 출력을 중복 보완하지 않는다.

### 부분 초기화 읽기 대조군

두 언어에서 스택 시작 주소를 `0x70000000`, PC를 `0x401000`, 목적지 `RAX` 또는 `X0`를 `0xdeadbeefdeadbeef`로 설정했다. `mov rax,[rsp]`와 `ldr x0,[sp]`를 각각 새 실행에서 확인했다.

| 초기화한 바이트 | 관측한 PC와 목적지 | 제품 시험의 추가 조건 |
| --- | --- | --- |
| `44 33 22 11` | PC와 목적지 유지. 읽기 콜백이 `0x70000004~0x70000007` 누락을 보고했다. | `missing_input`으로 멈춘다. 소스의 상위 4바이트는 마스크 0과 누락 사유를 유지한다. 목적지의 기존 값·마스크와 확정 순번은 유지한다. |
| `44 33 22 11 dd cc bb aa` | PC는 `0x401004`, 목적지는 `0xaabbccdd11223344`로 바뀌었다. | 한 단계만 확정한다. 소스와 목적지가 모두 완전히 알려진 상태여야 한다. |

### 통합 구현이 통과해야 할 추가 사례

- 최초 연결과 재연결에서 제품 버전, 빌드 ID, 호스트, 통신 버전, 필수 기능을 하나씩 바꾼다. 거부된 연결로 프로그램 정보가 전송되지 않아야 한다. Inspector만 불일치하면 Swing에서 실행과 취소가 가능해야 한다.
- 두 아키텍처에서 같은 PC와 최종 레지스터에 도달하더라도 중간 단계의 플래그나 메모리 접근이 다르면 첫 차이에서 실패한다. `0x0020000000000001`, `0x8000000000000000`, `0xffffffffffffffff`를 값·오프셋으로 왕복시켜 정밀도 손실을 검사한다. 주소의 매핑 여부는 전송 시험과 구분한다.
- `#17` 실행 중 `#16`의 읽기 전용 상세 보기를 열고 Inspector를 강제 종료한 뒤 재연결한다. `#16`의 검토 위치와 `#17`의 실행 상태가 모두 보존돼야 한다. `#16` 이동 요청과 이전 연결의 지연 응답은 거부한다. 프로그램 기준점 변경 뒤에는 양쪽 모두 이동과 적용을 막는다.
- Inspector가 합성 기록 10만 행을 조회하다 지연되면 기존 자식을 회수한 뒤 새 연결에서 `Hello`를 확인한다. 이전 연결의 응답은 거부하고 명시적으로 고정한 과거 실행과 최신 추적 모드를 구분한다.
- 이전 형식, 현재 형식, 더 새로운 형식의 기록을 연다. 변환 중 실패를 주입하고 모든 경우에 원래 파일의 SHA-256이 유지되는지 확인한다.
- 같은 실행의 1~4단계가 확정된 상태에서 5~6단계를 두 번 전달한다. 기록과 분석 알림은 한 번만 늘어야 한다. 5단계를 건너뛰고 6단계만 보내면 4단계가 마지막 확정 상태로 남아야 한다.
- [두 묶음과 동일 PC 재방문](#재전송과-중복-판정)을 실험하고 저장된 응답의 재전송, 다른 내용과 범위 중첩을 각각 검사한다. 같은 세션 버전으로 두 변경을 시도하면 하나만 성공해야 한다. 5~6단계를 실행한 직후 저장 실패, 복원 실패, 저장 후 응답 유실, 워커 종료를 각각 주입한다. [복구 조건](#저장-실패와-응답-유실)에 따라 PC·메모리·확정 순번·쓰기 횟수와 다음 `Step` 허용 여부를 대조한다.
- 준비, 실행, 일시 정지, 취소 대기, 종료, 무효화 상태에서 각 명령의 허용 여부와 다음 `RunId`를 검사한다. 한도 조정과 감시점 재개는 같은 ID를 유지한다. `Reset` 다음에 `Run`을 눌러도 ID는 `Reset`에서 한 번만 바뀐다. `Rerun`도 한 번만 바꾼다.
- 취소가 먼저 수락된 실행에서 5단계까지 완료됐다는 응답을 받은 뒤 6단계와 정상 종료 응답을 보낸다. 최종 상태는 취소, 확정 순번은 5로 유지한다. 정상 종료가 먼저 확정된 경우에도 늦은 취소가 이를 바꾸지 않아야 한다. 취소 수락 시점에 5~6단계의 확인 응답을 지연시켜 저장 성공이면 6단계, 미반영과 복원 성공이면 4단계에서 종료되는지 대조한다.
- 5단계에서 변경 승인 후 주석이나 프로그램 기준점을 바꾸면 적용을 거부한다. 외부 트랜잭션이 이미 열린 경우와 사전 조회 직후 다른 편집이 시작된 경우를 모두 시험한다. 외부 변경은 보존하고 `ProgramEdited`는 보내지 않는다. 단독 성공 시에만 한 번 알리고 한 번의 Undo로 해당 묶음만 복원한다.
- 원본 바이트, 근거 단계, 규칙 버전이나 스텁을 하나씩 변경한다. 이전 결과를 캐시에서 다시 쓰거나 원본에 반영할 수 없어야 한다. 여러 변경 중 중간 항목에 실패를 주입하면 반영된 변경은 0건이어야 한다.
- 미확정 비트의 값과 마스크를 고정하고 사유만 `arch_undefined`에서 `missing_input`으로 바꾼다. 비교기, IPC 왕복, 체크포인트 복원, 기록 저장·이전·재로드 시험에서 이 차이를 검출해야 한다. 올바른 미정의 값은 다시 열어도 입력을 요구하지 않는다.
- 각 언어에서 합성 입력 9개를 다시 실행한다. 연속 실행과 한 단계씩 실행한 결과를 비교하고 [디코더의 선행 읽기](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Emulation/src/main/java/ghidra/pcode/exec/BytesPcodeExecutorStateSpace.java)와 UI 조회는 게스트 메모리 접근 기록에서 제외한다.
- 같은 기본 블록에서 필수 x86-64 8개 형식 각각을 실행하고 바로 뒤에 `LAHF`를 둔다. `LAHF`가 Rust에서 계산한 `AF`를 읽어야 한다. OF는 `LAHF`를 실행하기 전에 별도로 대조한다. `XOR`·`TEST` 뒤 `LAHF`가 미정의 `AF`에 의존하면 `undefined_dependency`로 멈추고 `AH`는 바꾸지 않는다. `Step` 반복과 `Run`에서 PC, 값, 마스크, 사유와 확정 순번을 대조한다.
- x86-64에서 `0x401000`에 `90 b8 10 00 00 00`을 두고 RAX를 `0xaaaabbbbccccdddd`로 시작한다. `NOP` 다음 주소의 `opsize`가 1이면 등록된 `MOV EAX,0x10`을 실행해 PC `0x401006`, RAX `0x10`과 완료 2건을 확인한다. 다른 조건이 같고 두 번째 주소의 `opsize`만 0이면 해당 명령을 실행하기 전에 `unsupported`로 멈춘다. PC는 `0x401001`, RAX는 초기값, 완료 수는 1이어야 한다. 이전 문맥의 캐시를 쓰지 않는다. AArch64의 비정렬 분기 목적지도 진입 전에 거부한다.
- 두 아키텍처의 [필수 인코딩 10개](#첫-배포의-이식-대상)를 실행한다. [계산 생략·계산 중복·반영 중복](#같은-결과를-내는-오류-주입), 0회와 2회를 섞은 경우, Ghidra와 Rust가 같은 명령을 각각 실행한 경우, 경로 이름만 맞는 경우를 각각 거부한다. 관측기 한쪽을 끈 경우도 실패해야 한다. 지연된 응답을 다시 보내도 계산과 상태 반영이 중복되지 않아야 한다.
- `48 01 c8 29 c8`을 RAX=`0x0000000100000000`, RCX=`1`로 실행한다. 첫 단계는 RAX=`0x0000000100000001`과 시작 PC+3, 둘째는 RAX=`0`과 시작 PC+5다. `48 29 c8`은 같은 초기값에서 RAX=`0x00000000ffffffff`와 시작 PC+3을 확인한다. REX.W가 다음 명령까지 남거나 두 명령을 한 단계로 기록하면 실패한다.
- AArch64의 두 이식 형식에서 X0, X1, NZCV, 마스크와 다음 PC를 먼저 확인하고 후속 `ADD X2,X0,#1`의 결과를 비교한다. 자기 XOR에서 독립 구현으로 0만 주입하거나 다른 입력을 동일하다고 기록하면 거부한다.
- [초기 플래그 조합과 RAX 상위 비트](#명령별-정확성-검증)를 바꿔 거짓 통과를 검사한다. `CMP`에서 RAX 상위를 지우거나 같은 값을 쓰는 경우, CF 지우기 생략, OF 반전과 잘못된 0 확장을 거부한다. 미초기화 레지스터를 자기 자신과 XOR한 뒤 다음 명령을 정상 실행하는 경우와 변경분 반영 후 저장 실패로 PC·마스크·초기화 상태를 복원하는 경우를 검사한다. 미등록 인코딩은 입력을 바꾸기 전에 `unsupported`로 거부한다.
- 보완 판정 회신 직전과 Java 반영 직후에 취소·단절을 각각 주입한다. 후속 명령은 실행되지 않고 미완료 명령의 플래그·마스크·사유는 복원돼야 한다. 첫 명령이 완료되고 둘째 명령이 중단되면 정상 연결과 저장 성공 시 첫 명령만 한 번 확정한다. 저장이 거부되면 묶음 시작 상태로 돌아간다. 취소 뒤의 늦은 판정과 같은 판정의 재전송은 효과가 없어야 한다.
- [미확정 입력 6건](#미확정-입력-판정)과 검증표의 `zeroMissing` 두 건을 비교한다. 각 사례에서 입력 누락 범위와 목적지, PC, 확정 순번을 검사한다. 서로 다른 미확정 값의 마스크가 같아도 XOR 결과를 0으로 확정하지 않는다.
- `mov al,1`은 나머지 비트를 보존한다. EAX와 W0에 32비트를 쓰면 각각 RAX와 X0의 상위 32비트가 0이 된다. 부분 초기화 읽기는 목적지를 `0xdeadbeefdeadbeef`로 초기화한 [대조군](#부분-초기화-읽기-대조군)으로 시험한다. 중단된 단계에서 부분값을 목적지에 복사하거나 순번을 늘리면 실패한다.
- 보완 후에도 정의된 `AF`를 쓰지 않은 지원 명령은 `semantic_mismatch`로 거부한다. 이전 `AF`가 우연히 기대값과 같거나 비교 대상 마스크를 지웠어도 통과시키지 않는다. 별도로 수동 입력, 관측값과 스텁이 섞인 결과에서 근거 종류와 **가정 사용** 표시가 Swing, Inspector와 내보낸 보고서에 유지되는지 대조한다.
- 2단계에서 x86-64 `CALL`의 스택 쓰기 직후와 AArch64 `BL`의 X30 변경 직후에 취소와 오류를 주입한다. PC, 문맥, RSP·X30, 스택 바이트와 초기화 여부가 명령 직전과 같고 확정 순번이 늘지 않아야 한다. 4단계에서는 미지원 외부 호출과 실패한 스텁에도 같은 검사를 적용한다.
- 명령이 일부를 쓴 뒤 미초기화 읽기가 발생하는 합성 사례에서도 명령 직전 PC, 레지스터와 메모리, 초기화 상태, 마스크와 사유를 보존한다. 같은 미초기화 피연산자의 XOR이 입력과 무관하게 0을 만드는 사례와 구분한다.
- 미지원 연산, 선택 밖 분기, 예산 소진, 사용자 취소를 구별한다. 프로그램을 전환하거나 같은 주소의 내용을 바꾼 뒤 도착한 응답은 화면과 저장소에 반영하지 않는다.
- 두 아키텍처에서 관찰 기능을 끈 경우, 블록만 관찰한 경우와 명령·메모리를 모두 관찰한 경우의 PC·값·마스크·사유·접근 결과를 대조한다. 권한 위반과 미매핑 접근은 시도와 실패를 각각 표시하고 완료 횟수에 넣지 않는다.
- 4단계에서 `stack` 쓰기 전후를 복원하고 매핑과 권한까지 대조한다. 7단계에서는 [두 정적 ELF](#unicorn과-qemu-대조-시험)를 먼저 재생하고 표준 입력, 오류 반환, 미지원 서비스, 시그널과 스레드 순서를 추가로 시험한다.

차이가 나면 입력 고정, 디코딩, Ghidra 실행, Rust 판정, 전송·화면 표시 순으로 최초 차이를 찾는다. 같은 엔진의 반복 실행은 재현성 확인에 쓴다. 성능은 스냅샷 추출, 실행, 분석, 두 통신 경로와 각 창의 화면 갱신으로 나눠 측정한다. 성능을 개선해도 비교 범위와 판정 기준은 유지한다. JNI는 전송 비용이 주요 병목으로 확인될 때 재검토한다.

## GitHub Actions CI/CD

### 실행 시점과 필수 검사

[현재 검사](usage.ko.md)는 설치 ZIP과 대응 소스 ZIP을 같은 실행에서 검증한다. 일반 검사는 12개 작업을 실행한다. 제품 동작 변경 PR은 `red-proof`를 추가하고 보호된 `main`에서 시작한 수동 연습은 `desktop-acceptance`를 추가한다. 태그 게시와 공개 배포는 차단되어 있다. PR과 태그는 같은 [재사용 워크플로](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows)를 호출한다.

| 계획 경로 | 실행 시점 | 역할 |
| --- | --- | --- |
| `.github/workflows/ci.yml` | `pull_request`, `main` 푸시, 병합 대기열의 [`merge_group`](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#merge_group) | PR에서 Red 증거를 확인한다. 각 이벤트의 실제 검증 대상 SHA에서 전체 검사를 수행한다. |
| `.github/workflows/verify.yml` | `workflow_call` | 기준 브랜치와 대상 SHA로 필수 작업을 결정한다. 같은 실행 안에서 자동 검사, 해당하는 경우 [인수 승인과 기록 검증](#인수-기록-제출과-검증), 종합 판정을 차례로 마친 뒤 결과를 반환한다. ZIP이 필수인 단계에만 시험한 ZIP의 빌드 ID, 아티팩트 ID와 SHA-256을 반환한다. |
| `.github/workflows/release.yml` | `v*` 태그 푸시, 배포 연습용 `workflow_dispatch` | 보호한 `vMAJOR.MINOR.PATCH`와 `vMAJOR.MINOR.PATCH-rc.N` 태그만 게시 대상으로 삼는다. 태그 커밋을 다시 검증한다. 수동 연습은 보호된 `main`에서 시작해 게시 직전에 끝낸다. 인수 검증이 필요한 호출에는 읽기 전용 `actions: read`와 `contents: read`를 전달한다. |

### 단계별 필수 작업

0단계에서 [`ci/stage.toml`](../ci/stage.toml)에 `ci_gate_stage`와 필수 모듈·시험, 이식 대상별 인코딩·규칙 버전·필수 실행 경로를 선언한다. [필수 이식 표](engine-port-matrix.csv)의 10개 ID와 언어·바이트 조합, 출력·보존 규칙, 호출 수를 대조한다. 중복·누락, 경로 변경과 검증되지 않은 추가 형식을 거부한다. `1a`와 `1b`는 구현 1단계의 도입 순서를 구분한다. **아래 표가 PR, 병합 대기열, `main`, 수동 배포 연습과 태그 검증의 공통 기준이다.** 각 행은 이전 행의 필수 검사를 유지한다.

| 단계와 적용 시점 | 추가로 필요한 작업과 증거 | ZIP과 배포 |
| --- | --- | --- |
| `0` · 제품 소스 없음 | `preflight`, `architecture`, `license-check`, `lint`, `verification-tests`, `semantic-checks`와 `quality-gate`를 실행한다. 워크플로·셸·문서·시안, CSV 열·중복과 언어별 9건·예상 중단 2건, 이식 표 10행의 바이트·폭·기대 경로, 명령별 계측 비교기와 두 HTML 시안의 Chromium·Firefox·WebKit 회귀 시험, 버전·계층·Red·린팅·커버리지·의미 비교기 자체 시험을 요구한다. | 제품 커버리지는 ‘미측정’이다. 시험용 예제로 패키징을 검증하며 제품 ZIP과 배포는 허용하지 않는다. |
| `1a` · 첫 제품 모듈부터 | 도입된 모듈의 버전과 의존성, 해당 언어의 시험(`rust-tests` 또는 `java-tests`), `coverage`와 해당 기능의 `semantic-checks`를 요구한다. 동작 변경 PR에는 `red-proof`를 추가한다. 실행 파일이 생기면 해당 프로파일도 요구한다. | `rax-core`만 도입한 PR에는 Java·GPUI 시험과 ZIP·아티팩트 ID를 요구하지 않는다. 배포는 차단한다. |
| `1b` · Java 확장과 두 실행 파일을 연결해 설치 ZIP을 처음 제공할 때 | `integration`과 `package-smoke`를 추가한다. 두 Rust 실행 파일과 Ghidra JVM의 프로파일, 시험용 명령 변경분과 처리 경로의 왕복, 중복 처리와 복원, 공식판 설치와 [가상 화면 동작](#화면-시험과-데스크톱-인수)을 검사한다. | ZIP 하나와 빌드 ID·아티팩트 ID·SHA-256이 필수다. 배포는 차단한다. |
| `2` · 실제 선택 실행을 제공하거나 2단계 완료를 선언하는 PR부터 | Rust 크레이트 6개와 Java 확장 전체, [이식 대상의 실행 증거](#엔진-이식-범위와-판정), 두 게스트의 [필수 정확성 시험](#정확성-검사와-배포-차단), 종단 간 시험과 같은 ZIP의 공식판·Debian 설치를 요구한다. | 병합 전에 양쪽 설치 시험을 확인한다. 배포 연습과 태그 검증에는 [KDE 인수 시험](#화면-시험과-데스크톱-인수)도 필수다. 보호한 태그에서만 게시한다. |
| `3`~`8` · 각 기능을 도입하는 PR부터 | 분석 지표와 음성 검사, 편집·경로·프로세스·기록 등 새 기능의 통과 조건을 누적한다. | `2`의 ZIP·설치·배포 요건을 유지한다. |

`preflight`는 보호된 기준의 단계와 필수 목록을 먼저 읽고 후보의 소스·빌드·설치 목록과 대조한다. 후보 선언이 기준보다 낮거나 실제 도입한 기능에 필요한 단계보다 낮으면 실패한다. 상향하는 PR에는 새 조건을 즉시 적용한다. 선언이나 기존 모듈·필수 시험이 사라져도 실패한다. 최초 도입 시에는 `0`의 필수 검사부터 적용한다. 조기 도입한 기능은 해당 시험을 바로 추가하며, 중간 단계를 건너뛰어도 이전 단계의 필수 검사는 유지한다. 필수 이식 대상을 삭제하거나 다른 경로로 바꿔 통과시킬 수 없다.

작업별로 ‘필수’ 또는 ‘미도입·이벤트 제외’와 사유를 실행 전에 기록한다. 예를 들어 `rax-core`만 있으면 Rust 테스트와 커버리지는 필수이고 Java·설치 작업은 미도입이다. 이후 구성 요소가 추가되면 그 시점부터 검사한다. 릴리스 후보와 정식 태그는 단계와 별도로 `2` 이상을 요구하며, 태그를 붙여 단계를 올리거나 앞선 검사를 건너뛸 수 없다.

### 정확성 검사와 배포 차단

`verify.yml`의 `semantic-checks`는 `coverage`와 별도로 실행한다. 로컬에서도 `./scripts/sh/check-semantics.sh`를 사용한다. 작업 적용 시점은 [단계별 필수 작업](#단계별-필수-작업)을 따른다. **지원 범위 안에서 명세에 어긋난 결과, 원인이 밝혀지지 않은 차이, 잘못된 확정과 누락된 필수 시험은 각각 0건이어야 한다.**

1. **환경 확인.** 입력 자료와 시험 코드의 SHA-256을 확인한다. 실행할 시험에 필요한 호스트 OS·아키텍처·CPU 기능, Ghidra 빌드와 JAR, SLEIGH 원본·컴파일된 언어 정의, 참조 패키지와 실제 로드된 라이브러리의 버전·해시를 고정한 목록과 대조한다. 호스트가 맞지 않거나 해시가 다르면 시험 전에 실패한다. 의존성이 없는 자료 비교 시험은 자체 입력과 비교기 버전만 확인한다.
2. **비교기 자체 시험.** 정상인 합성 자료는 통과시킨다. 필수 10개 형식에서 [호출 증거](#명령별-호출-증거)의 누락·중복·가짜 경로와 금지된 쓰기를 각각 거부한다. [기존 `AF` 오류](#산술-경계값과-보조-캐리-플래그)와 사유만 바꾼 대조군은 거부해야 한다. 기존 시험 도구에서 `--reproduce`의 종료 코드 0은 알려진 차이를 재현했다는 뜻이고 `--check`의 종료 코드 2는 불일치를 검출했다는 뜻이다. 재현 성공을 제품 통과로 집계하지 않는다.
3. **도입한 모듈과 연결 시험.** 순수 도메인부터 해당 모듈이 처리하는 입력과 상태 전이를 검증한다. 연결 후에는 전송·복원 전후의 주소, 값, 마스크, 사유와 근거를 대조한다. 저장 실패와 재연결 뒤에도 확정 범위가 유지돼야 한다.
4. **선택 실행 시험.** 실제 확장에서 두 게스트의 CSV 18건, [미확정 입력 6건](#미확정-입력-판정), [산술 경계값 300건](#산술-경계값과-보조-캐리-플래그), [후속 명령 24건과 확장 산술 4,432건](#플래그를-읽는-후속-명령), 부분 초기화 대조군, [인코딩별 플래그 조합](#명령별-정확성-검증)과 필수 이식 10개 형식의 후속 명령을 실행한다. 시험군에 중복된 입력은 분모를 구분한다. `Step`과 `Run` 모두 명세와 일치해야 한다. [경로별 호출 횟수](#명령별-호출-증거)는 명령 시작과 종료 지점에서 독립적으로 수집해 로그와 대조한다. 경로 우회·중복, 동일 계통의 비교만 있는 사례, 누락된 호출 증거는 거부한다.
5. **분석과 원본 적용 시험.** 해당 기능의 [정밀도·재현율과 음성 검사](#분석-정밀도와-재현율)를 모두 판정한다. 잘못된 근거로 적용한 변경은 0건이어야 한다. 저장·이전·재생 시 값, 마스크, 미확정 사유와 근거의 보존을 대조한다.

기준 브랜치와 비교해 시험 수 감소, 정답·마스크·판정 기준 변경과 지원 범위 축소를 표시한다. 필수 사례를 삭제하거나 기대값을 자동 갱신해 통과시킬 수 없다. 비교 항목이 비었거나 검증 결과가 누락되면 실패다. 재현 가능한 합성 반례는 입력과 예상 결과를 고정하고 수정 전 실패와 수정 후 통과를 같은 시험에서 확인한다. 사용자 프로그램의 원본 바이트와 분석 기록은 CI에 올리지 않는다.

### 버전 검증

1a부터 [버전 검사](../scripts/sh/check-version.sh)와 CI의 `rust-tests`에서 워크스페이스 선언과 실제 Cargo 메타데이터를 대조한다. `preflight`는 제품 버전과 잠금 파일, 통신·저장 버전을 확인하고 `verification-tests`는 임시 예제로 검사기를 검증한다.

1. **소스 검사**에서 각 크레이트의 버전 상속 선언과 Cargo가 해석한 결과를 모두 대조한다. 값이 같아도 개별 크레이트에 버전을 직접 적으면 실패한다. 릴리스 PR에서는 변경 기록의 버전과 제품 버전도 대조한다.
2. **태그 검사**에서 `v`를 한 번 제거한 문자열이 제품 버전과 정확히 같아야 한다. SemVer로 파싱하고 릴리스 후보는 `-rc.N`만 허용한다. `N`은 앞에 0이 없는 양의 정수다. `-dev`나 `+` 빌드 메타데이터가 붙은 버전은 게시하지 않는다. 이전 정식 릴리스가 있으면 그보다 높아야 한다. 같은 버전의 후보 번호도 오름차순으로 검사한다. 예를 들어 `rc.10`은 `rc.2`보다 높다.
3. **ZIP 검사**에서 파일명, 상위 디렉터리와 파일의 순서, 파일별 압축 전 크기, 실행 권한, `data/build-info.json`, JAR 매니페스트와 두 실행 파일의 실제 출력을 빌드 전 기준값과 대조한다. `extension.properties`의 `version`은 빌드 대상 Ghidra와 비교한다. 필드가 빠지거나 다르면 구성 요소와 기대값, 실제값을 기록하고 설치 전에 중단한다.

### 계층 의존성 검증

0단계에서 [모듈별 허용 목록](#구현-모듈과-허용한-의존성)을 검사 규칙으로 옮긴다. 로컬과 `verify.yml`의 필수 작업 `architecture`는 같은 `./scripts/sh/check-architecture.sh`를 실행한다. 0단계의 정상·위반 예제와 함께 1a부터 실제 Rust 의존성도 검사한다.

| 검사 | 입력과 통과 기준 |
| --- | --- |
| Rust | [`cargo metadata --format-version 1 --locked`](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html)의 `packages[].dependencies`와 `resolve.nodes[].deps`를 함께 확인한다. 별칭을 실제 패키지로 변환하고 비활성 선택 의존성과 빌드·개발 의존성도 검사한다. 허용하지 않은 내부 참조와 순환 의존성은 실패다. |
| 외부 라이브러리 | `rax-core`, `rax-analysis`, `rax-application`의 제품 의존성 경로에 GPUI, 전송 코덱, 소켓 런타임과 저장소 드라이버가 들어오면 실패한다. `rax-ui`만 GPUI에 의존한다. |
| Java | `domain`과 `application`을 `javac --release 25 --limit-modules java.base`로 독립 컴파일한다. 전체 빌드 후 [`jdeps -verbose:class -filter:none`](https://docs.oracle.com/en/java/javase/25/docs/specs/man/jdeps.html)으로 같은 JAR 안의 패키지 참조까지 대조한다. `infrastructure`가 도메인 타입을 반환하는 예제는 거부하고 응용 계층의 입력 타입을 거치는 예제는 통과시킨다. |
| 실행 중 동작 | 의존성 목록에 나타나지 않는 효과는 별도로 검사한다. Inspector가 실행·편집 요청을 보내도 거부돼야 하고 저장에 실패한 단계가 화면이나 분석 기록에 노출돼서는 안 된다. |

대상 누락과 검사 실패를 구분해 출발 모듈, 금지된 대상, 실제 의존 경로를 PR에 표시한다. Java는 소스 경로와 패키지 선언을 대조하고 빌드한 클래스 전체가 등록한 계층에 속하는지 확인한다. `quality-gate`에서 `needs.architecture.result == 'success'`를 확인한다. 계층 검사가 실패·생략·취소되면 병합, ZIP 생성과 배포를 막는다.

### 라이선스 검사

0단계에서 `ci/third-party.toml`에 제3자 구성 요소의 출처, 버전, 파일별 조건, 사용 방식과 배포 여부를 기록한다. `./scripts/sh/check-licenses.sh`는 [Rust 이식 기준](#rust-이식과-라이선스-검증)에 따라 직접 이식한 코드, 정적·동적 링크 대상, 함께 배포하는 실행 파일, 시험 전용 도구를 구별한다.

1. `license-check`는 원본 파일과 가져온 범위, 수정 이력, Cargo·Gradle 의존성과 네이티브 빌드 입력을 목록과 대조한다. 미등록 코드, 해결하지 않은 라이선스 충돌이나 결합 범위가 불분명한 이식물이 있으면 해당 변경을 통과시키지 않는다. 자동 검사로 판별하기 어려운 호환성은 별도로 검토한다. 이식한 원본 파일과 해당 부분이 사용하는 보조 함수·헤더·매크로·생성 입력, 배포할 바이너리의 전이 의존성을 따로 검토한다. 라이선스 호환성에 대한 결론은 파일별 검토와 배포 구성을 근거로 기록한다.
2. 이식한 파일의 원본 헤더를 보존하고 [독립 고지](../licenses/README.ko.md)를 `licenses/<원본 이름>/`에 함께 둔다. 원본과 코드, 별도 고지 중 하나라도 누락되거나 일치하지 않으면 실패한다. `package-smoke`는 실제 ZIP의 파일과 링크된 구성 요소를 승인 목록에 대조한다. 필요한 라이선스 전문과 저작권 고지를 `THIRD_PARTY_NOTICES` 및 `licenses/`에 포함한다. 대응 소스를 제공할 때는 같은 버전의 소스와 빌드·설치 자료를 배포 목록에 연결한다.
3. 시험 전용 엔진이 ZIP에 섞이거나 필요한 고지·대응 소스가 누락된 예제를 거부한다. 외부 시험 도구만 사용한 경우 제품에 링크한 것으로 잘못 분류하지 않는지도 확인한다. 공개 전에는 고지와 소스 자료가 검증한 산출물과 일치해야 한다.

#### x86 이식 모듈의 배포 승인

[검토 기록](../ci/third-party.toml)에 따라 2026년 12월 21일 사용자가 Unicorn 2.1.4의 두 플래그 함수를 `LGPL-2.1-or-later`로 이식하고 `rax-worker`에만 정적으로 연결해 로컬에서 검증하는 구성을 승인했다. Ghidra, 확장 JAR와 `rax-ui`는 별도 구성 요소다. [고지와 전문](../licenses/unicorn/NOTICE.md), 수정 소스와 [재링크 자료](../licenses/unicorn/RELINK.md)를 대조한다. [LGPL 2.1 제6조](https://spdx.org/licenses/LGPL-2.1-or-later.html)에 따른 실제 배포 적합성 검토와 공개 승인은 남아 있다.

| 시점 | 남길 자료 | 차단 조건 |
| --- | --- | --- |
| 0단계 | `ci/third-party.toml`에 원본 고지와 버전 선택 근거, 원본 파일·함수·사용 범위와 해시, 대응 Rust 모듈, 허용한 사용 방식과 승인 상태를 둔다. | 미등록, 시험 전용과 제품용 혼동, 승인되지 않은 구성을 출하 가능으로 표시 |
| 제품 연결 전 | 변경한 파일·날짜, 사용한 헤더·매크로, 적용할 조건과 검토자, 최종 링크 대상, 워커·확장 JAR·별도 설치 Ghidra의 결합 범위를 기록한다. | 버전 선택·결합 범위 미확정, 고지·라이선스 전문 누락, 해당 조건이 요구하는 사용자 수정과 그 수정의 디버깅을 위한 역공학을 허용하지 않는 배포 조건 |
| `package-smoke` | 실제 ZIP의 바이너리와 대응하는 수정 라이브러리 전체 소스, 워커를 다시 링크할 수 있는 소스 또는 오브젝트, 잠금 파일과 빌드·설치 절차를 같은 버전으로 묶는다. 별도 깨끗한 환경에서 제공 자료로 시험용 변경을 넣어 다시 링크하고 고정 산술 입력으로 변경 적용을 확인한다. | 승인한 링크 구성과 차이, 재링크 자료·절차 누락, 다른 버전의 소스, 재링크 실패 또는 변경이 반영되지 않음 |
| 게시 전 | 검증한 ZIP과 대응 소스 묶음에 각각 아티팩트 ID·SHA-256을 기록하고 같은 릴리스에 첨부한다. | 태그·빌드·입력 해시 불일치, 필요한 자료가 게시 목록에 없음 |

0단계에는 승인된 시험 예제와 고지·소스·재링크 자료를 하나씩 뺀 예제를 비교한다. 제품 링크 전에는 `license-check`가 구성과 승인 기록을 판정하고 빌드 후에는 `package-smoke`가 산출물과 재링크를 검사한다. 검증 전용 실험은 제품의 승인 기록이 될 수 없다. 재링크한 시험 파일은 폐기하고 게시에는 원래 검증한 ZIP만 사용한다.

### 린팅 검증

린팅의 진입점은 [`./scripts/sh/lint.sh`](../scripts/sh/lint.sh)다. 로컬과 `verify.yml`의 필수 작업 `lint`가 같은 명령을 실행한다. PR, 병합 대기열, `main` 푸시, 태그와 수동 배포 연습에서 해당 커밋의 모든 대상을 검사한다. 변경 파일 목록은 진단을 정렬할 때만 쓴다.

| 적용 시점과 대상 | 공통 명령이 실행할 검사 | 실패 기준 |
| --- | --- | --- |
| 0단계 · GitHub Actions | [actionlint](https://github.com/rhysd/actionlint/blob/v1.7.12/docs/usage.md)에 `.github/workflows/`의 모든 `.yml`·`.yaml`과 ShellCheck 경로를 명시한다. | 잘못된 이벤트·표현식·작업 의존성, 재사용 워크플로 호출 오류, `run` 블록의 셸 진단 |
| 0단계 · 셸 | [ShellCheck](https://github.com/koalaman/shellcheck)로 `scripts/sh/lint.sh` 자체를 포함해 직접 작성한 셸 스크립트를 검사한다. 확장자가 없는 파일은 첫 줄의 인터프리터도 확인한다. | 인용 누락, 잘못된 셸 구문 등 ShellCheck의 실패 종료 |
| 0단계 · 문서와 자산 | [markdownlint-cli2](https://github.com/DavidAnson/markdownlint-cli2)로 문서 구조를 검사한다. 로컬 링크와 제목 앵커를 별도로 대조하고 [xmllint](https://gnome.pages.gitlab.gnome.org/libxml2/xmllint.html)의 `--nonet --noout`으로 SVG를 파싱한다. | 제목 계층·표·코드 블록 오류, 깨진 로컬 링크, 올바르지 않은 XML |
| 0단계 · 오프라인 시안 | [Biome](https://biomejs.dev/reference/cli/)으로 `biome lint --error-on-warnings docs/ui-preview.ko.html docs/ui-run-history.ko.html`을 실행한다. HTML과 내부 JavaScript·CSS를 함께 검사한다. | 접근성·구문·스타일 규칙의 오류나 경고. 정보 수준 제안은 요약에만 표시한다. |
| Rust 도입 시 · 크레이트와 테스트 | [`cargo fmt --all --check`](https://github.com/rust-lang/rustfmt#checking-style-on-a-ci-server)와 [`cargo clippy --workspace --all-targets --locked -- -D warnings`](https://doc.rust-lang.org/clippy/continuous_integration/index.html)를 실행한다. | 포맷 차이, 컴파일러·Clippy 경고, 잠금 파일 불일치, 필수 타깃 누락 |
| Java 도입 시 · 확장과 테스트 | `extension/`에서 `./gradlew --no-daemon compileJava compileTestJava checkstyleMain checkstyleTest`를 실행한다. | [`javac`](https://docs.oracle.com/en/java/javase/25/docs/specs/man/javac.html)의 `-Xlint:all -Werror` 진단, [Checkstyle](https://docs.gradle.org/current/userguide/checkstyle_plugin.html) 위반, 필수 소스 집합의 `NO-SOURCE` |

Rust는 배포 기본 기능을 먼저 검사한다. 모든 기능을 함께 빌드할 수 있으면 Clippy에 `--all-features`를 추가해 한 번 더 검사한다. 서로 배타적인 기능은 지원 조합별로 나눈다. Java는 모든 `JavaCompile` 작업에 같은 옵션을 적용한다. 별도 통합 테스트 소스 집합을 추가하면 해당 컴파일과 Checkstyle 작업도 등록한다. Checkstyle은 [`maxErrors`와 `maxWarnings`](https://docs.gradle.org/current/dsl/org.gradle.api.plugins.quality.CheckstyleExtension.html)를 모두 0으로 두고 `ignoreFailures=false`로 설정한다.

#### 실행 환경과 규칙 관리

- 실행 명령은 `scripts/sh/`, 검증 규칙은 `scripts/python/`, Node 도구와 문서 링크 검사는 `scripts/js/`, JDK로 패키지 메타데이터를 읽는 도구는 `scripts/java/`에 둔다. [Cargo 명령](../.cargo/config.toml)과 [Rust 전용 검사 도구](../.cargo/ci.toml)는 `.cargo/`에서 관리한다. rustup이 읽는 [안정판 선언](../rust-toolchain.toml)은 루트에 둔다.
- Python 검사 도구는 [pyproject.toml](../pyproject.toml)의 개발 그룹과 [uv.lock](../uv.lock)으로 고정한다. 로컬과 CI에서 `uv sync --locked --no-build`와 `uv run --locked`를 사용한다. Ruff 린트와 포맷 검사도 `lint`에 포함한다.
- Rust는 커버리지 전용 nightly와 분리해 stable 버전과 `rustfmt`·`clippy` 구성 요소를 고정한다. Java는 JDK 25의 `javac` 유무를 확인한다. [Ghidra 12.2의 Gradle Wrapper](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/RuntimeScripts/support/gradle/gradle-wrapper.properties)와 같은 버전의 프로젝트용 Wrapper를 두고 [Ghidra Java 스타일](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/eclipse/GhidraEclipseFormatter.xml)에 맞춰 규칙을 관리한다.
- [도구 목록](../ci/toolchains.toml)에 공식 Ghidra 12.2와 JDK 25, Debian Ghidra 12.2와 JDK 29를 별도 환경으로 고정한다. 각 배포판과 JDK의 정확한 빌드 번호·설치 파일 SHA-256을 기록하고 컨테이너를 쓰면 이미지 다이제스트도 고정한다. Node 도구는 개발용 잠금 파일로 설치한다. 도구가 없거나 예상 버전과 다르면 중단한다. ShellCheck가 없을 때 워크플로의 셸 검사를 생략하지 않는다.
- 시험용 Unicorn과 QEMU의 버전·해시, CPU 설정, 게스트 ABI와 합성 ELF 해시를 기록한다. QEMU가 필요한 프로세스 대조는 7단계에서 필수로 한다. 필요한 실행기가 없으면 해당 검사를 생략하지 않는다.
- README와 이 계획서는 긴 표와 출처 링크를 유지하기 위해 [MD013](https://github.com/DavidAnson/markdownlint/blob/main/doc/md013.md)의 고정 줄 길이 제한을 적용하지 않는다. [MD033](https://github.com/DavidAnson/markdownlint/blob/main/doc/md033.md)은 README 로고에 쓰는 `p`, `a`, `img`만 허용한다. 다른 규칙을 억제해야 한다면 규칙명, 사유와 최소 적용 범위를 코드 검토에 남긴다.
- CI는 자동 수정하지 않는다. [파일·행·열·규칙별 진단](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands)과 로컬 재현 명령을 표시한다. 도구별 검사 대상 수, 오류와 경고 수를 작업 요약에 남기고 실패해도 원본 보고서를 보관한다.

#### 통과 조건

1. 필수 파일 목록을 먼저 확정한다. Rust나 Java를 도입하기 전에는 해당 언어만 ‘도입 전’으로 기록한다. 첫 소스나 빌드 명세가 들어오면 자동으로 포함한다. 도입한 언어의 명세가 없어지거나 필수 대상이 0건이면 실패한다.
2. 포맷 차이, 활성 규칙의 오류·경고, 도구의 비정상 종료 중 하나라도 있으면 `lint`가 실패한다. `continue-on-error`로 무시하지 않는다. 로그를 파이프로 수집할 때도 각 검사 명령의 실패 상태를 보존한다.
3. Red는 의도한 테스트 실패만 인정한다. 린팅은 구현 전의 실패 재현과 분리해 병합 후보에서 실행한다. `package-smoke`는 `lint` 성공에 의존하며 `quality-gate`는 `needs.lint.result == 'success'`를 직접 확인한다. 린팅이 실패·취소·생략되면 ZIP 생성과 릴리스 게시를 모두 차단한다.

### CI 작업과 실패 처리

| 작업 | 필수 검증 |
| --- | --- |
| `preflight` | [단계별 필수 작업](#단계별-필수-작업)과 대상 목록, 버전·태그, 도구와 입력의 해시, 잠금 파일과 검증표를 확인한다. 적용 단계·작업·제외 사유와 대상 SHA를 후속 작업에 전달한다. |
| `architecture` | 로컬과 같은 `./scripts/sh/check-architecture.sh`로 Rust 크레이트와 Java 패키지의 의존 방향을 검사한다. |
| `license-check` | [라이선스 검사](#라이선스-검사)를 실행한다. 라이선스가 불분명한 이식물, 고지 누락, 시험 전용 구성 요소의 제품 혼입을 차단한다. |
| `lint` | 로컬과 같은 `./scripts/sh/lint.sh`를 실행한다. 규칙별 결과와 실제 검사 대상 수를 남긴다. |
| `verification-tests` | 정상·오류 예제로 버전, Red, 의존성, 린팅, 커버리지와 정확성 판정기를 검사한다. `rax-core` 단독 PR은 ZIP 없이 통과하되 게시를 거부하고 단계 하향, 필수 작업 생략, 해시 불일치와 잘못된 ZIP은 실패해야 한다. 인수 대상 ZIP·승인자·환경을 바꾼 시험 자료, 이식 표의 중복과 누락, 허위 호출 기록, 승인되지 않은 링크 구성, 두 HTML 시안의 파일 누락과 린팅 위반을 각각 거부한다. 두 시안 모두 Chromium·Firefox·WebKit에서 검사한다. 두 창 시안은 CSV 18건의 완료 수와 다음 PC를, 실행 내역 시안은 펼침·접기, 단계 선택과 복사 결과를 대조한다. |
| `red-proof` | [Red 재현 규칙](#동작-하나를-변경하는-순서)에 따라 기존 기능은 기준 커밋에서 재생한다. 새 모듈·인터페이스는 `red-commit`의 두 조상 관계와 변경 범위를 먼저 검사한다. 두 방법 모두 테스트·입력 해시, 지정 단언의 실패와 병합 후보의 통과를 대조한다. 자체 시험은 최소 골격의 단언 실패를 인정하고 빌드 실패, 오래된 기준, 다른 이력, 기존 로직 변경, 시험 변조와 리팩터링 오분류를 거부한다. |
| `rust-tests`, `java-tests` | 도입한 언어에 대해 stable Rust 또는 JDK 25로 빌드하고 시험한다. 테스트 결과와 실행 건수를 보관한다. |
| `coverage` | 도입된 모듈별로 계측한 단위·통합 시험을 실행한다. 해당 실행 파일과 화면의 프로파일을 포함해 각 지표의 미실행 수가 0인지 확인한다. 화면을 도입하면 백엔드별 창 표시와 프로파일 증거를 확인한다. |
| `semantic-checks` | [정확성 검사](#정확성-검사와-배포-차단)의 사례 수, 기대값 출처, 인코딩별 기대 경로와 순번별 Rust·Ghidra 호출 수와 Java 상태 반영 횟수, 이식한 원본 대응 분기와 쓰기 목록를 남긴다. 기능·아키텍처별 미완료·오탐·누락, 잘못된 확정, 사유·근거 불일치와 최초 반례를 기록한다. |
| `integration` | 두 연결의 버전 불일치, 저장 실패·응답 유실, Inspector 단절과 재열기, 같은 요청에서 여러 묶음을 저장하는 경우의 재전송을 검증한다. 실제 선택 실행 도입 시 명령별 판정과 취소, 부분 쓰기 복원, 외부 편집·Undo 무효화를 검사한다. 편집 도입 시 단독 적용과 Undo를 추가한다. |
| `package-smoke` | 계층·라이선스 검사, 린팅, `semantic-checks`와 필수 시험을 통과한 SHA에서 비계측 ZIP을 한 번 만든다. [적용 단계](#단계별-필수-작업)에 필요한 환경의 새 프로필에 동일 파일을 설치한다. 파일·고지와 해당 이식물의 재링크 자료를 대조한다. 가상 화면에서 실행 권한, 창 재열기와 종료 후 정리를 확인한다. |
| `desktop-acceptance` | 2단계 이상인 배포 연습과 태그 검증에서 `package-smoke` 성공 후 [KDE 인수 승인](#인수-기록-제출과-검증)을 기다렸다가 같은 실행의 기록과 ZIP을 대조한다. 필수 환경과 사람의 확인 기록이 하나라도 빠지면 실패한다. |
| `quality-gate` | `preflight`의 단계와 목록, `architecture`·`license-check`·`lint`·`semantic-checks` 등 모든 필수 작업의 성공 여부, 파일·시험 수와 대상 SHA를 대조한다. 도입한 모듈의 커버리지, 해당 아키텍처의 정확성 보고서, ZIP 필수 단계의 빌드·아티팩트 ID와 해시를 확인한다. 인수가 필수인 실행은 `desktop-acceptance`의 성공과 대상 ZIP·확인 기록의 일치도 확인한다. |

`main`의 [필수 상태 검사](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)는 [재사용 워크플로의 명명 규칙](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/troubleshooting-rules#troubleshooting-required-status-checks)에 따라 지정한다. PR과 병합 대기열의 필수 상태 검사 이름은 `checks / quality-gate`다. 로컬에서는 `quality-gate` 작업 ID를 쓴다. 등록 전에 실제 실행에서 보고된 이름을 확인한다. 경로 필터로 워크플로 전체를 건너뛰지 않는다. 종합 검사는 [`needs`와 `if: always()`](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-jobs)로 모든 판정 대상의 결과를 직접 확인한다. `preflight` 자체나 단계 정보가 누락되면 실패한다. 미리 제외한 작업에만 `skipped`를 허용한다. 필수 작업의 실패·취소·생략, 결과나 필수 증거 누락은 병합과 게시를 막는다.

PR의 작업 요약에는 실패한 테스트와 예상값·실제값, 구성 요소별 전체·미실행 수, 누락된 파일과 줄을 표시한다. 실패한 경우에도 수집한 테스트 결과, Rust JSON, JaCoCo XML과 상세 HTML을 [아티팩트](https://docs.github.com/en/actions/tutorials/store-and-share-data)로 남긴다. 정확성 실패에는 합성 사례 ID, 기대값의 출처, 도구 버전과 해시, 첫 불일치 단계의 값과 마스크, 재현 명령을 함께 남긴다.

PR 코드는 격리된 일회성 러너에서 `contents: read`로 검증한다. 배포 비밀과 쓰기 권한은 제공하지 않는다. 외부 액션은 [전체 커밋 SHA로 고정](https://docs.github.com/en/actions/reference/security/secure-use)한다. 배포 작업에서 PR의 캐시나 산출물을 재사용하지 않는다.

### 빌드와 호환성

첫 배포 호스트는 Linux x86-64다. 호스트 CPU와 분석할 프로그램의 아키텍처는 독립적이다. [Ghidra 12.2 빌드 설정](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/application.properties)은 JDK 25와 Gradle 9.1 이상을 기준으로 한다.

1. 워크스페이스의 라이브러리 4개는 빌드에 포함하되 배포하는 Rust 실행 파일은 `rax-worker`와 `rax-ui` 두 개다. `rax-ui`에서만 [GPUI와 gpui_platform](https://github.com/zed-industries/gpui)을 사용한다. 최초 검증 버전은 두 크레이트 모두 `0.3.0`으로 고정하고 Linux의 `wayland`와 `x11` 기능을 켠다. `rax-worker`와 분석 라이브러리는 그래픽 초기화 없이 테스트할 수 있어야 한다.
2. `cargo test --workspace --locked`로 세션 상태 전이와 통신 규약, 스냅샷 재생을 검사한다. Java는 Gradle Wrapper로 테스트와 커버리지 검증 작업을 실행한다. 화면을 도입하면 [가상 화면 시험](#화면-시험과-데스크톱-인수)에서 실제 창 생성과 프레임 표시를 확인한다.
3. 공식 배포판의 [buildExtension.gradle](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/RuntimeScripts/support/buildExtension.gradle)로 확장 ZIP 하나를 만든다. 상위 디렉터리 항목을 하위 파일보다 먼저 기록한다. JAR와 `data/build-info.json`을 넣고 `os/linux_x86_64/rax-worker`와 `os/linux_x86_64/rax-ui`에 [Gradle 파일 권한](https://docs.gradle.org/current/javadoc/org/gradle/api/file/ConfigurableFilePermissions.html) `0755`를 지정한다. Java는 [Application.getOSFile](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Generic/src/main/java/ghidra/framework/Application.java)로 설치 경로를 찾고 워커는 같은 배포본의 상세 창만 실행한다.
4. 새 프로필에서 [압축 해제 후 권한](https://raw.githubusercontent.com/NationalSecurityAgency/ghidra/Ghidra_12.2_build/Ghidra/Framework/Generic/src/main/java/ghidra/util/SecureZipExtractor.java), 라이브러리, 두 연결의 `Hello`와 두 화면의 버전 표시를 검사한다. 설치 시험에서는 두 백엔드에서 상세 창의 열기·재열기와 종료 후 정리를 자동 확인한다. 입력기·배율·포커스 복귀는 별도 인수 시험으로 확인한다. 상세 창 파일이 없거나 그래픽 초기화에 실패한 경우에도 Swing의 기본 흐름을 시험한다.
5. 공식 Ghidra 12.2와 JDK 25에서 확장을 빌드하고 커버리지를 판정한다. Debian Ghidra와 JDK 29에서는 같은 ZIP의 설치·실행 호환성을 확인한다. Debian의 JAR를 공식 빌드에 섞지 않는다. [JaCoCo 0.8.16의 지원 범위](https://www.jacoco.org/jacoco/trunk/doc/changes.html)를 벗어나는 런타임·배포판 클래스의 측정값은 공식 보고서에 합치지 않는다.
6. 1b에서는 공식판, 2단계부터는 두 환경의 버전, ZIP SHA-256과 결과를 각각 기록한다. 필수 환경의 실패나 누락은 병합과 게시를 막는다. 수동 배포 연습에서는 공식판만 통과한 경우와 Debian만 통과한 경우 모두 게시 단계에 도달하지 않는지 확인한다.

### 화면 시험과 데스크톱 인수

| 대상과 시점 | 환경 | 통과 조건 |
| --- | --- | --- |
| 0단계부터 `verification-tests` | Chromium·Firefox·WebKit의 오프라인 HTML 시안 두 개 | 합성 사례와 실행 내역의 표시·조작을 대조한다. 아직 도입하지 않은 제품 창이나 프로파일은 요구하지 않는다. |
| 각 제품 화면을 도입한 PR부터 `coverage` | 가상 Wayland 컴포지터와 별도 X11 디스플레이, 소프트웨어 렌더러 | 같은 계측 빌드로 각 백엔드를 선택해 실제 창·프레임 표시, 종료와 프로파일 생성을 확인한다. 요청한 백엔드와 실제 연결이 다르거나 한쪽이 빠지면 실패한다. |
| 1b부터 `package-smoke` | 공식판과 JDK 25, 2단계부터 Debian판과 JDK 29 추가 | 비계측 ZIP 하나를 각 환경의 새 프로필에 설치한다. 가상 Wayland·X11에서 연결, 창 재열기와 종료 정리를 확인한다. 2단계부터는 두 설치 환경의 결과가 모두 있어야 병합한다. |
| 2단계 이상의 `workflow_dispatch` 배포 연습과 보호 태그 검증 | 두 설치 환경 각각에서 KDE Plasma Wayland 세션과 별도 X11 세션 | 같은 비계측 ZIP으로 한글 조합·확정, 100%·150% 배율, 키보드 이동과 창 닫기 후 Listing 포커스 복귀를 사람이 확인한다. Wayland 세션의 XWayland 결과로 별도 X11 세션을 대체하지 않는다. |

인수 기록에는 대상 커밋, 빌드 ID, ZIP 아티팩트 ID와 SHA-256, Ghidra·JDK·Plasma 버전, 세션과 실제 백엔드, 배율, 입력기, 항목별 결과와 확인자를 남긴다. `package-smoke`를 통과한 파일로 네 가지 환경 조합을 확인한 뒤 `desktop-acceptance`가 기록을 대조한다. 누락·실패·다른 ZIP의 결과는 게시를 차단한다. 일반 PR·병합 대기열·`main` 검증은 이 수동 작업의 제외 사유를 남기고 가상 화면 검사와 설치 요건을 유지한다. 인수에는 게시 권한을 부여하지 않는다.

#### 인수 기록 제출과 검증

2단계 이상의 배포 연습과 보호 태그 검증에서 `verify.yml` 안의 순서는 **`package-smoke` → `desktop-acceptance` → `quality-gate`**다. 사람이 시험하는 동안에는 [GitHub 환경의 필수 검토자 승인](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#required-reviewers)을 기다린다. 별도 워크플로를 시작하거나 태그를 수정하지 않는다.

1. **검사할 ZIP을 먼저 제공한다.** `package-smoke`가 설치 시험에 쓴 비계측 ZIP을 [실행 종료 전에도 받을 수 있는 아티팩트](https://github.com/actions/upload-artifact/blob/v4/README.md)로 올린다. 작업 출력과 실행 요약에 다운로드 링크, [`run_id`와 `run_attempt`](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#github-context), `source_revision`, `build_id`, `artifact_id`, `zip_sha256`을 남긴다. 해시는 아티팩트에서 꺼낸 **확장 ZIP 파일 자체**에 대해 계산한다. 같은 워크플로의 다음 작업은 이 출력을 직접 참조한다. 실행 요약에는 여섯 식별값과 네 환경을 미리 채운 인수 양식, 항목 순서와 제출 전 검사 방법을 제공한다. 각 행의 초깃값은 `000000`이다.
2. **실행을 멈추고 인수를 받는다.** `desktop-acceptance`는 `needs: package-smoke`와 전용 `environment: desktop-review`를 사용한다. 이 환경은 사전에 만들고 필수 검토자를 지정하며 관리자 우회를 금지한다. 보호된 설정에 검토자와 환경의 숫자 ID를 등록한다. 게시 환경과 분리하고 배포 비밀이나 쓰기 권한을 주지 않는다. 검토자는 실행 요약의 ZIP을 받아 해시를 확인한다. 앞 표의 네 환경을 시험하고 모두 통과하면 [해당 환경의 승인 댓글](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/review-deployments)에 아래 JSON 기록을 제출한다. 실패하면 거부한다.
3. **승인 후 기록을 읽는다.** 승인으로 작업이 시작되면 `actions: read`로 [현재 실행의 승인 이력](https://docs.github.com/en/rest/actions/workflow-runs#get-the-review-history-for-a-workflow-run)을 조회한다. `state=approved`, 사전에 등록한 환경 ID와 검토자 `user.id`를 확인한다. 댓글은 JSON 데이터로만 읽는다. 여섯 식별값이 현재 실행·시도와 `package-smoke` 출력에 일치하는 유효한 기록이 정확히 하나여야 한다. 같은 아티팩트 ID로 ZIP을 받아 해시를 다시 계산한다. 검증한 기록과 승인자의 ID를 별도 증거로 보관하고 원본 ZIP은 변경하지 않는다.
4. **게시 여부를 판정한다.** `quality-gate`는 인수 결과와 증거를 직접 확인한다. 필수 승인 기능을 쓸 수 없거나 검토가 거부·취소·만료된 경우, 승인 이력 조회 실패, 유효한 기록 누락·중복, 다른 시도나 파일의 재사용은 실패다. 새 시도에서는 자동 검사부터 다시 진행하고 새 산출물로 인수를 받는다. 배포 연습은 검증으로 끝낸다. 태그 실행만 [별도 게시 승인](#검증된-zip-배포)으로 진행한다.

승인 댓글은 **UTF-8 800바이트 이하**의 한 줄 JSON으로 제한한다. GhidraRAX가 양식 생성·제출 전 검사·승인 이력 대조에 공통 적용하는 기준이다. 크기를 넘으면 값을 자르지 않고 제출을 중단한다. 최상위 키는 `v`, `id`, `r` 세 개만 허용한다. 중복 키, 필드 누락, 잘못된 형식이나 길이를 거부한다. 검증한 뒤 각 열에 이름을 붙여 인수 기록으로 보관한다.

| 키 | 형식과 대조 기준 |
| --- | --- |
| `v` | 인수 양식 버전을 나타내는 정수 `1` |
| `id` | `run_id`, `run_attempt`, `source_revision`, `build_id`, `artifact_id`, `zip_sha256` 순서의 문자열 6개. 현재 시도와 작업 출력에 대조한다. |
| `r` | 문자열 8개로 구성된 행 4개. 각 행의 순서는 배포판, 세션, 실제 GPUI 백엔드, Ghidra 버전, JDK 버전, Plasma 버전, 입력기 ID, 검사 결과다. |

배포판 `official`·`debian`과 세션 `wayland`·`x11`의 네 조합을 한 번씩 포함한다. 백엔드는 세션과 같아야 한다. 버전과 입력기 ID는 사전에 고정한 시험 환경과 대조한다. 검사 결과는 한글 조합, 확정, 100% 배율, 150% 배율, 키보드 이동, 포커스 복귀 순서의 여섯 자리 문자열이다. 미확인 또는 실패는 `0`, 통과는 `1`로 표시한다. 네 행 모두 `111111`이어야 승인한다. 확인자의 신원은 GitHub 승인 이력에서 얻는다.

0단계에는 정상 승인 이력과 UTF-8 길이 800·801·1,025바이트의 경계 사례를 대조한다. 빈 댓글, 잘린 기록, 다른 시도·ZIP·검토자, 누락·중복 환경, 실패 항목과 승인 우회도 시험한다. 2단계 배포 연습에서는 실제 승인 대기부터 같은 ZIP의 확인까지 검증하고 인수 실패 시 게시로 이어지지 않는지 확인한다.

### 검증된 ZIP 배포

1. [단계별 필수 작업](#단계별-필수-작업)에서 `2` 이상을 충족한 보호 태그에 [제품 버전 검사](#버전-검증)를 적용한다. 태그가 가리키는 커밋이 보호된 `main`의 이력에 있는지 확인한다. 검증·빌드 작업에는 릴리스 쓰기 권한을 주지 않는다.
2. 태그 실행의 `verify.yml`이 만든 ZIP을 설치 시험, 데스크톱 인수와 게시 작업에 아티팩트 ID로 전달한다. PR 산출물을 가져오거나 게시 단계에서 다시 빌드하지 않는다. 제품 버전, 대상 커밋, 빌드 ID, 아티팩트 ID, ZIP 자체의 SHA-256이 하나라도 다르면 중단한다.
3. `desktop-acceptance`를 포함한 `quality-gate`와 호환성 시험을 통과하면 [배포 환경](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/control-deployments)의 보호 규칙을 적용한다. 게시 작업에만 `contents: write`를 부여한다. 검증한 산출물만 내려받고 제품 빌드 스크립트는 실행하지 않는다.
4. [GitHub Release](https://cli.github.com/manual/gh_release_create) 초안을 만들 때 `--verify-tag`로 원격 태그를 확인한다. ZIP, SHA-256 파일, 해당 버전의 변경 기록, 제3자 고지와 필요한 대응 소스, 지원 환경, 검증한 명령 형식과 제한 사항, 아키텍처별 검증 결과를 첨부한다. 릴리스 후보는 `--prerelease --latest=false`를 적용한다.
5. 올린 파일을 다시 내려받아 해시와 태그의 대상 커밋을 확인한 뒤 공개한다. 실패한 초안은 공개하지 않는다. 이미 공개한 태그를 옮기거나 파일을 덮어쓰지 않는다. 수정 사항은 다음 후보 번호나 새 제품 버전으로 배포한다.
