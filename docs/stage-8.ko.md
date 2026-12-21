# 8단계 기록 저장과 비교·내보내기

[사용 안내](usage.ko.md) · [앞 단계](stage-7.ko.md) · [구현 계획](implementation-plan.ko.md)

## 기록 저장과 재생

1. CPU 또는 Linux 실행을 한 단계 이상 확정한다. **Records**에서 저장 폴더와
   이름을 지정한 뒤 **Save CPU** 또는 **Save Linux**를 누른다. 기본 폴더는
   `~/.local/share/GhidraRAX/records`다. 실행할 때 자동 저장하지 않는다.
2. **Search**로 이름, 프로그램 경로나 분석 결과를 찾는다.
   **Current program**을 선택하면 해당 프로그램의 식별 정보가 일치해야 한다.
   서로 다른 프로그램을 비교하려면 이 필터를 해제한 뒤 A와 B를 고른다.
3. **Replay A**는 [빌드와 프로그램 신원][capture], 명령 문맥을 대조하고
   새 워커에서 같은 입력으로 재실행한다. 같은 주소만으로 재생을 허용하지 않는다.
   **Compare A / B**는 기록 간에 처음 달라진 단계와 함수 차이를 보여 준다.

재생은 실행 범위, 입력, 확정한 모든 단계, 메모리 분석 결과와 마지막 정지 사유를
비교한다. 확정 기록 바로 다음 명령에서 중단됐다면 그 명령까지 다시 시도한다.
Linux 기록에는 화면에 표시한 마지막 64 KiB와 별도로 표준 출력과 표준 오류의
전체 원본 바이트를 각각 SHA-256으로 요약한다. 한글이나 기호로 변환할 수 없는
바이트도 해시에 포함한다.

[저장소][store]는 `*.rax.json` 파일을 64 MiB로 제한한다. 임시 파일을 다시 읽고
원본과 대조한 뒤 같은 폴더에 하드 링크를 만든다. 대상 경로가 이미 있거나
파일시스템이 하드 링크를 지원하지 않으면 저장에 실패한다. 스키마 1은 64비트
값을 고정 폭으로 쓰고 SHA-256으로 손상을 검사한다. 이 해시는 작성자를 인증하지
않는다. **Migrate → Convert a copy**는 지원하는 스키마 0 초안만 읽으며 원본을
덮어쓰지 않는다.

기록에는 입력값, 관측한 메모리, 프로그램 경로, 코드와 분석 결과가 포함될 수 있다.
기록과 내보낸 문서는 사용자 데이터다. 공개 저장소나 CI에 올리지 않는다.

## 보고서와 여러 프로그램 조회

**Report**에서 입력, 실행 기록, 메모리, 그래프와 함수 중 필요한 항목을 고른다.
**Preview Markdown for A**로 표와 Mermaid 그래프를 확인한다.
**Preview YARA for A**는 지정한 순번의 바이트에서 검토용 규칙을 만든다.
**Export preview**를 눌러야 새 `.md` 또는 `.yar` 파일을 쓴다. 규칙의 탐지율과
거짓 양성은 별도 자료로 검증해야 한다.

**Live programs**에서 **List programs**로 열린 프로그램을 조회한다.
**Query addresses**는 한 프로그램의 함수 주소 1~128개를 16진수로 받는다.
**Compare functions**는 서로 다른 두 프로그램의 함수를 비교한다.

Java에서 [읽기 전용 조회 API][queries]를 사용할 때의 예시다. 확장 JAR가
클래스 경로에 있는 GhidraScript의 `run()` 안에서 현재 주소의 함수를 조회한다.

```java
var query = new ghidrarax.infrastructure.analysis.Queries();
var offsets = java.util.List.of(currentAddress.getOffset());
println(query.markdown(currentProgram, offsets, monitor));
```

## 재현 검사

```sh
./scripts/sh/verify.sh rust-tests
./scripts/sh/verify.sh java-tests
./scripts/sh/verify.sh package-smoke
```

[기록 조회 시험][pages]은 창 크기를 넘는 기록을 순번대로 복원한다.
[저장 시험][tests]은 주소 정밀도, 중복 저장, 손상과 변환 실패를 확인한다.
[호스트 시험][host]은 1만 단계가 넘는 실행과 65,537바이트의 이진 출력,
지원하지 않는 시스템 호출과 미정의 플래그에 의한 중단을 재현한다.
[설치 시험][smoke]은 CPU·Linux 기록, 두 프로그램 비교와 내보내기를 검사한다.

[capture]: ../extension/src/main/java/ghidrarax/infrastructure/records/Capture.java
[store]: ../extension/src/main/java/ghidrarax/infrastructure/records/LocalRecords.java
[queries]: ../extension/src/main/java/ghidrarax/infrastructure/analysis/Queries.java
[pages]: ../crates/rax-worker/tests/pages.rs
[tests]: ../extension/src/test/java/ghidrarax/infrastructure/records/LocalRecordsTest.java
[smoke]: ../tests/java/HostSmoke.java
[host]: ../extension/src/hostTest/java/ghidrarax/infrastructure/guest/InstructionTest.java
