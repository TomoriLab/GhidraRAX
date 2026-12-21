# 5단계 변경 검토와 실행 취소

[사용 안내](usage.ko.md) · [앞 단계](stage-4.ko.md) · [다음 단계](stage-6.ko.md)

## 적용 절차

1. 함수 안에서 **GhidraRAX → Review Function Changes**를 선택한다.
   실행 근거가 있는 경우 **Execution → Review step**으로 선택한 순번을 연결한다.
2. **Changes**에서 함수 이름, 주석, 반환 타입을 편집한 뒤 **Preview**로
   변경 전후를 확인한다. 구조체 포인터 예시는
   `struct Entry*{0:u32:tag,8:u64:size}`다. 첫 숫자는 각 필드의 바이트 오프셋이다.
3. 반영할 필드만 선택한다. 가정에 의존하는 항목은 근거를 읽고
   **Assumptions reviewed**를 표시한다. **Reject**를 누르면 제안을 폐기한다.
4. **Apply selected**는 승인한 내용을 하나의 Ghidra 트랜잭션으로 반영한다.
   적용 후 함수를 다시 확인한다. Ghidra의 Undo 한 번으로 이번 변경을 되돌린다.

## 충돌 방지

[변경 묶음][change]은 프로그램, 변경 번호, 근거와 사용자가 본 값에 승인을
묶는다. 미리보기 뒤 값이 달라지거나 다른 트랜잭션이 진행 중이면 쓰기를 보류한다.
실패한 트랜잭션의 일부만 남기지 않는다.

[트랜잭션 검사][monitor]는 Ghidra 12.2의 일반 단일 `ProgramDB`에서
트랜잭션 관리자의 내부 필드를 읽어 진입 시점을 동기화한다. 관련 클래스 5개의
지문을 공식판과 Debian판에서 대조한다. 지문이 다르거나 관리자를 확인할 수 없는
환경에서는 미리보기까지만 허용한다. Ghidra를 올릴 때는 이 부분을 다시 검증한다.

## 재현 검사

```sh
./scripts/sh/verify.sh java-tests
./scripts/sh/verify.sh package-smoke
```

[승인 시험][review]은 필드 선택과 승인 재사용을 검사한다.
[실제 데이터베이스 시험][editor]은 다른 편집과 겹치는 상황, 거절, 오류 복원과
Undo를 검사한다. 사용자 프로젝트에는 시험 변경을 적용하지 않는다.

[change]: ../extension/src/main/java/ghidrarax/domain/change/ChangeSet.java
[monitor]: ../extension/src/main/java/ghidrarax/infrastructure/edit/TransactionMonitor.java
[review]: ../extension/src/test/java/ghidrarax/application/edit/ReviewTest.java
[editor]: ../extension/src/hostTest/java/ghidrarax/infrastructure/edit/EditorTest.java
