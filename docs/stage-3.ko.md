# 3단계 함수 분석과 분기 근거

[사용 안내](usage.ko.md) · [앞 단계](stage-2.ko.md) · [다음 단계](stage-4.ko.md)

## 함수 검토

함수 안에서 **GhidraRAX → Analyze Function**을 선택한다. **Function** 탭에서
Listing, 디컴파일한 C, p-code, 제어 흐름, 참조, 문자열, 심볼과 변수를 확인한다.
디컴파일을 완료하지 못하면 그 사유와 수집한 범위를 표시한다. Listing과
참조 정보는 계속 검토할 수 있다.

**Follow functions**를 켜면 커서가 다른 함수로 이동했을 때 분석을 요청한다.
**Short runs**를 끄면 정적 분석만 수행한다. 프로그램 변경 번호가 달라지면
기존 분석 결과를 다시 사용하지 않는다. 자세한 실행 조건은 [4단계](stage-4.ko.md)에 있다.

## 분기를 결정한 단계 찾기

1. **Execution**에서 조건 분기 행을 선택한다. 분기 조건, 실제 방향, 방문 횟수와
   입력 가정을 확인한다. 같은 PC를 반복 방문해도 순번으로 구분한다.
2. **Source step**은 조건을 만든 단계가 현재 표에 있을 때 해당 행을 선택한다.
   Inspector에서는 **P**로 근거 단계에 이동한다. 실행 시작 시 주어진 값에는
   앞선 생산 단계가 없다.
3. **Go to Listing**이나 Inspector의 Enter를 눌렀을 때만 Listing을 이동한다.
   다른 실행이나 변경된 프로그램의 행은 이동 근거로 쓸 수 없다.

## 재현 검사

```sh
./scripts/sh/check-semantics.sh
./scripts/sh/verify.sh java-tests
./scripts/sh/verify.sh integration
```

[분기 자료][branches]와 [문자열·필드 자료][cases]는 실행기와 별도로 보관한다.
각 아키텍처에 분기 6건, 문자열 4건, 필드 4건을 둔다.
[비교기][scores]가 항목별로 정밀도와 재현율을 계산해
`.ci-results/analysis.json`에 기록한다. [기준][limits]은 각 지표 1.0과
거짓 양성 0건이다. 미완료 사례를 참 음성으로 계산하지 않는다.
이 수치는 고정된 합성 자료에서만 유효하다.

[함수 조회][reader]와 [근거 추적 시험][proof]에서 세부 동작을 확인할 수 있다.

[branches]: ../tests/fixtures/branch-proofs.tsv
[cases]: ../tests/fixtures/analysis-cases.tsv
[scores]: ../scripts/python/analysis.py
[limits]: ../ci/analysis.toml
[reader]: ../extension/src/main/java/ghidrarax/infrastructure/analysis/FunctionReader.java
[proof]: ../crates/rax-analysis/tests/evidence.rs
