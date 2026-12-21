# 2단계 선택 실행과 엔진 이식

[사용 안내](usage.ko.md) · [앞 단계](stage-1b.ko.md) · [다음 단계](stage-3.ko.md)

## 선택한 바이트 실행

CodeBrowser의 Listing에서 명령 전체를 연속으로 선택한 뒤
**GhidraRAX → Emulate Selection**을 실행한다. 시작 주소와 마지막 바이트가 명령
경계에 맞아야 한다. AArch64에서는 시작 주소도 4바이트에 정렬되어야 한다.
입력을 고친 뒤 **Apply and reset**을 누르면 새 실행에서 시작한다.

예를 들어 x86-64의 `29 c8 9f`에 `EAX=0 ECX=1`을 지정한다. 첫 단계의
`SUB EAX,ECX`는 `RAX=0x00000000FFFFFFFF`와 `AF=1`을 만든다. 다음
`LAHF`에서 이 플래그가 `AH`에 반영되는지 확인한다. AArch64의
`00 00 00 4a`는 `EOR W0,W0,W0`다. 두 입력이 같은 피연산자라는 근거가 있어
기존 값이 미확정이어도 `X0=0`을 확정할 수 있다.

## 실행 경로와 근거

- 대상은 `x86:LE:64:default`와 `AARCH64:LE:64:v8A`다.
  [이식 표](engine-port-matrix.csv)의 x86-64 8개와 AArch64 2개 형식은
  `rust_port`로 처리한다. 성공 시 Rust 계산 1회, Ghidra 명령 실행 0회,
  Java 반영 1회와 실제 쓰기 목록을 비교한다.
- x86 산술은 [Unicorn의 두 함수][x86], AArch64 EOR는
  [QEMU의 논리 연산][logic]을 이식했다. 다른 지원 형식의 실행 경로는
  각 단계의 `Route`와 `Rule`에서 확인한다. 전체 명령 집합을 지원하지 않는다.
- [Ghidra 어댑터][guest]는 명령마다 디코딩한 바이트, 주소 문맥, 읽기와 쓰기를
  대조한다. `MissingInput`은 입력 부족, `UndefinedDependency`는 아키텍처상
  미정의 비트에 대한 의존을 뜻한다. 모르는 값은 0으로 채워 확정하지 않는다.
- 저장은 최대 32단계 단위다. 1 MiB 통신 한도를 지키도록 큰 상태는 더 작게
  나눈다. 한 단계의 판정 메시지가 523,264바이트를 넘으면 해당 단계를 반영하기
  전에 `Limit`으로 멈춘다. 조회 창은 최대 64단계이며 원본 기록은 유지한다.

## 이식 코드의 고지

QEMU 이식물은 [MIT 전문](../licenses/qemu/LICENSE)과
[출처](../licenses/qemu/NOTICE.md)를 제공한다. Unicorn 이식물은
[원본 고지](../licenses/unicorn/HEADER)와
[두 버전의 라이선스](../licenses/unicorn/NOTICE.md)를 제공한다.
원본 헤더는 두 Rust 소스에도 남겨 둔다. 설치 ZIP과 워커 대응 소스 ZIP의
[검사 기준](../licenses/README.ko.md)을 함께 확인한다.

## 재현 검사

```sh
./scripts/sh/check-semantics.sh
./scripts/sh/verify.sh java-tests
./scripts/sh/verify.sh integration
./scripts/sh/verify.sh package-smoke
```

[산술 시험][arithmetic]은 보조 캐리 경계를 확인하고 [호스트 시험][host]은
`Step`과 `Run`, 명령 중 취소, 부분 쓰기 복원, 겹치는 메모리와 입력 누락을
검증한다. [설치 시험][browser]은 실제 CodeBrowser에서 세 명령을 실행한 후
`CMP`의 `AF`와 Listing 주소를 확인한다. 게스트 CPU 실기 대조는 별도 과제다.

[x86]: ../crates/rax-core/src/domain/instruction/unicorn.rs
[logic]: ../crates/rax-core/src/domain/instruction/qemu.rs
[guest]: ../extension/src/main/java/ghidrarax/infrastructure/guest/PcodeGuest.java
[arithmetic]: ../crates/rax-core/tests/arithmetic.rs
[host]: ../extension/src/hostTest/java/ghidrarax/infrastructure/guest/InstructionTest.java
[browser]: ../tests/java/HostSmokeBrowser.java
