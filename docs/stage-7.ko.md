# 7단계 가상 Linux 프로세스

[사용 안내](usage.ko.md) · [앞 단계](stage-6.ko.md) · [다음 단계](stage-8.ko.md)

## 실행

**GhidraRAX → Emulate Linux Process**에서 현재 프로그램의 원본
`FileBytes` 목록과 인덱스를 확인한다. **Linux → Files**에 한 줄씩
`인덱스 게스트경로`를 적는다. 첫 파일이 실행 이미지다. 예를 들어
`0 /app`은 인덱스 0을 게스트 안의 `/app`에 연결한다. 호스트 파일을 열지 않는다.

**argv**에는 실행 경로 다음의 인자를 한 줄에 하나씩 넣는다. **envp**에는
`LANG=C`처럼 환경 변수를 한 줄씩 넣는다. **stdin**과 **Seed**를 정한 뒤
**Load ELF**를 누른다. **Step**, **Run**, **Pause**로 제어하고 **Go to call**로
호출 위치를 확인한다. 주소의 바이트와 프로그램 변경 번호가 맞아야 이동한다.

## 지원 범위

- [ELF 로더][elf]는 두 게스트의 리틀 엔디언 ELF64, 적재 구간과 권한, 진입점,
  초기 스택과 모듈을 확인한다. 인터프리터와 의존 파일은 명시한 게스트 트리에서만
  찾는다. 재배치가 필요한 일반 동적 링크 프로그램의 실행은 보장하지 않는다.
- [명령 처리][cpu]는 x86-64의 일부 MOV, NOP, SYSCALL과 AArch64의
  MOVZ·MOVK, NOP, SVC 등으로 한정한다. CPU 구간 실행과 명령 표가 다르다.
- [가상 서비스][linux]는 파일 기술자와 표준 입출력, 메모리 매핑, 종료,
  제한된 스레드 생성과 시그널 처리를 구현한다. 호스트 커널로 게스트 요청을
  전달하지 않는다. 미지원 호출에서 멈추면 호출 주소와 번호를 남긴다.
- 프로세스는 4개까지 열 수 있다. 게스트 메모리는 기본 128 MiB다.
  한 번에 최대 1만 단계를 요청하고 256단계마다 중단 여부를 확인한다.
  표준 출력과 오류는 각각 끝부분 최대 64 KiB와 전체 바이트 수를 표시한다.

## 재현 검사

```sh
./scripts/sh/check-semantics.sh
./scripts/sh/verify.sh integration
./scripts/sh/verify.sh package-smoke
```

[참조 시험][reference]은 저장소의 [합성 ELF][fixtures]만 사용한다.
두 아키텍처의 기본 출력, 입력 반향과 잘못된 파일 기술자 사례를 각 3회 실행해
QEMU 11.1.4와 대조한다. 결과는 `.ci-results/process-reference.json`에 남는다.
QEMU는 격리된 시험에서만 사용한다. 제품의 Linux 워커는 가상 자원을 직접 관리한다.

[elf]: ../crates/rax-core/src/domain/process/elf.rs
[cpu]: ../crates/rax-core/src/domain/process/cpu.rs
[linux]: ../crates/rax-core/src/domain/process/linux.rs
[reference]: ../scripts/python/linux_reference.py
[fixtures]: ../tests/fixtures/process/aarch64-hello.hex
