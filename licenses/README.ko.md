# GhidraRAX 라이선스와 출처

프로젝트 자체 코드에는 [루트 MIT 라이선스](../LICENSE)를 적용한다.
이식한 파일은 원본의 저작권 표시와 조건을 유지한다. 이식 코드의 첫 주석과
이 디렉터리의 고지를 모두 보존한다. 각 파일의 범위는 [출처 목록][ports]과
[제3자 고지][notices]에서 확인한다.

## 직접 이식한 코드

| 원본 | Rust 소스 | 고지와 전문 |
| --- | --- | --- |
| [QEMU 11.1.4][qemu] | [qemu.rs][qemu-port] | [변경 내역](qemu/NOTICE.md) · [MIT](qemu/LICENSE) |
| [Unicorn 2.1.4][uc] | [unicorn.rs][uc-port] | [변경 내역](unicorn/NOTICE.md) · [원본 고지](unicorn/HEADER) |

QEMU의 `tcg/optimize.c` 중 비트 마스크와 동일 피연산자 판정 부분을 사용한다.
해당 파일의 MIT 조건은 [QEMU의 다른 파일][qemu-license]에 일반화할 수 없다.
참조 시험용 QEMU 실행 파일을 제품에 동봉하지 않는다.

Unicorn의 x86 플래그 함수 두 개는 원본 고지의 [버전 2 또는 이후][lib2] 선택에
따라 [LGPL-2.1-or-later][lesser]를 적용한다. 이 코드는 `rax-worker`에만
정적으로 연결된다. [재링크 방법][relink]과 대응 소스는 워커의 빌드 ID와
함께 확인한다. JAR와 Inspector는 각자 워커에 메시지를 보낸다.

## 설치 ZIP과 대응 소스 ZIP

양쪽 ZIP의 최상위 디렉터리 안에 `THIRD_PARTY_NOTICES`와 같은 구조의
`licenses/`를 둔다. 생성한 ZIP에는 QEMU와 Unicorn의 수정 소스 사본도
각각 `licenses/qemu/qemu.rs`와 `licenses/unicorn/unicorn.rs`로 넣는다.
수정은 항상 `crates/rax-core/src/domain/instruction/`의 파일에서 한다.

- Rust 표준 라이브러리는 [저작권 안내](rust/COPYRIGHT)와 [MIT](rust/LICENSE-MIT),
  [Apache-2.0](rust/LICENSE-APACHE) 전문을 제공한다. 빌드한 컴파일러에 해당하는
  `licenses/rust/COPYRIGHT-library.html`을 추가한다.
- Linux x86-64에 대해 두 실행 파일의 일반·빌드 의존성을 추적한다.
  `licenses/cargo.txt`는 각 패키지의 이름, 버전, 원본 URL, 해시와 고지 본문을
  묶은 생성 파일이다. 이 목록에는 빌드 전용과 일부 예제·테스트의 고지도 포함된다.
  전이 의존성 목록만으로 실제 바이너리에 포함된 코드 범위를 확정하지 않는다.
- [보완 목록][supplements]은 독립된 고지 파일이 없는 패키지를 관리한다.
  15개는 패키지가 기록한 커밋의 원본을 사용한다.
  [seahash][sea]와 [pathfinder_geometry][geometry]의 고지는 동일 버전의 Debian
  패키지에서 보완했다. 후자의 Rust 파일별 고지도 유지한다. 두 보완 자료의
  저작권 표시는 Debian이 정리한 것이며 원저자의 새 승인으로 보지 않는다.
- Inspector의 전이 의존성 `option-ext 0.2.0`은 [MPL-2.0][mpl]이다.
  [원본 소스][mpl-source]를 변경 없이 `licenses/mpl/option-ext-0.2.0.crate`에
  넣는다. [FreeType 라이선스][ft]와 별도 드라이버 고지도 확인한다.
- 로고의 용과 윤곽선 글자에 관한 [디자인 출처][art], 팔레트의
  [uchū 고지][palette]와 [Unlicense](uchu/UNLICENSE)를 포함한다.
  프로젝트는 Ghidra 또는 정부 기관의 공식 확장이 아니다.

## 빌드와 검사 자료

[Gradle Wrapper][gradle]의 스크립트와 JAR는 저장소에 있다. [Apache 전문][gl]은
JAR 안의 `META-INF/LICENSE`와 같으며 배포본의 [NOTICE][gn]도 보존한다.
두 제품 ZIP에는 Wrapper를 넣지 않는다.

JaCoCo와 LLVM의 HTML 자원은 [커버리지 보고서용 고지][reports]로 분리한다.
Python과 Node 개발 도구, 별도 설치한 Ghidra, QEMU, Unicorn과 Capstone의
참조 실행기는 제품 ZIP의 구성 요소에서 제외한다. 시험 도구 전체를 새로
재배포할 때는 해당 구성의 조건을 다시 확인한다.

## 검증

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/check-licenses.sh
./scripts/sh/verify.sh
```

[고지 검사기][check]는 고정한 원본과 Rust 코드, 독립 고지를 비교한다.
패키지를 만들 때 양쪽 ZIP에서 누락·중복·변조된 항목을 거부한다.
워커 소스는 오프라인에서 다시 빌드하고 플래그 계산을 바꾼 대조군으로 교체
가능성을 검증한다. 이 시험은 공개 배포에 필요한 법률 검토를 대신하지 않는다.

[ports]: ../ci/third-party.toml
[notices]: ../THIRD_PARTY_NOTICES
[qemu]: https://github.com/qemu/qemu/blob/d82d183997549b1c62836a19621dad1cb48fbaf5/tcg/optimize.c
[qemu-port]: ../crates/rax-core/src/domain/instruction/qemu.rs
[qemu-license]: https://www.qemu.org/docs/master/about/license.html
[uc]: https://github.com/unicorn-engine/unicorn/blob/8028ec436f2d9376525352dd38ed9ed6b9f6be10/qemu/target/i386/cc_helper_template.h
[uc-port]: ../crates/rax-core/src/domain/instruction/unicorn.rs
[lib2]: unicorn/COPYING.LIB-2.0
[lesser]: unicorn/COPYING.LESSER
[relink]: unicorn/RELINK.md
[supplements]: ../ci/cargo-notices.toml
[sea]: cargo/seahash-debian-copyright.txt
[geometry]: cargo/pathfinder_geometry-debian-copyright.txt
[mpl]: mpl/option-ext-0.2.0.LICENSE
[mpl-source]: https://static.crates.io/crates/option-ext/option-ext-0.2.0.crate
[ft]: freetype/FTL.TXT
[art]: artwork/NOTICE.md
[palette]: uchu/NOTICE.md
[gradle]: gradle/NOTICE.md
[gl]: gradle/LICENSE
[gn]: gradle/NOTICE
[reports]: reports/NOTICE.md
[check]: ../scripts/python/licenses.py
