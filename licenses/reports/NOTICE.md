# Coverage report assets

These materials apply to the HTML coverage reports only. The report
generators and their user interfaces are excluded from the Ghidra extension.

- JaCoCo 0.8.16 supplies report resources under [EPL-2.0](EPL-2.0.txt).
  Copyright (c) 2009, 2026 Mountainminds GmbH & Co. KG and Contributors.
  The [upstream source][jacoco] includes the unmodified report resources.
  The generated report includes `JaCoCo-about.html` from the pinned CLI
  with its third-party notices, including Google Code Prettify and its
  Apache-2.0 license.
- The HTML, JavaScript and CSS from llvm-cov use the terms in
  [LLVM-LICENSE.txt](LLVM-LICENSE.txt). The [LLVM source][llvm] is pinned by
  the Rust toolchain used for coverage.
- The original GhidraRAX code excerpts use the project MIT license.
  The QEMU and Unicorn excerpts retain their own headers. The coverage
  archive includes their notices and license texts.

[jacoco]: https://github.com/jacoco/jacoco/tree/v0.8.16/org.jacoco.report
[llvm]: https://github.com/rust-lang/llvm-project/blob/92e03afdfa564c44fe05fac9cc43180df9a9859d/llvm/LICENSE.TXT
