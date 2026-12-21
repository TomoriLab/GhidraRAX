# QEMU TCG mask operations

Copyright (c) 2010 Samsung Electronics.
Contributed by Kirill Batuzov <batuzovk@ispras.ru>.

The [original file][upstream] in QEMU 11.1.4 carries the MIT terms reproduced
in [LICENSE](LICENSE). The full original header is also retained in
`crates/rax-core/src/domain/instruction/qemu.rs`. This notice covers the
selected parts of `tcg/optimize.c` at commit
`d82d183997549b1c62836a19621dad1cb48fbaf5`.

On 2026-12-21 the project adapted the data masks in `fold_and`, `fold_or`
and `fold_xor` to guest-width Rust values. The `fold_xx_to_i` shortcut and
the `args_are_copies` and `ts_are_copies` checks are restricted to reading
the same storage, range and version. No TCG code generator, C headers or
generated tables are included.

The reviewed ranges, hashes and test paths are listed in `ci/third-party.toml`.
The separate QEMU user-mode executable is used only for tests and is never
packaged. Other files in QEMU may have [different terms][scope].

[upstream]: https://github.com/qemu/qemu/blob/d82d183997549b1c62836a19621dad1cb48fbaf5/tcg/optimize.c
[scope]: https://www.qemu.org/docs/master/about/license.html
