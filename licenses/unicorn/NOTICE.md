# Unicorn x86 condition codes

Copyright (c) 2008 Fabrice Bellard

The routines in `crates/rax-core/src/domain/instruction/unicorn.rs`
adapt `compute_all_add`, `compute_all_adc`, `compute_all_sub`,
`compute_all_sbb`, `compute_all_logic`, `compute_all_inc`,
`compute_all_dec`, `compute_all_shl`, `compute_all_sar` and
`compute_all_mul` from Unicorn 2.1.4. The
[original header](https://github.com/unicorn-engine/unicorn/blob/8028ec436f2d9376525352dd38ed9ed6b9f6be10/qemu/target/i386/cc_helper_template.h)
permits version 2 of the GNU Library General Public License or any later
version. The Rust adaptation uses LGPL-2.1-or-later. Its complete notice
and modification date are in the source. [HEADER](HEADER) preserves the
original notice separately. See [COPYING.LESSER](COPYING.LESSER)
and [COPYING.LIB-2.0](COPYING.LIB-2.0).

On 2026-12-21 the project adapted the scalar masks to explicit guest
widths and replaced the parity lookup with a count of set bits. No Unicorn
native binary or generated parity table is linked. The helper is statically
linked through `rax-core` and `rax-application` into `rax-worker`. The Java
extension, the separately installed Ghidra host and the Inspector exchange
messages with the worker. They do not contain this helper.

The project user approved this configuration for local verification.
Publication remains blocked. Modification for private use and reverse
engineering to debug modifications are permitted. The local verification
bundle includes the corresponding worker sources, dependency lock, build
inputs and relinking instructions. No warranty is provided.
