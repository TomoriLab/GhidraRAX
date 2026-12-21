# GhidraRAX

Hex-Rays RAX (Speculative Emulation) for Ghidra

<p align="center">
  <a href="assets/ghidrarax.svg">
    <img src="assets/ghidrarax.png" width="256" height="256" alt="GhidraRAX emblem with a winged eagle and red dragon shield">
  </a>
</p>

## Stage 1a

[`rax-core`](crates/rax-core/src/lib.rs) is a Rust library for reasoning about
partially known values and execution state. It ports QEMU's AND, OR and XOR
mask rules. Two reads of the same register version can cancel in an XOR.
Equal masks on different registers do not establish that identity.

The [instruction contracts](docs/engine-port-matrix.csv) cover eight x86-64
and two AArch64 encodings. Guest execution and an installable Ghidra extension
are planned for later stages. Publication remains blocked.

## Verification

On Linux x86-64, install uv, rustup, Node.js, npm, a C toolchain, LLVM and
libxml2 utilities, then run these commands from the repository root.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

For a focused run, use `./scripts/sh/verify.sh rust-tests` or
`./scripts/sh/verify.sh coverage`. Open `.ci-results/coverage/html/index.html`
for the per-file report.

See the [verification guide](docs/stage-1a.ko.md) for test inputs, failure
replay and required checks. The [implementation plan](docs/implementation-plan.ko.md)
and [changelog](CHANGELOG.md) track the remaining work and implemented changes.
