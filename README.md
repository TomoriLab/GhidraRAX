# GhidraRAX

Hex-Rays RAX (Speculative Emulation) for Ghidra

<p align="center">
  <a href="assets/ghidrarax.svg">
    <img src="assets/ghidrarax.png" width="256" height="256" alt="GhidraRAX emblem with a winged eagle and red dragon shield">
  </a>
</p>

## Stage 0 verification

This repository currently contains the verification harness, synthetic CPU
cases and offline previews. The Ghidra extension is still in development.
Stage 0 blocks publication and reports product coverage as unmeasured.

On Linux x86-64, install uv, rustup, Node.js, npm, a C toolchain, LLVM and
libxml2 utilities, then run these commands from the repository root.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

See the [verification guide](docs/stage-0.ko.md) for pinned versions,
individual checks and reports. The [implementation plan](docs/implementation-plan.ko.md)
defines the first ten [engine encodings](docs/engine-port-matrix.csv).
