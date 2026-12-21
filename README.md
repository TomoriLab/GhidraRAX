# GhidraRAX

Hex-Rays RAX (Speculative Emulation) for Ghidra

<p align="center">
  <a href="assets/ghidrarax.svg">
    <img src="assets/ghidrarax.png" width="256" height="256" alt="GhidraRAX emblem with a winged eagle and red dragon shield">
  </a>
</p>

## Stage 1b

GhidraRAX connects a Ghidra 12.2 docking panel to a local Rust worker and
an optional GPUI Inspector. A committed step has a session, run and sequence
number so repeated visits to the same address stay distinct.

This stage uses a **synthetic XOR fixture** to verify the connection. The
selection supplies an address range. The fixture does not execute those
program bytes. The [instruction contracts](docs/engine-port-matrix.csv)
describe the x86-64 and AArch64 encodings planned for guest execution.

## Verification

See the [environment and test guide](docs/stage-1b.ko.md) for the Linux
x86-64 prerequisites. Run from the repository root.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

The checks launch private X11 and Wayland displays, load a verification ZIP
in a temporary Ghidra profile and write results to `.ci-results/`. See
`quality-gate.json` for the verdict and the build and source identities.
The workflow has no publication permissions.

- [Implementation plan](docs/implementation-plan.ko.md)
- [Domain boundaries](docs/stage-1b.ko.md#모듈-경계)
- [Change history](CHANGELOG.md)
