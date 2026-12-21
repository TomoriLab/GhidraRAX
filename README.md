# GhidraRAX

<p align="center">
  <a href="assets/ghidrarax.svg">
    <img src="assets/ghidrarax.png" width="192" height="192" alt="GhidraRAX emblem with a winged eagle and red dragon shield">
  </a>
</p>

GhidraRAX is a local execution and analysis extension for Ghidra 12.2.
Select a range in the Listing to step through supported x86-64 or AArch64
instructions. The dock shows changed values, unknown bits and branch evidence.
Open the GPUI Inspector to review earlier steps without moving the Listing.

**Stage 8 · 0.1.0-dev · Linux x86-64 host.** The current build is for local
verification. The [Korean usage guide](docs/usage.ko.md) covers setup,
examples, limitations and the verification reports. The
[implementation plan](docs/implementation-plan.ko.md) defines release criteria.

## Try a selection

With the extension enabled in CodeBrowser, select complete instructions
and choose **GhidraRAX → Emulate Selection**. Enter register values such
as `EAX=0 ECX=1` and choose **Apply and reset**, then **Step** or **Run**.
Use **Go to Listing** to navigate explicitly. To change a function, inspect
the diff in **Changes** and approve the fields to apply.

The [port matrix](docs/engine-port-matrix.csv) lists the ten required
instruction encodings. The worker provides a bounded instruction subset
and a separate virtual Linux process model. An unsupported operation stops
execution. The extension never runs the imported program on the host.

## Implementation stages

| Stage | Scope and checks |
| --- | --- |
| [0](docs/stage-0.ko.md) | Build, verification and release rules |
| [1a](docs/stage-1a.ko.md) · [1b](docs/stage-1b.ko.md) | Value semantics, sessions and the Swing–worker–GPUI connection |
| [2](docs/stage-2.ko.md) | Guest instruction execution and the Rust engine ports |
| [3](docs/stage-3.ko.md) | Function analysis and branch evidence |
| [4](docs/stage-4.ko.md) | CPU sessions, function calls, watches and checkpoints |
| [5](docs/stage-5.ko.md) | Review, apply and undo program edits |
| [6](docs/stage-6.ko.md) | Bounded path analysis and replay |
| [7](docs/stage-7.ko.md) | Virtual Linux processes and QEMU comparisons |
| [8](docs/stage-8.ko.md) | Local records, program comparisons and reports |

## Verify locally

Install the [prerequisites](docs/usage.ko.md) and run from the repository root.

```sh
./scripts/sh/bootstrap.sh
./scripts/sh/verify.sh
```

The checks use synthetic inputs and temporary Ghidra profiles. Inspect
`.ci-results/quality-gate.json` for module coverage, build IDs and hashes.
The verification ZIP in `extension/dist/` pairs with the worker source ZIP in
`.ci-results/sources/`. The [link review](ci/third-party.toml) covers local
testing only. See the [license guide](licenses/README.ko.md),
[relink instructions](licenses/unicorn/RELINK.md) and [changelog](CHANGELOG.md).

## Licenses

The original project code uses the [MIT license](LICENSE). The
[QEMU mask operations](licenses/qemu/NOTICE.md) retain their file-specific
[MIT terms](licenses/qemu/LICENSE). The [Unicorn flag helpers](licenses/unicorn/NOTICE.md)
are licensed under [LGPL-2.1-or-later](licenses/unicorn/COPYING.LESSER).
Only the worker links those helpers. Both ported files retain their
original notices. Each verification archive contains the corresponding
texts, source copies and [third-party notices](THIRD_PARTY_NOTICES).
GhidraRAX is an independent project.
