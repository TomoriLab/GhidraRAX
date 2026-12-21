# Rebuilding the GhidraRAX worker

The corresponding source ZIP contains the worker, its library sources,
locked Rust dependencies and original build metadata. The `original/`
directory retains the full project's manifest and lock. The top-level
manifest removes the independent GPUI application from the relink workspace.
The package versions and checksums must match the original dependency graph.

On Linux x86-64, use the Rust version in `rust-toolchain.toml` and a C linker.
Extract the source archive into a new directory and run the following commands
from `GhidraRAX-worker/` before editing the source.

```sh
sha256sum --check --quiet SHA256SUMS
cargo build --release --frozen --offline -p rax-worker
./target/release/rax-worker --build-info
```

To modify the flag library, edit
`crates/rax-core/src/domain/instruction/unicorn.rs` and repeat the build.
The sources and vendor directory are sufficient for a clean Cargo home
with the specified compiler installed. No Ghidra installation is necessary
to relink the worker.

To test the result, close the worker, use a separate test profile with the
matching extension and replace only `os/linux_x86_64/rax-worker` with the
rebuilt executable. Keep the executable bit. The worker's build information
must match `data/build-info.json`. Restore the original binary before testing
the original archive again.

The verification job flips the auxiliary flag in a temporary source copy and
checks the result of subtracting one from zero. It discards this modified
binary and leaves the installable verification ZIP unchanged. Modifying the
library and reverse engineering to debug such modifications are permitted.
The project has authorized local verification only.
