# Changelog

## Unreleased

### Added

- The `rax-core` Rust library tracks known bits, missing inputs and
  architecturally undefined bits. It ports the AND, OR and XOR data masks
  and the identical-input rule from QEMU 11.1.4.
- Session transitions reject stale runs and out-of-order completions.
- The verification workflow checks the compiled instruction contracts,
  replays selected failing assertions on product PRs and measures line,
  function, region and branch coverage for the library.

The Ghidra extension and installation ZIP are still in development.
