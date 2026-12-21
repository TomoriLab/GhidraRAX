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
- A Swing docking panel and a read-only GPUI Inspector connect to a local
  worker through bounded messages. Stage 1b uses an explicitly marked fixture.
- The extension checks include JUnit, private X11 and Wayland windows, a
  temporary Ghidra profile, rollback and lost-acknowledgement tests.
