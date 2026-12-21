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
- Selected ranges now execute real guest instructions. Eight x86-64
  arithmetic forms and two AArch64 EOR forms use the reviewed Rust ports.
- The worker links the two adapted Unicorn flag helpers for local testing.
  The ZIP includes license texts and pairs with offline relink sources.
- Function views show listings, decompiler output, control flow, references,
  branch evidence and isolated trials. CPU sessions support watches,
  checkpoints, integer arguments and bounded guest call models.
- Reviewed changes to names, comments and return types use one undoable
  transaction on verified Ghidra builds.
- Bounded path analysis replays alternative inputs in a separate session.
- A virtual Linux model handles a limited ELF and system call subset on
  both guest architectures. Test programs are compared with QEMU.
- Records support explicit saves, replay checks, comparisons, Markdown
  reports and YARA previews. Draft conversion preserves the input file.
- Installed-extension checks use Ghidra's class loader, CodeBrowser and
  private X11 and Wayland displays on the official and Debian hosts.

### Fixed

- Both verification archives now contain the same license tree. The QEMU
  grant and original Unicorn notice remain in the code and are checked
  separately under `licenses/`. About lists both worker adaptations.
- Include pinned Rust runtime notices, the original MPL source package,
  additional attribution files and separate coverage report licenses.

- Overlapping guest memory accesses preserve known bits and unknown reasons.
- Wide CPU traces use byte-bounded batches and paged history. Reading an
  older step preserves the Inspector cursor.
- Replay verifies execution bounds, the stopping condition and findings.
  Binary console output is checked across the entire captured stream.
- The execution table and evidence remain visible in the default bottom
  dock. Linux history navigation can reach steps outside the latest page.
