# Crabc allocator provenance

Crabc adapted [laputa-systems/xsh at 29e03d431bf5031b24408b0bde174b6e385ee957](https://github.com/laputa-systems/xsh/tree/29e03d431bf5031b24408b0bde174b6e385ee957/crates/xsh-allocator).
The import root is `crates/xsh-allocator/`. Its MIT [LICENSE](LICENSE) is
unchanged. The original XSH extraction notes follow below.

- Files retain their donor paths except for the integration tests.
  `donor/allocator.rs` and `donor/support/mod.rs` come from donor `tests/`.
  They run inside the crate so test-only heap management remains private.
  We retained allocation, alignment, arena, misuse, remote-free and
  page-reclamation tests. Scavenger, profiler, pthread registration and
  donor libc-dependent system tests are outside this selection.
- `tests/global.rs` exercises the donor's Rust adapter explicitly after
  initialization. Crabc's `abi.rs`, `tests/abi.rs` and `tests/fork.rs`
  implement and exercise the owned boundary. The single-thread raw fork
  check covers less than the donor's multithreaded fork stress test.
- Standalone package metadata selects only local crabc-core. The Linux OS
  layer replaces libc and pthread calls with core operations, host-provided
  errno, explicit AT_PAGESZ input and direct lifecycle hooks. We retained
  compiler TLS and removed implicit pthread registration, ambient settings,
  background scavenging, profiling and statistics. The affected heap,
  page, arena, sampling and sweep code drops those integrations.
  An idle sweep also returns large buffers, which the donor keeps up to
  4 MiB of for a thread that goes idle again and again.
  Ordinary arenas use lazy protection changes. Crabc moves the donor's
  aligned arena hints to 122–126 TiB on x86-64 and 252–254 TiB on AArch64
  to leave room for the compiler sanitizers. Mappings remain non-fixed.
  No process-wide allocator or unmangled malloc symbol is installed.

## XSH extraction notes

The donor is [oven-sh/bun `src/malloc` at
`3dd184c415dd4582ab634d3aee39b917ca967b08`](https://github.com/oven-sh/bun/tree/3dd184c415dd4582ab634d3aee39b917ca967b08/src/malloc),
which includes [PR #50355](https://github.com/oven-sh/bun/pull/50355).
[Bun's notice](https://github.com/oven-sh/bun/blob/3dd184c415dd4582ab634d3aee39b917ca967b08/LICENSE.md)
places Bun and the mimalloc-derived portions of `src/malloc` under MIT.
See [LICENSE](LICENSE) for the notices.

Extraction changes:

- Standalone Cargo metadata and Rust `GlobalAlloc` entry point, with no Bun
  crate dependencies. The donor's tests and allocator-specific compiler cfgs
  are retained.
- No C header, C symbol exports, malloc/operator-new interposition, or Bun-only
  fast-path, JavaScriptCore and garbage-collector shims. The remaining
  mimalloc-shaped functions are Rust-only so the donor tests can exercise
  the allocator beneath `GlobalAlloc`.
- The existing `os/` boundary owns platform calls and TLS. macOS uses
  compiler-managed thread-local storage instead of libpthread's private
  numbered TLS slot. Thread-exit cleanup remains on the donor's pthread key.
- The donor's Windows backend and Android- and FreeBSD-only code are not
  retained, in keeping with XSH's [platform policy](https://github.com/laputa-systems/xsh/blob/29e03d431bf5031b24408b0bde174b6e385ee957/docs/ARCHITECTURE.md#platform-policy).
  Linux and macOS allocation semantics and allocator metadata layout are unchanged.

This is an application allocator, not a libc implementation. It uses pthread
and other OS/libc facilities and has not been qualified for interposition.
