# Roadmap

## Status

**Owner direction, 2026-12-12: crabc is the native userspace runtime for XSH and
Asterinas, not a general-purpose musl replacement.** Optimize for those two
consumers on modern Linux and the Asterinas Linux ABI. Radically reduce the
surface to what they actually need; preserve correctness for everything retained.
A musl-compatible product is historical evidence, not a permanent second product.
No general-purpose allocator, drop-in binary compatibility, or libc feature
parity objective. This direction supersedes all conflicting earlier campaign,
scope, allocator, parity and performance rules. No new runtime qualification is
claimed by this roadmap change.

F2 at `61f6b56faaa6843c4baab9c5b8eb4b9915141042` passed 86 steps and seven
correctness gates on both native Linux architectures. Main ships C mimalloc;
F3 has no accepted correctness/release receipt on main. Preserve those facts,
raw failures, branches, pins, and receipts. Stop dispatching general F3 parity
and allocator promotion work; checkpoint any in-flight run rather than discard
its evidence. Do not wait for full F3 or finish the Rust mimalloc port/mallocng
promotion before beginning this campaign. Existing correctness regressions that
affect retained scope remain open. The [previous roadmap](https://github.com/joshuarli/crabc/blob/aeecc2cba227ca6f70bf7c4f8851d22b3c54ba2e/docs/roadmap.md)
is the exact handoff for old runs, not a second active queue. The retained
[plan](../plan.md) and historical validators describe F0–F3 only until migrated.

## Native product contract

- Primary products: the Rust-native mechanisms XSH actually uses, plus the
  smallest owned C ABI, headers, CRT, builtins, loader, unwinder and sysroot
  required by XSH and the selected Asterinas userspace/boot closure. Retain only
  justified static, static PIE and dynamic modes. Do not assume a kernel-space
  allocator or link libc into the Asterinas kernel; crabc targets its userspace.
- Linux x86-64 and AArch64 little-endian only, with the Asterinas architecture
  matrix driven by actual bootable targets. Use modern Linux as the development
  and differential host. Audit the current 5.10 floor; choose a modern minimum
  from deployed XSH targets and Asterinas syscall support, not a version number
  alone. Do not silently assume clone3, rseq, futex2, pidfd, vDSO, or newer
  madvise behavior on Asterinas. Probe and test necessary facilities; prefer
  simple shared mechanisms to speculative fallbacks or kernel-specific forks.
- Own the native ABI, interpreter identity, public layouts, and toolchain
  target/configuration. Rebuild consumers from source; no promise of musl or
  glibc binary compatibility or long-term ABI stability during this campaign.
  Keep standard C/POSIX semantics for retained standard interfaces, Linux UAPI
  for kernel boundaries, and explicit contracts for native extensions. Use
  pinned musl for differential regressions where comparable; glibc, LLVM libc,
  Bionic, Ouma and Eyra may inform algorithms and tests, not set the scope or
  become production dependencies. Preserve MIT/Apache-2.0 and donor notices;
  study Ouma's hardening ideas without importing LGPLv3 code.
- Non-goals: arbitrary Alpine package compatibility, full POSIX/GNU symbol
  parity, general locales/encodings, NSS/PAM, broad crypto/math/regex/catalog
  expansion, legacy architectures, general-purpose malloc, new portability
  layers, general async runtime, and unneeded dynamic loading/interop features.
  None of these is an automatic deletion list: keep a dependency-required
  mechanism even if it is not used directly by XSH. Freeze existing macOS
  crabc-rs facade expansion; retain only the parts required by XSH's actual
  macOS workflow. No macOS libc.
- No ambient system libc in owned Linux/Asterinas artifacts. Maintain hardening
  and fail-closed behavior at the retained boundary; do not confuse a Rust
  implementation with a safe C FFI contract. Reduce unsafe surface, duplicate
  machinery, code and dependencies in proportion to the consumer closure.

## Sequence

Run independent lanes concurrently; one integration owner reviews and merges
small tested changes. N0 and N1 can begin immediately; later removal and
promotion require their evidence. No broad new compatibility campaign.

| Lane | Work | Exit |
| --- | --- | --- |
| N0 — Consumer closure (P0) | Refresh/pin [XSH](https://github.com/laputa-systems/xsh) and [Asterinas](https://github.com/laputa-systems/asterinas) heads. Map XSH binaries, PID1 and coreutils workloads, Rust std/FFI and transitive C dependencies, build/link modes, Asterinas initramfs and selected userspace executables. Inspect imports, relocations, headers, runtime traces, error paths and syscalls, including optional features actually enabled. Classify each current capability as required, internal dependency, parked or removable. | One small machine-readable consumer closure plus reproducible build/run commands and named kernel gaps; consumer pins and closure diff recorded. |
| N1 — XSH allocator (P0) | Temporarily vendor the actual XSH allocator, then adapt to crabc's owned primitives. See allocator contract below. | Standalone donor tests plus native allocator lifecycle and C/Rust ABI tests pass; no libc recursion or hidden dependency. |
| N2 — Native ABI and kernel boundary (P0) | Establish distinct native interpreter/sysroot identity and a minimal shared Linux/Asterinas ABI; measure syscall and memory semantics on both, propose targeted Asterinas improvements where a missing facility is valuable. Simplify loader/CRT/TLS/thread/process paths against N0. | Rebuilt XSH starts and executes the selected corpus with no foreign runtime. Required kernel semantics pass on Linux and Asterinas; unverified facilities remain named blockers. |
| N3 — Cut scope (P0) | Prune unsupported public symbols, headers, facade APIs, dependencies, build modes, backends and tests only after dependency/ABI closure and runtime checks. Migrate the old parity/receipt dispatch to consumer-driven acceptance, keeping useful independent correctness tests and old reproducible evidence. Delete dead implementations rather than maintain a compatibility fork. | Smaller product and maintenance surface, no dangling symbols or references; removed capabilities explicitly recorded, existing relevant failures not hidden. |
| N4 — Performance and hardening (P1) | Profile actual XSH/Asterinas workload, improve allocator, startup, mappings, threads, TLS, exec, IPC, and filesystem paths. Explore CFI, hardened jump/exit metadata, W^X/RELRO, CET/PAC/BTI where toolchain and kernel support them, prioritizing real threats and measurable cost. | End-to-end improvements and relevant stress/fault tests; no unsupported mitigation claims. |
| N5 — Integration and promotion (P0) | Source-build and boot selected Asterinas userspace with crabc; run XSH system scripts and substantial workload corpus, including init/PID1 if selected. Remove temporary backend after a shared-source decision and promote only with recorded results. | Clean pinned artifacts, independent replay, explicit architecture/feature support matrix and no unresolved required safety/correctness blockers. |

## Allocator: XSH-first, Asterinas-aware

The authorized starting point is [XSH's `crates/xsh-allocator`](https://github.com/laputa-systems/xsh/tree/master/crates/xsh-allocator),
not a new general-purpose malloc or further mimalloc-port fidelity work.
It is a no_std MIT Rust extraction of Bun's bitmap allocator, with out-of-line
metadata, remote-free bitmaps, heaps, and scavenging. Its own provenance
explicitly says it is an application allocator using libc/pthread and not
qualified for interposition. Its small alloc/free microbenchmark can be slower
than mimalloc; optimize measured consumer behavior rather than assume a win.

1. Pin an exact XSH commit and vendor only the required allocator source,
   tests, LICENSE and PROVENANCE (including upstream Bun/mimalloc notices).
   Record local patches; no runtime git dependency or indefinite duplicated
   fork. Keep the donor's platform-independent algorithms initially; Linux-only
   adaptation may remove Windows/macOS pieces from the crabc copy.
2. Make a crabc-owned OS/VM and thread backend with explicit initialization,
   page-size/auxv handling, mappings, protection, purging, entropy, errno,
   locks, TLS, thread exit, fork and teardown. Use crabc-core/direct syscall
   boundaries; never call exported malloc, libc pthread allocation paths,
   dynamic TLS requiring allocation, std/alloc or logging that recurses.
   Audit the donor's first-allocation atfork-registration race and concurrent
   remote-free lifetime invariants; do not inherit assumptions silently.
3. Exercise early CRT/loader allocation before TLS, static and required dynamic
   startup, constructor/destructor reentry, pthread lifecycle, remote frees,
   multithreaded fork and child allocation, OOM, errno, zero-size/alignment,
   checked calloc overflow, realloc failure ownership, invalid/double-free
   detection and metadata isolation. Test selected C malloc-family contracts
   and Rust GlobalAlloc/Layout paths independently. C++ allocation only if
   N0 requires it. Never claim safe arbitrary raw-pointer use.
4. Benchmark the same XSH corpus and Asterinas processes against current XSH
   allocator, crabc C mimalloc and pinned musl/mallocng where runnable. Capture
   allocation sizes/lifetimes, short-lived commands, pipelines, shell
   interpreter churn, long-lived PID1, concurrent tasks, cross-thread frees,
   fork/exec, cold first allocation, syscalls, faults, VM reservations,
   committed/resident/private memory, reclaim latency and P50/P95/P99 time.
   Tune arena/slab/run sizing, reserve/commit policy, metadata, thread caches
   and scavenger scheduling to measured page/VM costs and memory pressure.
   Prefer lazy/no background thread for short-lived workloads if evidence
   supports it; preserve liveness and bounded retention. Do not tune solely
   for Bun/JS or synthetic malloc loops; do not add generic allocator features
   without a target workload.
5. Keep the shipping backend as a temporary correctness/rollback baseline
   during integration, not a permanent configurable allocator zoo. Promote
   only after both C and Rust paths meet the retained safety contracts and
   actual workload targets. Then remove obsolete backend/port qualification
   machinery that has no consumer purpose. Converge on one maintained source
   with XSH (shared crate or upstreamed common core with thin OS adapters),
   deciding ownership with evidence; do not modify XSH or Asterinas from this
   crabc-only campaign without separate authorization.

## Acceptance and measurement

Use the existing focused test and performance harnesses where useful; simplify
them rather than create another receipt framework. First establish pinned
baseline workloads and run-to-run variance. Ratchet end-to-end runtime,
startup, private memory and allocator retention, measuring instructions and
syscalls as diagnostics rather than hard universal musl ceilings. Propose
per-workload numerical budgets after baseline collection; require meaningful
wins on representative target workloads and no unexplained material regressions.
Use same hardware, kernel, build mode and workload for comparisons; report
Linux and Asterinas separately. Security/correctness is never traded for speed.

Every retained boundary needs source and runtime evidence, including error
paths; missing PMU, KVM or native architecture access blocks only the affected
claim, not source work or other tests. Prefer cloud/native Linux and use
Asterinas VM/KVM where available; an ordinary Linux test is not an Asterinas
boot test. Maintain explicit blockers; no simulated or stale receipt is a
substitute. Promotion is an owner decision on recorded evidence, not feature
counts or a green historical F2 receipt.

Resume at N0/N1: refresh consumer pins, inventory imports and kernel
requirements, and stage the allocator donor as an isolated lane. No work on
expanding musl parity, speculative portability or generic allocator coverage.
