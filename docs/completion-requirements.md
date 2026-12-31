# Completion requirements

## Owned Linux runtime

The final closure must use Crabc libc and its native allocator. Reject
mimalloc, including its Rust port, and musl libc even when embedded inside
an archive or loaded indirectly. Require negative controls for substituted
providers and cache reuse after a provider change. Inspect actual inputs
and loaded objects independently of the target triple. A static test pass
does not establish loader bootstrap, shared-object ownership or recovery.

Completion requires **zero compiled C or C++** in the shipped runtime and
its linked application closure on native x86-64 and AArch64 Linux. This includes
CRT, loader, libc, allocation, compiler helpers, Rust std, unwinding and objects
inside archives or merged by LTO. C ABI exports are fine. Account separately
for host tools, test oracles, assembly and retained Zig. An unclassified input
blocks acceptance.

For each profile and target, retain exact source revisions and toolchain,
build commands and features, archive members, compiler and linker input traces,
map and final executable digest. Check the executable's headers, imports,
relocations and symbol providers. Check the loaded closure for dynamic consumers.
Repeat cold and cached builds and test the **same executable**. A map alone cannot
identify source language or the contents of an LTO object. Reject unexpected
providers even if their symbols resolve. Keep a failing control for each gate.

The abort profile must work without external unwinding or a hidden backtrace
dependency. Where stack walking or unwinding is required, exercise real stack
walks, Rust recovery and destructor execution, mixed Rust/Zig frames and each
retained foreign or forced unwind path. Reject unsupported crossings explicitly.
Never satisfy live references with no-op definitions.

The [active roadmap](roadmap.md#status) owns promotion. The following criteria
describe historical campaigns.

> **2026-12-12 native campaign:** [the roadmap](roadmap.md) is the governing
> owner direction. The historical F0–F3 compatibility contracts below are
> retained for old evidence and validator migration only; they do not authorize
> new parity work, fixed allocator-port completion or release promotion.
> Retained semantics, safety and raw evidence still apply. New native
> acceptance is consumer-driven; see the roadmap.

F2, full feature completeness of the selected native x86-64 runtime with the
accepted pinned C allocator, was [accepted on 2026-12-01](roadmap.md#f2-acceptance).
This file keeps the exit criteria it was judged by. [The roadmap](roadmap.md)
sequences current work and [scope.md](scope.md) bounds the product.

The owner's 2026-11-12 direction ([D23](roadmap.md#performance-waiver-d23)) waived
every performance and memory-efficiency gate until that milestone. The owner's
2026-12-12 waiver in [the roadmap](roadmap.md) governs timing and performance
gates now. Memory safety, ownership, required cleanup, ABI, liveness and
hardening remain correctness requirements.
The owner restarted the Rust allocator port on 2026-11-27. Its requirements
below are not counted as complete and are not a prerequisite for the runtime
milestone. AArch64 convergence proceeds on
branches under [CRAB-8](rfc/CRAB-8-linux-aarch64-feature-completion.md).

## Feature-completion exit criteria

All of the following must hold on the integrated native x86-64 source:

1. **Every selected family is implemented.** Close all behavior obligations in
   the runtime table below and all non-performance families in
   `compat/x86_64/parity.toml`'s `promotion.required_families`. Respect existing
   `excluded_surface` and deliberate compatibility limits. An incomplete family
   cannot be removed, relabeled unsupported, or left deferred to obtain closure.
2. **Every selected capability is accounted for.** Reconcile native behavior
   against the existing `compat/crabc-rs/coverage.toml` and parity mappings.
   Direct Rust paths, C ABI machinery, Rust-subsumed facilities and deliberate
   unsupported behavior retain their actual classifications and evidence.
   Symbol totals and `foundation-verified`/private slices alone are insufficient.
3. **Real owned products and consumers work.** Exercise the required static,
   static-PIE and dynamic compatibility products, hardened products, installed
   headers/sysroot, loader/package cases, Rust std/build-std/LTO/unwinder and
   Lua source consumer on their actual owned inputs. Compile-only, mock,
   ambient-host-runtime or source-inventory results cannot substitute for
   selected runtime behavior.
4. **No selected functional blocker remains.** Resolve the feature queue and
   reproduced correctness, safety, ABI, hardening and consumer failures,
   including retained admission failures. Preserve raw failure evidence and
   upstream workloads. A blocked required case keeps this milestone open;
   unrelated lanes continue while its owner works on it.
5. **The integrated tree passes current-source correctness.** Run
   `./scripts/dev-x86_64.sh qualification-candidate --work DIR --profile correctness`
   from a clean commit in the pinned native environment. All seven correctness
   gates must pass in one complete run with `fresh: true`, alongside the
   applicable hardening and focused regressions. A worker's old receipt or a
   resumed development run alone cannot certify the final integrated product.
6. **Record the feature milestone separately from release.** The coordinator
   records the exact tested candidate commit, product source digest, correctness
   evidence, hold reconciliation and zero remaining selected feature blockers
   in the [roadmap](roadmap.md#f2-acceptance). Unresolved observations such as CRAB-6 remain visible and are
   not described as fixed by a green rerun. A subsequent status-only commit
   refers to the tested SHA; it does not claim fresh proof for its own SHA or
   trigger a new full run merely to report acceptance. `performance.release`
   stays deferred and unpassed; missing counters or memory metrics do not invalidate feature
   completion. Public support, backend promotion and full release qualification
   remain distinct later decisions.

Once these conditions hold, report F2 acceptance and stop this feature campaign.
Performance/memory optimization is a separate follow-up using the existing cost
harness; do not start it automatically, or make collecting a baseline or meeting
a cost budget an earlier hidden prerequisite. Until acceptance, follow the
bounded F2 closeout ([record](roadmap.md#f2-acceptance)) instead of opening new inventories
or repeatedly rebuilding candidates to discover whether a local repair works.

## Runtime

Feature implementation and current-source qualification are distinct claims.
A C ABI pass does not prove the Rust-native path, or the reverse.

| Area | Requirement |
| --- | --- |
| Headers and layouts | Complete installed header paths, the selected strict, POSIX, XOpen, GNU, BSD and large-file profiles, declarations of every kind, C and selected C++ linkage, LP64 and x87 layouts, transitive includes, and installed-tree isolation. No missing selected declaration or unclassified callable owner. |
| POSIX runtime | Coherent filesystem, directory and traversal, descriptor, environment, process-control, signal and kernel-administration behavior, including aliases, errno and TLS, shared state, selected cancellation, errors, and ownership, through the owned C entries and the Rust-native paths. |
| pthread, C11 and TLS | Lifecycle, attributes, join and detach, synchronization, once, TSD, cleanup, cancellation, signals, timers, atfork and fork, and exit. Main, loader, worker, static TLS, dynamic TLS, DTV and `__tls_get_addr` use one ownership model. |
| Text, math, locale, stdio | Selected iconv, wide and multibyte, regex, word expansion, calendar, and complete stream behavior. One stream engine owns locking, buffering, orientation, every stream kind, positioning, errors, and exit flushing. Preserve restricted locales, x87, MXCSR and fenv, the long-double ABI, rounding, signed zero, NaNs, and exceptions. |
| Resolver | Conventional files and bounded netdb behavior end to end: A, AAAA and CNAME, search, UDP and TCP fallback, timeout, retry and failover, reply validation, errors, cancellation, and result lifetime, proven through owned C products on controlled networks. |
| C compatibility | Allocation, legacy compatibility, process globals, and final provider closure: names, aliases, bindings, visibility, sizes, and static and shared ownership, by ordinary archive extraction or an explicit structural boundary, never a hidden unresolved provider. |
| Loader | General admitted dependency graphs: self-relocation and entry, search, RPATH and RUNPATH, mapping, protection and RELRO, supported RELA and RELR relocations, symbol scope, RuntimeV1, initial and runtime TLS, DTV growth, constructors and finalizers, and selected `dl*` introspection, including concurrency, reentrancy, fork, retained handles, malformed input, and failed-load rollback. |
| CRT, builtins, sysroot | Compatibility products retain owned static, static-PIE, dynamic PIE and dynamic non-PIE entry. Hardened products require dynamic PIE or static PIE and reject non-PIE selection. Both require libc handoff, lifecycle arrays, finalization, compiler helpers, and a deterministic link interface. The sysroot owns headers, CRT objects, `libc.a`, shared libc, the interpreter, builtins, allocator selection and link specifications; a pinned host compiler is permitted, ambient target inputs are not. |
| Runtime hardening | The native x86-64 [hardened profile](../COMPATIBILITY-PROFILE.md#runtime-hardening-profiles) is enforced across kernel/direct loader entry, initial dependencies/preloads, runtime `dlopen`, and applicable owned static-PIE startup. PIE admission, non-executable stacks, page-level W^X, bounded relocation writes, effective RELRO, eager binding, search restrictions and secure startup have positive, negative and failure-path evidence. Product selection cannot silently downgrade. |
| Consumers | Rust std, dependency-bearing std, build-std, LTO, and the Lua source build through the real `_Unwind_*` ABI, ordinary archive extraction, and shared symbol resolution. Dummy unwind symbols, hidden providers, or C recovery are not implementations. |
| Rust facade | Every selected baseline family and exact semantic mapping, with direct native API, error, ownership, and dependency ownership; completion of the C ABI does not establish native-path completion. |

### Hardening evidence

Hardening is part of native correctness and public-promotion acceptance, not
post-promotion tuning or a prerequisite that waits on the Rust allocator.
Use the existing loader, CRT, sysroot and pthread matrices and qualification
chain, with product identities distinguishing compatibility and hardened runs.
Historical receipts cannot prove a newly selected contract.

- Execute admitted PIE/DSO/static-PIE controls, and verify policy rejections
  before constructor sentinels or application entry. Keep non-PIE and lazy
  binding compatibility controls; do not relabel their failures as security.
- Prove actual protections with isolated child-process write/execute faults
  and mapping observations, including static-PIE and post-`dlopen` RELRO.
  ELF tags and compiler/linker flags alone do not establish protection.
- Exercise malformed/duplicate/overflowing headers and relocation ranges,
  conflicting page permissions, missing required metadata, and unresolved
  imports. A policy rejection and a malformed-input safety defect are distinct.
- Inject mapping/protection/relocation/publication failures and verify that
  rejected loads preserve the old graph, handles, TLS state and page
  permissions, release newly owned resources, and run no rejected constructors.
  Inability to restore safe protections is a fatal path, never partial success.
- Verify guard, TLS, secure-state and protection ordering before callbacks
  for each entry path and new threads, plus environment/command-line attempts
  to weaken the selected profile. Require Linux 5.10-compatible core behavior.

## Native allocator obligations

These obligations govern the reopened `crabc-mimalloc/` port and its
`compat/allocator/` harness under the [roadmap](roadmap.md#allocator-xsh-first-asterinas-aware).
Promotion still needs its own evidence. The selected C backend's crabc glue must
still satisfy the runtime's allocation, lifecycle, fork and memory-safety
contracts and may be fixed in the relevant runtime lane.

`crabc-mimalloc` is a `#![no_std]` engine with no production `alloc`, C or C++
implementation, bindgen, native build script, dependency on crabc-libc, or
hidden C fallback. Libc owns errno and C ABI policy and depends on the engine,
never the reverse. Port complete source transitions, not test-shaped routes.
Inapplicability needs a source-backed reason, not unavailable hardware.

1. **Persistent source owners.** Each allocating thread keeps its TLD and
   Theap across operations; the initial thread keeps source-required static
   storage. Local small, direct-cache and generic queue operations stay
   owner-local, and independent owners progress independently.
2. **Pointer-centered dispatch.** `free`, usable-size and realloc derive the
   page from the pointer and PageMap, recover the canonical aligned block,
   and choose local, live-remote or abandoned behavior from page and process
   state, not caller identity or a client registry. Realloc follows
   `mi_theap_realloc_zero_ex` and preserves the old allocation on failure.
3. **Page-local remote publication.** Translate the pinned remote-free atomic
   protocol without borrowing the owner's TLD or engine. PageMap and metadata
   stay valid through every legal live client and unfinished publication.
   Ordinary lookup takes no structural PageMap mutation lease.
4. **One owner-exit traversal.** `_mi_theap_collect_abandon` performs deferred
   free, retired-page collection, queue traversal, per-page collection,
   release or abandonment, cache repair, and Heap, Theap and TLD detachment
   through one generic coordinator, not caller-selected geometry routes.
5. **Callbacks without invalid borrows.** Deferred, VM, output and
   initialization callbacks run outside owner, engine, TLD and Theap reference
   projections, and attachment identity is revalidated before exclusive
   collection resumes.
6. **Abandonment outlives threads, not TLS.** Surviving pages belong to source
   page and process abandonment structures. Any surviving thread can free,
   reallocate or reclaim as source permits. A failed reclaim preserves
   ownership and retains exactly one identifiable terminal owner.
7. **No production scaffolding.** No per-allocation side ledger, live-TLS-owner
   or post-exit registry, historical-thread scan, per-call park and resume,
   global ordinary-operation scheduler, or fixture-geometry route. A
   constant-size page-local lifetime aid needs a documented source invariant
   and model evidence.

Also required:

- **Bootstrap.** Initialization is idempotent, race-safe, reentrant and
  allocation-free until primitives are ready, from raw startup auxv,
  page-size, `AT_RANDOM` and environment facts, with no public libc call.
- **Memory.** Target-probed page and address geometry; complete raw Linux
  reservation, commit, purge, protection, remap, entropy, advice and NUMA
  behavior, with fault injection at that primitive boundary.
- **Fork.** Allocation-free hooks that preserve the parent, repair inherited
  locks, vanished-thread ownership and child TLS, and permit all standard
  allocation in the child. A bridge that disables child allocation is not
  completion.
- **Integration.** Libc owns malloc-family policy (interposition, errno,
  zero-size, alignment, overflow, `realloc(p, 0)`, usable size). A Rust
  pointer never crosses into the C backend as recovery. Worker attachment
  establishes its owner before user code; cleanup and TSD destructors precede
  owner teardown, which precedes TLS unmapping. Logical process-done runs
  from libc's own `.fini_array`. The dynamic RuntimeV1 handshake transfers
  runtime and TLS coordinates, not allocator pointers
  ([design/x86-dynamic-native-allocator.md](design/x86-dynamic-native-allocator.md)).
- **Safety.** `#![deny(unsafe_op_in_unsafe_fn)]`, strict provenance, short
  validated raw projections, no long-lived reference that contradicts remote
  access. A legal free cannot return unavailable, and allocation cannot
  report OOM because a scheduler token is busy.
- **Memory metrics (deferred).** No memory-efficiency comparison is an active
  feature gate. Preserve raw reference/candidate evidence; any later allocator
  qualification must distinguish mandatory live payload and kernel charge
  granularity from implementation overhead under the then-active cost policy.

### AArch64 restart scope (2026-11-27)

The restart's scope reassessment concluded:

- Every obligation above applies to Linux/AArch64 as it does to x86-64. The
  AArch64 engine converges onto the x86-64 source routes, as
  [CRAB-8](rfc/CRAB-8-linux-aarch64-feature-completion.md) did for libc. One
  engine tree serves both architectures. A small architecture layer owns only
  what really differs: the thread-pointer and TLS access, probed page size
  (4 KiB is never assumed), and atomics or instructions with no shared
  spelling. Older AArch64-only routes are deleted once the converged route
  passes their tests.
- Convergence must leave the x86-64 build unchanged: x86-visible code keeps
  its tokens, and a `x86_64-unknown-linux-musl` check passes.
- The `compat/allocator/` runners and milestone manifests take the
  architecture as a parameter and run natively in the arm64 VM. They produce
  AArch64 evidence alongside the x86-64 evidence and never relabel it.
- Cost gates (R1–R4, the M5 throughput bound and the engine matrix) and
  default promotion stay deferred to the x86 phase. AArch64 correctness
  evidence may be produced now.

Source feature groups, each of which must be implemented and verified for
Linux/x86-64 and Linux/AArch64: source foundations, memory substrate, local engine, allocation
API, concurrency and lifecycle, owned Heap, Theap, arena and subprocess APIs,
configuration and options, and runtime composition. The applicable
inventories are the milestone manifests under `compat/allocator/`.
