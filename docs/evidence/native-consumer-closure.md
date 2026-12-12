# Native consumer and build closure (N0)

Source feasibility pass, 2026-12-12. The [roadmap](../roadmap.md#status) owns
active status and spending. This record is evidence for that decision.

**Decision: HOLD.** Source and build-interface closure advanced; executable
closure did not pass. The pinned native builder stopped before compilation
because Docker is absent. There is no owned XSH executable, final link map,
runtime trace, guest run, measured cost attribution or baseline from this pass.
No current capability is approved for deletion and no allocator, ABI or
compiler adaptation is promoted.

## Inputs and selected products

| Input | Exact reviewed revision | Meaning |
| --- | --- | --- |
| crabc | `59de8ac5468382bca7ea19586a579647f424b17a` | Implementation and campaign before this documentation change. |
| [XSH][xsh] | `120482655f235559b9ac030b0689c06cc7f9fa03` | Refreshed `master`; unchanged from the earlier review snapshot. |
| [Asterinas][asterinas] | `1b328a52a952e491095ba6634916c790b4ac78c2` | Refreshed `main`; includes the latest documented Forge binary128 hold. |
| [Forge][forge] | `aaf861b4359779e39baf840737882b4073bbb10c` | Released main source, also pinned by XSH's tool lock; distinct from Asterinas's experimental Forge branches. |

These are source pins, not qualification receipts. XSH and crabc both pin
`nightly-2026-11-09`. Forge's Laputa [release lock][forge-lock] and
[Buildlib producer][forge-release] use that nightly too, although its
upstream-facing README/root development toolchain describe November 13.
Bind the actual release backend to `rustc -vV` and its digest; do not infer
compatibility from the CLI version.

The first consumer is the unchanged `xsh` binary with distribution runtime
features `net,ssh,tools`, selected separately from test-only features.
Select a minimal x86-64 guest containing the existing CRT/TLS witness first,
then that same hashed static XSH artifact and named script/data inputs.
PID1 service supervision, interactive shell, additional core applets and
network services expand this image only through named executable cases.

| XSH product | Source selection | Disposition for first executable pass |
| --- | --- | --- |
| `xsh` | Rust/std interpreter and core command host; distribution selects `net,ssh,tools,allocator-mimalloc` | Required; retain normal XSH as control and use the existing system-allocator selection for owned crabc. |
| `xsht` | Separate tooling/test binary, `native-tests` and its required XSH features; uses `xsh::product_allocator` | Required test helper for selected suites, built separately; its timing is not shipped `xsh` timing. |
| Ordinary `xshi` | Disabled stub | Parked; building it proves no interactive guest capability. |
| `xshi --features laputa-asterinas` | Real interactive shell, hardcoded `mimalloc::MiMalloc` global allocator | Parked for the initial witness; single-provider promotion requires an explicit allocator-routing change if selected later. |
| `xsh-test-helper` | Integration helper with process-test subcommands | Internal dependency only for cases that use it. |

Sources: [manifests][xsh-manifest], [distribution recipe][xsh-dist],
[allocator selection][xsh-allocator-selection], [interactive manifest][xshi-manifest]
and [interactive entrypoint][xshi-main].

### Exact build shape and allocator ownership

`--release` alone is not XSH distribution equivalence. [Target policy][xsh-targets]
and `profile.dist` require source-built std (`-Z build-std=std`), fat LTO,
one codegen unit, stripping, `panic=immediate-abort`, and x86-64-v3
(`-march=x86-64-v3` for C). Preserve the content-derived build ID and audit
the existing `__isoc23_sscanf=sscanf` / `__isoc23_strtol=strtol` aliases.
Compiler-driver and direct-linker spellings differ. AArch64's corresponding
CPU selection is neoverse-n2 without SVE/SVE2; it needs its own native evidence.

The source-derived Cargo package/profile selection is:

```sh
cargo +nightly-2026-11-09 build --locked --profile dist \
  -Z build-std=std --target x86_64-unknown-linux-musl \
  -p xsh --bin xsh --no-default-features --features net,ssh,tools
```

This is an input specification, **not a complete owned build command**:
the target compiler, archiver, linker, flags, provider, source cache and
self-contained CRT policy must first be established. In a separate target
directory, add `allocator-mimalloc` for normal XSH; `allocator-bun` is the
optional donor control. No XSH patch is needed for `System`: leaving both
allocator features disabled selects `std::alloc::System` through `src/lib.rs`.

Default XSH selects mimalloc for Rust allocations. Its manifest requests no
explicit C override and `allocator_commit.c` only configures eager commit.
The actual C/SQLite provider and competing `mi_*` definitions must be resolved
from Cargo features, native build configuration, archive symbols and final
links. They are not proved by the Rust allocator choice. With the owned
system selection, prove that both Rust and C reach the admitted crabc provider.

| Comparison | Interpretation |
| --- | --- |
| musl + normal Rust mimalloc vs musl + Rust donor | Application allocator selection; verify C provider and configuration effects separately. |
| musl + `System` vs crabc + `System` | Combined runtime/provider effect: each runtime supplies a different C allocator. This does not isolate libc speed. |
| musl vs crabc with a verified identical provider/configuration/routing | Isolated runtime comparison, once that common-provider build actually exists. |
| crabc existing provider vs integrated donor | Product allocator comparison only after both C and Rust lifecycle contracts pass. |
| LLVM vs Forge on one fixed product/runtime/provider | Codegen comparison; record LTO, fallback and effective flag differences. |

Keep these axes separate from the same-executable Linux/Asterinas comparison.

## Required closure and current family dispositions

The [XSH dependency manifests][xsh-manifest], [archive crate][xsh-archive],
[codec crate][xsh-codec] and [lockfile][xsh-lock] establish these activated inputs:

- Bundled SQLite: `rusqlite 0.43.0` (`bundled,hooks`) /
  `libsqlite3-sys 0.40.0`.
- Unconditional `xsh-archive` enables `xsh-codec`'s default `full` feature:
  static `liblzma-sys 0.4.9` and `zstd-sys 2.1.0+zstd.1.5.7`.
  Gzip uses `zlib-rs` and bzip2 uses `libbz2-rs-sys`; neither establishes an
  ambient zlib/libbz2 requirement.
- [XSH's build script][xsh-build] always compiles `long_double.c` and
  `startup_stdio.c` into `libxsh_numeric.a`. The mimalloc control additionally
  links `allocator_commit.o`. BLAKE3's target-dependent C/assembly path also
  needs actual compiler/member inspection.
- Rust `std`, `libc 0.2.191` layouts and emitted compiler helpers; retain the
  owned unwind provider wherever the actual graph imports it, even if the
  application uses aborting panics.
- Both `laputa-rustix 1.1.6` and upstream `rustix 1.1.6` occur in the graph.
  Their direct Linux mechanisms are not automatically rerouted through crabc.
  The configured custom sparse registry/mirror is a build prerequisite;
  a lockfile is not an offline source cache.

Rank the retained runtime behavior as follows:

1. CRT/auxv, initialization order, TLS/errno, allocation/VM and thread lifecycle.
   The C startup constructor captures absent standard descriptors before
   Rust initialization; wrong ordering changes observable XSH behavior.
2. Processes/signals/descriptors: musl-layout `posix_spawn` and
   `posix_spawn_file_actions_addchdir_np`, fork/exec, CLOEXEC, pipes/PTYs,
   groups/sessions, child ownership and cleanup.
3. Filesystem/persistence: rooted directory/path operations, metadata,
   durability, SQLite locking/journals/rollback and codec file operations.
4. Sockets, readiness, selected resolver/database queries and entropy for
   the actual network/SSH configuration; test with controlled local peers.
5. Text/numeric/time: POSIX regex, C-locale objects, `strtold`,
   `snprintf` long-double formatting, `frexpl`/`fabsl`, calendar and user/group
   access. These are concrete XSH calls, not speculative parity work.
6. Named PID1/coreutils/administration cases: reaping and signals first;
   mount, namespace, hostname and reboot requirements follow selected scripts.

Sources for the non-obvious retained boundaries:
[numeric C][xsh-numeric], [POSIX regex][xsh-regex],
[startup descriptor constructor][xsh-startup], [spawn][xsh-spawn],
[PID1 mechanisms][xsh-unix]. Keeping the musl-shaped target matters:
changing `target_env` also changes XSH's spawn path and selects its separately
vendored regex implementation. That would change the consumer being compared.

The table covers all 26 current families in
[`compat/x86_64/parity.toml`](../../compat/x86_64/parity.toml).
`required` means selected consumer behavior; `internal` means supporting
implementation/evidence; `parked` means preserve without new parity work.
Mixed rows retain only their justified projection. This is provisional
family-level source classification, not final per-symbol or error-path closure.

| Current family or families | Disposition | Boundary |
| --- | --- | --- |
| `oracle.musl-toolchain` | Internal | Pinned differential/build control, never candidate target inputs. |
| `core.architecture` | Required | Actual x86-64 first-pass mechanisms; native AArch64 tracked separately. |
| `facade.direct`, `facade.record-owning` | Parked integration; internal shared core retained | XSH currently uses rustix/std rather than crabc-rs. Add facade use only for an observed mechanism/safety/cost benefit. |
| `libc.raw-syscall`, `libc.errno-tls` | Required | Direct syscall entry, error ABI and per-thread state. |
| `libc.headers-layouts` | Internal | Headers/layouts required by std, libc bindings and activated C/assembly builds. |
| `libc.posix-runtime`, `libc.pthread-tls` | Required projection | Actual filesystem/process/signal/thread semantics and dependencies. |
| `libc.text-math-locale-stdio` | Required projection | Numeric formatting, POSIX regex, locale/time/streams; no family-wide deletion. |
| `libc.resolver` | Required projection | Selected hostname/database/network behavior; broad expansion parked. |
| `libc.c-abi-compat` | Required/internal projection | Allocation and imported C ABI/aliases; unrelated historical compatibility parked. |
| `ldso.relative-relocation`, `ldso.dynamic-runtime`, `crt.dynamic-startup` | Parked | Dynamic products; preserve any shared relocation/TLS/lifecycle helpers used by static products. |
| `crt.static-pie`, `sysroot.static-tls` | Required | Owned startup, static PIE where selected, TLS and artifact identity. |
| `sysroot.owned-artifact` | Required static projection | Installed owned static product; shared product parked until named need. |
| `compat.abi-differential`, `compat.posix-process`, `compat.resolver-network` | Internal | Reuse relevant independent correctness/error-path tests. |
| `compat.loader-corpus` | Parked | No selected dynamic-loading consumer yet. |
| `consumer.rust-std-lto` | Internal/required projection | Existing owned Rust machinery plus real XSH; historical fixture success is not XSH acceptance. |
| `consumer.source-build` | Required XSH projection; other consumers parked | Retain useful Lua/C evidence, without expanding its corpus. |
| `capability.accounting` | Internal | Existing shared inventory; no new receipt or per-artifact validator framework. |
| `performance.release` | Required new consumer measurement; old universal ceilings parked | Runtime/provider/codegen attribution and separate build costs. |

**Removable: none established in this pass.** Future removal needs successful
selected products plus transitive imports, link retention, runtime/error-path
coverage and shared-helper inspection. Absence from a short script proves
neither unreachability nor safe deletion.

## Existing owned-link route and admission gaps

[`owned_rust_link.py`](../../unwinder/owned_rust_link.py) already selects owned
static CRT/libc/builtins and supports static PIE. The existing
[Rust consumer runner](../../compat/x86_64/consumer_rust_std_lto.py) includes
source-built static LTO/backtrace paths. Its ordinary stock-static std rows
are debug-only; its main release std rows are dynamic. Thus tooling exists,
but no prior F2 receipt establishes release-shaped static XSH.

Source-demonstrated interface gaps, **not observed XSH build failures**:

| Existing restriction | XSH input that needs an explicit decision |
| --- | --- |
| `audit_rust_archive` accepts metadata and `*.rcgu.o` members only | XSH's own native objects, SQLite, codecs and target-dependent assembly may be embedded in rlibs. |
| `parse_cargo_arguments` allows fixed native libraries and confined Rust objects/rlibs | Application C archives need explicit producer/member/path admission; no ambient `-L` escape. |
| Only `debug` and `release` profiles accepted | Real `dist` output paths/profile. |
| Other linker arguments rejected | Build ID, symbol aliases and actual Forge/LLVM driver arguments. |

The first implementation task is a bounded adapter at the existing boundary,
not a blanket relaxation. Preserve target headers/CRT/provider provenance,
C compiler invocations, archive member hashes, final map/trace, undefined
symbols, ELF type, imports, relocations and TLS/stack protections. Set
target-specific `CC`/`AR`/`CFLAGS`; XSH's build script otherwise falls back to
ambient tools. Host proc-macro/build-script runtime inputs remain distinct
from target runtime inputs.

## Asterinas guest closure

Asterinas [P17 and the native service gates][asterinas-roadmap] preserve
musl Laputa/XSH product controls and the glibc same-executable kernel
differential lane. The initial crabc image is additive. Its ordinary
BusyBox/Nix image and unrelated package corpus are outside this first closure.

| Mechanism | Source finding at the reviewed Asterinas pin | Required evidence |
| --- | --- | --- |
| Static ELF/PIE, auxv, x86 FS-base TLS, clone/clone3, TID/robust-list and futex paths | Handlers/loaders exist | Existing CRT/TLS witness, then actual std/thread lifecycle; no source-only support claim. |
| `openat2` with `BENEATH`/`NO_MAGICLINKS`/`NO_SYMLINKS` | Implemented in [open][guest-open] and [path resolution][guest-resolver] | XSH rooted file operations including error paths; its [Linux backend][xsh-root] has no ENOSYS fallback. |
| `/proc/self/fd` | XSH reopens directory descriptors through this path | Mount procfs in the filesystem-smoke guest; creating a `proc` directory alone is insufficient. |
| `close_range` and `execveat(AT_EMPTY_PATH)` | [Close][guest-close] and [exec][guest-exec] paths exist | Actual descriptor inheritance, rooted execution and process tests. |
| Landlock ABI >=6 | No handlers in [x86 dispatch][guest-dispatch]; unmatched syscalls return [ENOSYS][guest-syscall] | [XSH confinement][xsh-confinement] must refuse honestly. This is a selected-capability kernel blocker, not a libc workaround or proof that basic startup fails. P15 owns the kernel work. |
| `MADV_DONTNEED` | [madvise][guest-madvise] discards pages | Verify zero-after-discard, COW and pressure behavior. |
| `MADV_FREE`/`HUGEPAGE`/`NOHUGEPAGE`; `MAP_NORESERVE` | First three are no-op hints; [mmap][guest-mmap] recognizes the flag without a distinct reservation/accounting path | Measure guest reclaim and VM cost; Linux donor RSS gains do not qualify guest retention. |

`pidfd_open` failure has an XSH polling fallback. Classify it by the selected
path, not as an unconditional boot prerequisite. Neither rseq nor futex2 is
an implicit requirement. Audit the historical Linux 5.10 floor against actual
deployments and XSH's `linux_5_11` rustix selection before changing it.

Reuse [`owned_static_startup_tls_probe.c`](../../compat/x86_64/owned_static_startup_tls_probe.c):
it checks initial TLS/errno, alignment and `write`; on x86-64 its expected
stdout is `hi\n` with status zero. It is a first runtime witness, not PID1
supervision. A guest harness must capture its marker/status and handle init
termination; a QEMU exit alone is insufficient.

Asterinas already has deterministic Python [newc packaging][guest-initramfs]
and [QEMU/PVH machinery][guest-qemu]. Missing system `cpio` is not a blocker.
The current [runner][guest-runner] uses x86-64 Q35/TCG and exposes no `--backend qemu-kvm`
switch; that roadmap example is future work. Its [`c0-apps` profile][guest-apps]
contains pthread/glibc, pthread/musl and tmux cases, not XSH. Adding the owned
probe/artifact needs an additive candidate route without replacing locked
control inputs. TCG can establish function, never native comparative timing.
No current AArch64 guest qualification is established here.

## Forge integration evidence

The [campaign's Forge contract](../roadmap.md#forge-integration) is now in scope.
Three build boundaries must remain distinct: Forge compiling crabc, Forge
compiling XSH against crabc, and Forge compiling Asterinas's freestanding kernel.

- XSH's [codegen selector][xsh-codegen] uses Forge for supported development,
  CI, test, benchmark and tool builds when available; explicit Forge selection
  fails when missing. It excludes distribution and coverage stages.
  [Its tool lock][xsh-tools] pins the release above and exact assets.
  The current shipped distribution comparator remains LLVM.
- Asterinas already has FG-1/FG-2/FG-3. Its [current status][asterinas-roadmap]
  records a PVH boot witness with 129 guest Cargo fingerprints selecting Forge,
  using the pinned **LLVM-built** guest sysroot. The later Forge experiment
  `8a6479372c92c805ab2cf3749ee90083c9a9f128` reaches native
  `compiler_builtins` emission and rejects scalar binary128 represented as
  `v128`; no Forge-built helper archive was emitted. Reuse that lane and its
  exact OSDK guest-Cargo injection. Do not describe released Forge main as
  including those branch fixes or this kernel hold as a demonstrated Linux
  crabc failure.
- Forge's [wrapper][forge-wrapper] respects explicit linkers and
  `-C link-self-contained=no` instead of injecting its default self-contained
  musl route. Its frontend passes Cargo profiles/build-std through, but the
  crabc linker still owns native-input admission. Forge replaces Rust codegen;
  it does not make C/assembly build scripts pure Rust.
- Explicit target fallback rejection is available through
  `FORGE_NO_LLVM_FALLBACK=1`/`--no-llvm-fallback`. Host build scripts and
  proc-macros may legitimately use LLVM; record per-crate routing and logs.
  A successful `forge build` is not proof that every target unit used Forge.
  crabc also has direct rustc CRT/builtins builders; replacing a Cargo launcher
  does not change their backend. Forge's own LTO is a separate implementation
  and cannot inherit acceptance from an LLVM-bitcode audit.
- Cache identity is an integration obligation. Forge hashes many explicit
  inputs, but [documents path-based system-input limits][forge-security];
  its tracked environment does not directly include crabc's
  `CRABC_OWNED_RUST_PRODUCT`/`CRABC_OWNED_RUST_PROVIDER` selections. An imported
  linker helper or product changed behind the same selection needs demonstrated
  invalidation.
  This is a source-identified risk, **not a reproduced stale cache hit**.
  First use fresh `CARGO_TARGET_DIR` and isolated `FORGE_HOME`/`FORGE_STORE`,
  or `--no-store` (which also disables its native-cache interception).
  `--no-store` alone does not defeat Cargo's own up-to-date decision.
  `FORGE_NATIVE_CACHE=0` controls native caching, and
  `FORGE_TIMINGS_LOG` provides existing build diagnostics.

Common backend/cache/host-target fixes belong in Forge; ABI/sysroot/admission
fixes belong in crabc. Keep exact backend, compiler, product and source pins
together. No Forge source or consumer release selection changed in this pass.

## Execution, acceptance budgets and bounded replay

Observed cloud environment: Linux/x86-64 with gcc/binutils, Python and strace;
no Docker/Podman, Cargo/rustc/rustup, Forge, QEMU, perf or `/dev/kvm`.
No local installed crabc sysroot was present. The existing pinned command was
attempted, not replaced with a hosted build:

```text
$ scripts/lanes/rust-check.sh python3 -B scripts/build_x86_64_owned_sysroot.py --output /workspace/.work/x86_64/n0-cloud/static-sysroot
scripts/lanes/rust-check.sh: 21: docker: not found
ERROR: could not inspect native Rust-check image sha256:b243d937bf906259565a2e3e1b4162a6d1162a5209405995b12a62a9beccd394 (docker image inspect exited 127)
exit status: 1
```

This blocks the owned build before XSH link admission is exercised. QEMU and
kernel/initramfs inputs independently block guest execution; missing KVM alone
would not block a TCG functional witness. Missing perf is not by itself a
correctness blocker. Source work remained useful; broad qualification and
environment/toolchain reconstruction were not started.

### Selected replay and measurement rows

With pinned inputs restored, first build/run the existing CRT/TLS witness.
Then admit the exact XSH graph and retain final ELF/map/member/command evidence.
Use its existing [workloads][xsh-core-cases] and [runner][xsh-core-runner]:

```sh
# Run from the pinned XSH checkout; XSH/XSHT name audited binaries.
# N0_WORK is a fresh repository-owned scratch directory.
"$XSH" bench/consolidation/xsh/startup.xsh
"$XSH" examples/sqlite-settings.xsh -- "$N0_WORK/settings.sqlite"
"$XSHT" test tests/xsh/stdlib/sqlite.xsh
"$XSHT" test tests/xsh/stdlib/numeric.xsh
"$XSHT" test tests/xsh/stdlib/regex.xsh
"$XSHT" test tests/xsh/stdlib/process.xsh
"$XSHT" test tests/xsh/stdlib/fs.xsh
"$XSHT" test tests/xsh/stdlib/unix_process.xsh
"$XSHT" test tests/xsh/stdlib/unix_poll.xsh
"$XSHT" test --jobs 1 --timeout 30s \
  --exact-id tests/xsh/par-map-work-list.xsh::test_a_work_list_never_runs_more_items_than_its_jobs
"$XSHT" test --jobs 1 --timeout 30s \
  --exact-id tests/xsh/stdlib/net_redirects.xsh::test_net_response_reports_the_effective_url_and_redirect_count \
  --exact-id tests/xsh/stdlib/net_redirects.xsh::test_net_redirect_limit_return_hands_back_the_redirect
python3 -B -m dev.performance.core_bench \
  --xsh "$XSH" --repeats 5 \
  --case core-wc-small --case core-sort-small --case core-awk-small \
  --case core-traversal-small --case core-json-small \
  --json "$N0_WORK/core.json"
```

For spawn and pipeline, the existing [comparative runner][xsh-comparative]
has those workload selectors; `core_bench` does not. With its preexisting
pinned image and generated fixtures available, run the correctness cohort:

```sh
python3 -B bench/consolidation/run.py \
  --image xsh-comparative:consolidation \
  --xsh "$XSH" --tool xsh --workload spawn --workload pipeline \
  --fixtures .work/consolidation/comparative-fixtures \
  --output "$N0_WORK/process-parity.json" \
  --scratch "$N0_WORK/process-parity-scratch" \
  --source-commit 120482655f235559b9ac030b0689c06cc7f9fa03 \
  --source-dirty clean
```

Do not enable `--measure` before establishing the measurement environment.

The [work-list case][xsh-thread-case] asserts real worker overlap and a bounded
queue; its runtime uses `std::thread::Builder::spawn`, joins and thread-local
symbol-owner state. This is thread lifecycle/TLS-use smoke, not full TLS
isolation/destructor qualification. The two [network cases][xsh-net-cases]
use owned loopback HTTP fixtures and require Perl with `IO::Socket::INET`,
subprocesses and writable scratch. Missing Perl produces a skip, which is
missing evidence. This Linux test control does not add Perl to the minimal
guest or establish guest networking.

Startup expects `ready\n`. The fresh SQLite example expects
`1 rows updated\nfeature = enabled\n`. The runner checks exact output.
These are replay selections, not results. Five repetitions are a bounded
correctness/variance reconnaissance, not a release timing sample.
Use XSH's existing non-root test execution setup and isolated scratch, including
for permission tests. Complete selected filesystem/process/thread and controlled
network error paths; native-test-tool passes alone do not qualify the shipped
binary. Pin external helper binaries used by spawn/pipeline cases.

Reuse [XSH attribution][xsh-performance]: sampled native stacks or bounded
runtime counters, instrumented `xsht runtime-stats`, and separate syscall
diagnostics. strace counts are not libc CPU attribution; run instrumentation
outside timing samples. Use identical source/work across codegen/runtime/
allocator cohorts and label warm/cold caches and build profiles.

| Decision input | Current result | Candidate gate once baseline exists |
| --- | --- | --- |
| Exact behavior and owned static inputs | Unmeasured/unbuilt | Required; no foreign target runtime or competing CRT/provider. |
| Priority startup, JSON, spawn/pipeline and selected corpus time/CPU | No baseline or variance | Roadmap proposal: >=10% on one preselected important row, no >5% regression on priority rows, with a baseline-derived absolute noise allowance where needed. |
| Named burst/idle/pressure memory and tail latency | No baseline | Roadmap proposal: >=25% memory improvement; predeclare the workload/idle interval and reject material memory or P95/P99 regressions. |
| Runtime versus allocator versus application/kernel attribution | Unmeasured | Explain which replaced component accounts for the gain before expanding runtime investment. |
| Forge clean/warm/no-change/edit build cost | Unmeasured | Declare separate per-build budgets after baseline; test product/backend/header changes and cache correctness before sharing stores. |
| Same static executable on Asterinas | Not run | CRT/TLS then selected XSH behavior; explicit kernel capability refusals and support matrix. |

The percentages remain proposals, not ratified budgets or measured wins.
No numeric guest/build budget can honestly be selected from these absent
baselines. A maintenance/security-only benefit needs the roadmap's explicit
alternative decision.

**Remaining work estimate, conditional on the pinned environment being ready:**
roughly 0.5–1 active worker-hour to establish controls and the CRT witness,
2–4 hours for one bounded native-input/profile/Forge admission experiment,
and 1–2 hours for initial smoke/attribution and the guest witness if its pinned
boot inputs are available. These are planning ranges, not guarantees or a new
spending grant. Reconcile them against the existing two-pass/eight-hour
aggregate cap; stop if admission requires broad toolchain/runtime repair.
The cost of unresolved runtime behavior and full promotion is not estimable
before a real artifact exists. Keep Linux progress independent of guest holds.

The next result is either concrete owned artifact/behavior/cost evidence with
a separately reviewed go decision, or a retained first failure and HOLD/STOP.
No allocator adaptation, incompatible ABI, scope deletion, Forge cutover,
whole-kernel rebuild campaign or new acceptance framework follows automatically.

[xsh]: https://github.com/laputa-systems/xsh/tree/120482655f235559b9ac030b0689c06cc7f9fa03
[asterinas]: https://github.com/laputa-systems/asterinas/tree/1b328a52a952e491095ba6634916c790b4ac78c2
[forge]: https://github.com/laputa-systems/forge/tree/aaf861b4359779e39baf840737882b4073bbb10c
[xsh-manifest]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/Cargo.toml
[xsh-lock]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/Cargo.lock
[xsh-dist]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/dev/dist.xsh
[xsh-targets]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/dev/targets.xsh
[xsh-allocator-selection]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/src/lib.rs
[xshi-manifest]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/crates/xshi/Cargo.toml
[xshi-main]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/crates/xshi/src/main.rs
[xsh-archive]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/crates/xsh-archive/Cargo.toml
[xsh-codec]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/crates/xsh-codec/Cargo.toml
[xsh-build]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/build.rs
[xsh-numeric]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/src/modules/numeric/long_double.c
[xsh-regex]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/src/modules/regex/posix.rs
[xsh-startup]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/src/startup_stdio.c
[xsh-spawn]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/src/runtime/spawn.rs
[xsh-unix]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/src/modules/unix.rs
[xsh-root]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/crates/xsh-root/src/linux.rs
[xsh-confinement]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/src/runtime/confinement.rs
[asterinas-roadmap]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/docs/roadmap.md
[guest-open]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/kernel/core/src/syscall/open.rs
[guest-resolver]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/kernel/core/src/fs/vfs/path/resolver.rs
[guest-close]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/kernel/core/src/syscall/close.rs
[guest-exec]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/kernel/core/src/syscall/execve.rs
[guest-dispatch]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/kernel/core/src/syscall/arch/x86.rs
[guest-syscall]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/kernel/core/src/syscall/mod.rs
[guest-madvise]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/kernel/core/src/syscall/madvise.rs
[guest-mmap]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/kernel/core/src/syscall/mmap.rs
[guest-initramfs]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/test/qualification/qualcore/initramfs.py
[guest-qemu]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/test/qualification/qualcore/qemu.py
[guest-apps]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/test/qualification/profiles/c0-apps.json
[guest-runner]: https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/test/qualification/run.py
[xsh-codegen]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/dev/codegen.xsh
[xsh-tools]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/.github/tools.lock.json
[forge-lock]: https://github.com/laputa-systems/forge/blob/aaf861b4359779e39baf840737882b4073bbb10c/sources.lock.json
[forge-release]: https://github.com/laputa-systems/forge/blob/aaf861b4359779e39baf840737882b4073bbb10c/scripts/release/buildlib.sh
[forge-wrapper]: https://github.com/laputa-systems/forge/blob/aaf861b4359779e39baf840737882b4073bbb10c/crates/forge-tool/src/wrapper.rs
[forge-security]: https://github.com/laputa-systems/forge/blob/aaf861b4359779e39baf840737882b4073bbb10c/docs/security.md
[xsh-core-cases]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/dev/performance/core_cases.py
[xsh-core-runner]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/dev/performance/core_bench.py
[xsh-comparative]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/bench/consolidation/run.py
[xsh-thread-case]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/tests/xsh/par-map-work-list.xsh
[xsh-net-cases]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/tests/xsh/stdlib/net_redirects.xsh
[xsh-performance]: https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/dev/performance/README.md
