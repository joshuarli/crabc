# Native consumer and build closure (N0)

Source feasibility pass and executable replay, 2026-12-12. The
[roadmap](../roadmap.md#status) owns active status and spending. This record is
evidence for that decision.

**Result: the Linux static proof passed, and the Forge candidate passed after
FRG-1.** An unchanged, release-shaped XSH links against the existing owned
static product through one bounded linker-admission change. That XSH matches an
LLVM+musl control on every selected row, and the same hashed executable runs its
smoke rows on an Asterinas guest. The pinned Forge release could not build the
`-Z build-std` product. Once FRG-1 was fixed, Forge built it with no LLVM
fallback, and the result matched on the same rows. A
bounded [measurement pass](#measurement-pass) then found one attributed runtime
gain (traversal) and one attributed regression (startup, in the CRT). It found
allocator-configuration effects on CPU and peak RSS, and no gain on a priority
row. See [executable replay](#executable-replay-2026-12-12). No
current capability is approved for deletion and no allocator, ABI or compiler
adaptation is promoted.

## Inputs and selected products

| Input | Exact reviewed revision | Meaning |
| --- | --- | --- |
| crabc | `59de8ac5468382bca7ea19586a579647f424b17a` | Implementation and campaign before this documentation change. |
| [XSH][xsh] | `120482655f235559b9ac030b0689c06cc7f9fa03` | Refreshed `master`; unchanged from the earlier review snapshot. The replay used [`5cfbcda1b38030662a7b9135a9b4e225c169f90a`][xsh-replay]; its manifests, lockfile, `build.rs`, allocator selection, target/dist recipes, `.cargo` and toolchain are identical to this pin. |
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

Source-demonstrated interface gaps. The replay observed each one in rustc's
actual final link and closed it with the bounded admission described under
[executable replay](#owned-link-admission):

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

The first attempt ran in a cloud environment that could not execute it; the
[replay](#executable-replay-2026-12-12) ran on a native x86-64 host. Observed
cloud environment: Linux/x86-64 with gcc/binutils, Python and strace;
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
"$XSH" examples/sqlite-settings.xsh --database "$N0_WORK/settings.sqlite"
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
| Exact behavior and owned static inputs | Passed on the selected rows; [replay](#executable-replay-2026-12-12) | Required; no foreign target runtime or competing CRT/provider. |
| Priority startup, JSON, spawn/pipeline and selected corpus time/CPU | [Measured](#measurement-pass): startup 1.19× owned/control, 0.96× after the CRT relocation fix; JSON, spawn and pipeline no measurable difference; traversal 0.84× and sort 0.89× | Roadmap proposal: >=10% on one preselected important row, no >5% regression on priority rows, with a baseline-derived absolute noise allowance where needed. |
| Named burst/idle/pressure memory and tail latency | Burst/idle: no measurable difference (177.7 vs 183.8 MB median, overlapping ranges); peak RSS 14–31% higher owned on JSON, traversal, awk and sort; tail latency not measured | Roadmap proposal: >=25% memory improvement; predeclare the workload/idle interval and reject material memory or P95/P99 regressions. |
| Runtime versus allocator versus application/kernel attribution | Sampled and counted: CRT relocation check (startup), crabc string routines (traversal), allocator configuration (page faults and RSS), spawn disposition queries (syscalls only) | Explain which replaced component accounts for the gain before expanding runtime investment. |
| Forge clean/warm/no-change/edit build cost | Waived by the owner, 2026-12-12. Forge builds the product after FRG-1; the store is reproducible and relinks through the owned linker, but store and `--no-store` output differ (FRG-2) | Declare separate per-build budgets after baseline; test product/backend/header changes and cache correctness before sharing stores. |
| Same static executable on Asterinas | Witness, startup and SQLite pass on an Asterinas `main` kernel and a lane-built kernel | CRT/TLS then selected XSH behavior; explicit kernel capability refusals and support matrix. |

The percentages remain proposals, not ratified budgets.
No numeric guest/build budget can honestly be selected from these absent
baselines. A maintenance/security-only benefit needs the roadmap's explicit
alternative decision.

**Spend:** the replay took about 1.2 active worker-hours in one pass. The
FRG-1 fix and the Forge rerun took about 0.8 more, the LTO and
cache-identity checks about 0.5, and the measurement pass about 0.8, inside
the two-pass/eight-hour cap. Admission did not need broad toolchain or runtime
repair.

The next result is either concrete owned artifact/behavior/cost evidence with
a separately reviewed go decision, or a retained first failure and HOLD/STOP.
No allocator adaptation, incompatible ABI, scope deletion, Forge cutover,
whole-kernel rebuild campaign or new acceptance framework follows automatically.

## Executable replay (2026-12-12)

The replay ran on a native x86-64 Alpine host (Linux 7.2.9, 32 CPUs, KVM)
inside the pinned core image
`sha256:b243d937bf906259565a2e3e1b4162a6d1162a5209405995b12a62a9beccd394`,
from crabc `1983f920e761eaf23313ef74ff537f95c113dcfc` plus the admission
change below, committed as `7b951e065`. A forced relink with that commit
reproduced the owned executable bit for bit. The host was heavily shared (load average about 45), and the
owner waived timing and performance gates, so no duration below is a
measurement.

### Owned inputs and the CRT/TLS witness

`./scripts/dev-x86_64.sh owned-posix-static-products WORK` built the
primary, reproduction and extracted static products. They use the default
`accepted-c` allocator backend; the primary manifest sha256 is
`4c710f749b390477f7bed55d466137939623611899aae42791f7c9d20425776f` and its
`libc.a` is `056c94e7…`. `python3 -B unwinder/build.py --output DIR` built
the unwind provider (`48c22269…`). In a fresh checkout, run
`scripts/lanes/rust-check.sh cargo fetch --locked` first; without it the
product build fails resolving `base64ct` offline.

`bin/crabc-cc` built
[`owned_static_startup_tls_probe.c`](../../compat/x86_64/owned_static_startup_tls_probe.c)
as both ET_EXEC and static PIE; both print `hi` and exit 0.

### Build recipe

The XSH graph is built from a checkout of the replay pin inside the work root,
with `CARGO_HOME` there. `cargo fetch --locked` and
`cargo fetch --locked -Zbuild-std=std --target x86_64-unknown-linux-musl`
populate it. Every build then runs:

```sh
cargo build --locked --offline --profile dist -Z build-std=std \
  --target x86_64-unknown-linux-musl -p xsh --bin xsh \
  --no-default-features --features FEATURES
```

These variables are common to the owned and control builds:

| Variable | Value |
| --- | --- |
| `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS` | XSH's [target flags][xsh-targets]: `-Zlocation-detail=none -Zunstable-options -Cpanic=immediate-abort -C target-cpu=x86-64-v3 -C target-feature=+crt-static` and the two `__isoc23` `--defsym` aliases plus `--build-id=sha1` |
| `CFLAGS_x86_64_unknown_linux_musl` | `-march=x86-64-v3` |
| `CARGO_UNSTABLE_TARGET_APPLIES_TO_HOST`, `CARGO_TARGET_APPLIES_TO_HOST`, `CARGO_UNSTABLE_HOST_CONFIG`, `CARGO_HOST_LINKER` | `true`, `false`, `true`, `/usr/local/bin/crabc-x86_64-mold-gcc`: host build scripts and proc-macros keep the image's host linker, so the owned linker sees only target links |

The **control** is normal XSH (`net,ssh,tools,allocator-mimalloc`) linked by
`crabc-x86_64-mold-gcc` with Rust's self-contained musl. A compiler driver
needs the `-Wl,` spelling of the three direct linker arguments, which is XSH's
own [mold driver translation][xsh-targets]; the direct spelling fails with
`gcc: error: unrecognized command-line option '--defsym=…'`.

The **owned** build (`net,ssh,tools`, which selects `std::alloc::System`)
adds `-C link-self-contained=no` to the Rust flags and sets:

| Variable | Value |
| --- | --- |
| `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER` | `unwinder/owned_rust_link.py` |
| `CRABC_OWNED_RUST_CARGO_TARGET`, `CRABC_OWNED_RUST_CARGO_PROFILE`, `CRABC_OWNED_RUST_CARGO_STD` | the Cargo target directory, `dist`, `build-std` |
| `CRABC_OWNED_RUST_LINK_MODE`, `CRABC_OWNED_RUST_PRODUCT` | `static`, the primary product root |
| `CRABC_OWNED_RUST_PROVIDER`, `CRABC_OWNED_RUST_STOCK_LIBDIR`, `CRABC_OWNED_RUST_CHANNEL` | the provider archive, the pinned toolchain's target `lib` directory, `nightly-2026-11-09` |
| `AR_x86_64_unknown_linux_musl` | the pinned toolchain's `llvm-ar` |
| `CC_x86_64_unknown_linux_musl` | a wrapper running `/usr/bin/gcc -nostdinc -isystem PRODUCT/usr/include -isystem "$(gcc -print-file-name=include)" "$@"` |

The C wrapper exists because `bin/crabc-cc` is a sealed link seed that rejects
`-I`, `-fPIC` and similar flags, so it cannot serve Cargo build scripts. Owned
headers precede the compiler's own header directory, which supplies only
compiler intrinsics. All 137 target C compilations (SQLite, lzma, zstd, BLAKE3
and XSH's numeric/startup C) used it.

### Owned-link admission

rustc's final link spelled the static PIE as `-static-pie`, passed the fat-LTO
object plus five LTO-residue rlibs that carry only bundled native members, and
added `-Wl,--strip-all` and the three direct options. The existing route
rejected the `dist` profile, every native member and every one of those
options. [`owned_rust_link.py`](../../unwinder/owned_rust_link.py) now admits
only:

- the `dist` profile;
- `--defsym=__isoc23_NAME=NAME` aliases, exactly `--build-id=sha1`, and
  `-Wl,--strip-all`, passed to mold and recorded in the receipt;
- Cargo rlib members that are x86-64 relocatable ELF objects and define no
  global symbol, weak or strong, that the owned CRT, `libc.a` or builtins
  define. Lazy archive extraction would let such a definition silently shadow
  the owned runtime. Each native member's name and sha256 is recorded.

### Artifact facts

| Fact | Owned `xsh` | Control `xsh` |
| --- | --- | --- |
| sha256 | `550debb2822b4b3c434bddbbca927050ca3e2dc50d77fa1d07717dcd2eee5386` | `0da273197b08fd1bdc68f602549e74ef7cc772a744343ac2ebe1936e5d0c900a` |
| Size | 30,885,744 bytes | 31,132,584 bytes |
| ELF | Static PIE, no `INTERP` or `NEEDED`, `BIND_NOW`, RELRO, TLS segment, SHA-1 build ID | Static PIE |
| Runtime inputs | `rcrt1.o`, `crti.o`, `libc.a`, `libcrabc-builtins.a`, `crtn.o`, and `crabc-unwind.o` extracted from the provider | Rust self-contained musl CRT and `libc.a`, Rust `compiler_builtins`, Rust's unwinder |
| Allocator | One provider: `libc.a(mimalloc-v3.5.0-static.o)` serves Rust (`System` → `malloc`) and C | Rust uses `libmimalloc-sys`; C, including SQLite, uses musl `malloc` |
| Application native members | 110: XSH 2, BLAKE3 4 (assembly), SQLite 1, zstd 26, lzma 77; none defines an owned-runtime symbol | Same sources, plus `allocator_commit.o` |

The owned link trace names no self-contained musl, ambient libc, `libgcc`,
`libunwind` or Rust `compiler_builtins` (omitted and recorded). The link
receipt is written beside the linker output as
`xsh.crabc-owned-rust-link.json`.

### Behavior

The rows ran in [XSH's pinned test image][xsh-test-image]
(`oci.17166969.xyz/xsh/test@sha256:ac0dd7fc…`) as uid 1000, from a git
checkout of the replay pin, with a per-variant scratch `HOME`. `xsht` spawns
the `xsh` beside its own executable, so each variant's `xsh` and `xsht` share
a directory. Each variant's `xsht` (`native-tests`, plus
`allocator-mimalloc` for the control) was built with the same recipe.

| Row | Owned | Control |
| --- | --- | --- |
| Startup script | `ready\n`, exit 0 | same |
| SQLite example | `1 rows updated\nfeature = enabled\n`, exit 0 | same |
| `stdlib/sqlite.xsh` | 20/20 | 20/20 |
| `stdlib/numeric.xsh` | 5/5 | 5/5 |
| `stdlib/regex.xsh` | 6/6 | 6/6 |
| `stdlib/process.xsh` | 38/38 | 38/38 |
| `stdlib/fs.xsh` | 29/29 | 29/29 |
| `stdlib/unix_process.xsh` | 31 passed, 1 failed, 2 skipped | same |
| `stdlib/unix_poll.xsh` | 7/7 | 7/7 |
| Thread work-list case | pass | pass |
| Both network redirect cases (Perl present) | pass | pass |

The `unix_process` failure, `test_unix_write_fd_writes_one_chunk_and_reports_errors`,
is a harness selection, not a runtime difference. Its child script calls
`test.error_kind`, and the `test` module exists only in an `xsh` built with
`native-tests`, which the distribution feature set excludes. The two skips
require root. Neither the `core_bench` timing rows nor the comparative
spawn/pipeline runner ran: timing is waived and the runner's image was absent.

### Asterinas guest

The same owned executable ran as `/init` under QEMU/KVM (Q35, `-no-reboot`,
`console=ttyS0 earlycon loglevel=error panic=-1`). The initramfs came from
Asterinas's own [newc writer][guest-initramfs]. The serial log shows the
witness printing `hi`, the XSH startup script printing `ready`, and the
SQLite example printing its exact output on the guest's tmpfs. Each run ends
with "The init process terminates with code 0". Arguments after `--` follow
the init path, which Asterinas already supplies as `argv[0]`.

Two kernels ran these rows with identical results. The first was another lane's
`asterinas-osdk-bin.elf` built at `e723039cbad5159d84fba20f5452061de518df63`
(sha256 `1692e76d3a95aab32f73a8fbf00263d5de335628b0b0b225497eb0cf503344f4`,
features `pvh_boot,xfs_rw_experimental`). The second was built at Asterinas
`main` [`dd6cc02a3207f7ca92dd5cbd748c96671f5a4f0f`][asterinas-main] with the
qualification lock's own recipe in its `asterinas/dev` image
(`cargo osdk build --boot-method=vmm-direct --strip-elf --features=pvh_boot`
with the `loglevel=error`, `earlycon` and `console=ttyS0` kernel
arguments). Its sha256 is
`fdd83111cf036153d3ba473f05d508b14cd02082d2d54814a781876e693716ba`.

Neither is the locked qualification kernel. Asterinas's input lock has drifted
from its own tree (source-tree and `rust-toolchain.toml` hashes), so that
kernel cannot be rebuilt without regenerating the lock. This is functional
evidence on a recorded `main` kernel, not guest support.

### Forge accounting

The candidate used Forge `release-aaf861b4359779e39baf840737882b4073bbb10c`
(XSH's tool-lock asset, sha256 `655e5a08…`; backend `e8e4a2a0…`) with the
owned build's inputs, a fresh target directory, an isolated `FORGE_HOME` and
`--no-store`. Forge declines a backend under a directory another user owns,
so the container copies the release to a root-owned path before running.

With `--no-llvm-fallback`, the release fails in the build-std
`compiler_builtins` unit. It hands Intel-syntax `global_asm!` with `//`
comments (`__rust_probestack`) to GNU as 2.45.1, which reads `//` as division.
Allowing fallback fails identically, because Forge does not retreat to LLVM for
that unit. A one-file crate reproduces the defect, which was filed as Forge
FRG-1.

[Forge `82b48be`][forge-frg1] fixes it. It strips LLVM's `//` and `/* */`
comments, outside string literals, from `global_asm!`, `naked_asm!` and x86
`asm!` text before the system assembler sees it. A regression test fails on
the release backend and passes on the fix. The rerun used that commit's backend,
built locally by Forge's own [`buildlib.sh`][forge-release] against
`nightly-2026-11-09` (backend `71afc2dd…`, `forge` `42e0e420…`). Forge
then published [`release-f69f189183dca49437143aad9144c8ffb0cbc62e`][forge-fixed-release]
from the merged fix. Its x86_64 musl archive (sha256 `05e4883e…`) contains a
backend and `forge` byte-identical to the rerun's, so this evidence applies to
that release. Everything else matched the first candidate:
`--no-store --no-llvm-fallback`, a fresh target directory, the owned linker
and inputs.

The `xsh` build succeeded. Its timing log routes 244 units through Forge: 25
build scripts, 217 libraries, `std`, `compiler_builtins` and the `xsh`
binary. It routes 10 through LLVM: 7 proc-macros plus the host `proc_macro`,
`proc_macro2` and `thiserror` libraries they load. Forge does not fall back
for any target unit. `xsht` (`native-tests`) was built the same way.

| Fact | Forge `xsh` | Owned LLVM `xsh` |
| --- | --- | --- |
| sha256 | `284d318c9049a133d3123baf4260eee032106002c7257299827916e1799c527d` | `550debb2…` |
| Size | 32,169,328 bytes | 30,885,744 bytes |
| ELF | Static PIE, no `INTERP` or `NEEDED`, `BIND_NOW`, RELRO, TLS segment, SHA-1 build ID | same |
| Link inputs | Forge's whole-program mode stands in for fat LTO. 206 crates wrote `.forge-lto` modules, and the `xsh` link merged them into its own objects. The 195 rlib members the linker loaded are 824-byte placeholders, each defining one `__forge_deferred_native_code_*` marker. | One fat-LTO object and five residue rlibs |
| Runtime inputs and allocator | Same owned CRT, `libc.a`, builtins and provider; one allocator member, `libc.a(mimalloc-v3.5.0-static.o)` | same |
| Native members | 111: the LLVM build's 110 plus `graviola…rcgu.forge-helpers.asm.o`, which Forge emits into the `graviola` rlib; none defines an owned-runtime symbol | 110 |

Every behavior row matched the owned and control builds, including the same
`unix_process` harness failure. Startup and SQLite also passed as `/init` on
the Asterinas `main` kernel (`fdd83111…`). Build cost is waived.

**Cache identity.** Four builds against the published release shared one
isolated store. Each started from a fresh target directory:

| Build | Store units | Result |
| --- | --- | --- |
| Cold | 254 miss | `xsh` `98412d8d…` |
| Warm | 253 hit, 1 miss (the `xsh` link) | Identical binary; the owned linker ran again and wrote a fresh receipt |
| Warm, product copied to a new path | 253 hit, 1 miss | Identical binary; the receipt names the new product |
| Warm, one product header edited in place | 253 hit, 1 rerun | Owned linker refuses: `usr/include/string.h hash differs from the physical artifact` |

The store never serves the executable's link: it reruns, so crabc's linker
re-checks the product every time and refuses a product that no longer matches
its manifest.

A store build is not byte-identical to a `--no-store` build. Two
`--no-store` builds from different target directories both gave
`284d318c…`, and the store builds gave `98412d8d…`. All 202 library
`.forge-lto` modules are identical between the modes. The binaries differ only
in the build ID and in 15 bytes of stack-slot layout in one function, which
puts the difference in the executable's whole-program step. Each mode is
reproducible on its own, and the store-built `xsh` passes the startup and
SQLite rows. This is filed as [Forge FRG-2][forge-frg2]. Until it is fixed, a
qualification build has to state its store mode.

### Measurement pass

The owner lifted the timing waiver for one bounded pass comparing the owned
`xsh` (`550debb2…`) with the LLVM+musl control (`0da27319…`). Both are the
audited binaries above. It ran on the native x86-64 host (32 CPUs, Alpine).
`perf-gate-ready` passed before and after the timed run. An earlier attempt
overlapped an unrelated build and was discarded.

**Method.** The cases are XSH's own [core workloads][xsh-core-cases], prepared
with `prepare_case` into fresh fixtures, plus `startup.xsh`. Every run starts
in a fresh working directory, and every run's exit status and exact stdout are
checked. A startup sample is 20 invocations. Each case ran 21 owned/control
pairs, alternating which side went first; the first pair was discarded. CPU is
user plus system time from `wait4`, and peak RSS is `ru_maxrss`. Instruction,
syscall and page-fault counts ran separately with `perf stat -e
instructions:u,page-faults` and `strace -f -c`. They do not depend on host
load. For sampled attribution, both binaries were relinked unstripped with
`cargo rustc … -- -C strip=none -C debuginfo=0`; only the `xsh` unit rebuilt.
`perf record -e instructions:u` then ran 100 startups and one run of each
large case.

| Case | Owned CPU | Control CPU | Owned/control, median (range) | Owned peak RSS | Control peak RSS |
| --- | --- | --- | --- | --- | --- |
| startup, per invocation | 0.75 ms | 0.63 ms | **1.19** (1.00–1.35) | 23.6 MiB | 23.6 MiB |
| core-json-large | 23.9 ms | 25.3 ms | 0.95 (0.91–1.03) | 27.6 MiB | 24.2 MiB |
| core-spawn-large | 7.6 ms | 8.2 ms | 0.96 (0.73–1.25) | 23.6 MiB | 23.6 MiB |
| core-pipeline-large | 9.5 ms | 9.6 ms | 1.00 (0.86–1.08) | 23.6 MiB | 23.6 MiB |
| core-traversal-large | 11.9 ms | 14.2 ms | **0.84** (0.76–0.96) | 35.9 MiB | 27.3 MiB |
| core-awk-medium | 243.7 ms | 251.5 ms | 0.97 (0.95–0.98) | 66.4 MiB | 56.2 MiB |
| core-sort-medium | 21.4 ms | 23.9 ms | **0.89** (0.83–0.95) | 53.4 MiB | 41.8 MiB |

Bold marks the ratios that clear both the pair spread and 10%. JSON, spawn,
pipeline and awk show no measurable difference.

| Case | User instructions, owned / control | Page faults, owned / control | Syscalls, owned / control |
| --- | --- | --- | --- |
| startup | 1.34 M / 0.52 M | — | 120 / 146 |
| core-json-large | 373 M / 362 M | 367 / 1,432 | 152 / 208 |
| core-spawn-large | 16.1 M / 14.6 M | — | 4,150 / 2,245 |
| core-pipeline-large | 17.4 M / 16.1 M | — | 7,904 / 4,086 |
| core-traversal-large | 117 M / 128 M | 337 / 2,782 | 2,994 / 3,143 |
| core-awk-medium | 3,376 M / 3,350 M | 379 / 3,741 | 429 / 472 |
| core-sort-medium | 219 M / 213 M | 381 / 3,957 | 362 / 535 |

**Burst and idle memory.** A probe builds four rounds of 32,000 1 KiB strings
with `par-map(jobs: 4)`, then writes a marker and sleeps. RSS was read when
the marker appeared and again 2 s later, over five alternating samples per
side. The median was 177.7 MB owned and 183.8 MB control. The ranges overlap
(173–198 MB against 165–206 MB). Neither side gave memory back while idle. This
is no measurable difference, and it is far from the proposed 25% memory
budget.

**Attribution.**

- **Startup regression: crabc's CRT.** The owned `rcrt1` checked every
  static-PIE relocation against the program headers. For each of `xsh`'s
  10,156 `R_X86_64_RELATIVE` entries it scanned the headers for the
  containing writable `PT_LOAD` ([`crt/src/x86_64_rcrt1.rs`](../../crt/src/x86_64_rcrt1.rs)).
  Sampling put 41% of owned startup instructions, about 540 K, in that loop,
  against about 100 K for musl's `_start_c`.

  **Fixed on x86-64.** The bootstrap now keeps the last writable segment a
  target matched and scans only on a miss, so every target is still checked.
  Relinked against a product rebuilt with the fix, owned startup fell from
  1.34 M to 0.78 M user instructions (control 0.52 M), closing two thirds of
  the gap. Its CPU fell by a median 16.5% (0.72–0.96 across 20 rotating rounds
  of 20 invocations) and is now level with the control (0.96, 0.84–1.06). The
  relinked binary passes the startup and SQLite rows. Both AArch64
  bootstraps now use the same cache. They pass natively on arm64, including
  the retargeted cases; their startup cost was not measured.
- **Traversal gain: crabc's string routines and allocator.** In the control,
  musl's `memcpy` and `memcmp` take 12.5% of traversal samples; in the owned
  build `memcpy` takes 3%. Owned traversal also needs 9% fewer instructions
  and an eighth of the page faults.
- **Sort, JSON and awk: allocator configuration.** Owned sort needs 3% more
  instructions but runs 11% faster. Across these cases the owned process takes
  about a tenth of the control's page faults and peaks 14–31% higher in RSS.
  Both sides use mimalloc v3 for Rust: the control uses XSH's
  `libmimalloc-sys` 0.1.49 (3.3.2) beside musl's malloc, and the owned build
  uses crabc's single C mimalloc 3.5.0. The gain is a fault-versus-residency
  tradeoff in that allocator's configuration, not in crabc's libc code. This
  pass did not isolate which option causes it.
- **Spawn.** Owned `posix_spawn` asks for the disposition of all 64 signals
  in the child, because crabc has no musl `handler_set` cache. That is about
  30 extra `rt_sigaction` calls per spawn, and 3,904 across the pipeline case.
  It adds 7–10% user instructions and has no measurable CPU effect.

**Required capabilities.** The check took the undefined symbols of every
target rlib in the owned `xsh` link (207 rlibs, `xsht` excluded) and
matched them against the 3,009 public symbols `libc.a` defines. XSH, Rust
`std` and the bundled C libraries reference 239 of them. This is an upper
bound taken before LTO removes dead code. The link trace is no finer: the
linker loads all 2,026 `libc.a` members, which are Rust codegen units, and
section GC does the pruning. Ranked by count and by use in the measured paths:

| Rank | Area (header) | Referenced | Measured hot or behavior-critical |
| --- | --- | --- | --- |
| 1 | Memory and strings (`stdlib.h` allocation, `string.h`) | 14 + 13 | `memcpy`, `memcmp`, `malloc` family on every case |
| 2 | Process creation and signals (`spawn.h`, `signal.h`, `sys/wait.h`, `unistd.h` `fork`/`exec*`/`setpgid`) | 13 + 12 + 2 + part of 46 | spawn and pipeline |
| 3 | Files and directories (`unistd.h`, `sys/stat.h`, `fcntl.h`, `dirent.h`, `sys/uio.h`, `stdio.h` renames) | most of 46 + 12 + 4 + 5 + 4 + 7 | traversal, startup |
| 4 | Threads and TLS (`pthread.h`, `sched.h`) | 19 + 4 | `par-map`, SQLite |
| 5 | Sockets and name resolution (`sys/socket.h`, `netdb.h`, `poll.h`) | 17 + 4 + 1 | network rows |
| 6 | Time (`time.h`, `sys/time.h`) | 9 + 3 | — |
| 7 | Identity (`pwd.h`, `grp.h`, `setres*id`) | 2 + 4 + part of 46 | — |
| 8 | Narrow consumers: `regex.h` (4), `locale.h` (3), `math.h`/`tgmath.h` long double (6), `mqueue.h`/`semaphore.h`/`sys/sem.h` (7), `dlfcn.h` (4, SQLite extension loading), `swapon`/`klogctl`/`prctl`/`flock`/`sendfile` | 33 | regex and numeric rows |

The other 2,770 public symbols are not referenced by XSH.

**Asterinas userspace capabilities.** Laputa's current Asterinas guest build
(Laputa `8ad3fd1c`, build `fc7228a6…`, kernel pin `21c9e9fb4`, XSH
`748dc69e5`) has 11 ELF files in its root filesystem. They are static `xsh`,
`xsht` and a disabled `xshi` stub, musl's `libc.so` and CRT objects, and
two dynamic musl executables, `mdevd` (117 imports) and `mdevd-coldplug` (66).
Everything else is scripts. The same check ran on every ELF, using dynamic
imports for the two `mdevd` programs:

| Consumer | Public `libc.a` symbols referenced |
| --- | --- |
| `xsh` | 239 |
| `xsht` only | 2: `isatty`, `ptrace` |
| `mdevd` and `mdevd-coldplug` only | 27, including `signalfd`, `setlocale`, `fprintf`, the `pthread_rwlock` lock calls, `mknodat`, `symlinkat`, `umask`, `getpwnam` and `getgrnam` |
| Union | 264 |

Four `mdevd` imports have no crabc definition: `pidfd_spawnp`,
`pidfd_getpid`, `__register_frame_info` and `__deregister_frame_info`.
All four are weak, being Rust `std` probes and crtbegin hooks, so none is a
hard requirement. crabc ships no dynamic product for these programs.

**`mdevd` boundary, 2026-12-13.** Both programs come from Laputa's Rust port
`laputa-systems/mdevd-rs` (pin `b6e25475e2c4`), whose only dependency is the
`libc` crate. Its behavioral reference is skarnet mdevd 0.1.8.3. The 117
imports are what Rust `std` and `libc` reach, not C code.
- **Why it is dynamic.** Laputa's recipe (`packages/mdevd-rs/PKGBUILD.xsh`)
  links it with `-crt-static` because Laputa's musl package ships no
  `libc.a`. It is the only guest package that depends on `musl`.
- **How the guest uses it.** At boot, `device-coldplug.xsh` starts
  `mdevd -O 4` and runs `mdevd-coldplug` once. Asterinas devtmpfs already
  creates the nodes. `mdevd` adds modes, ownership, `disk/…` aliases,
  hotplug and the uevent rebroadcast.
- **A static build works today.** A static-pie build with Rust's
  self-contained musl (`x86_64-unknown-linux-musl`, `mold`, `--locked
  --offline`) linked in six seconds with no `INTERP` or `NEEDED`. It
  validated Laputa's `mdev.conf` (`mdevd -N`). Upstream `mdevd-rs` already
  publishes static-pie binaries.

The options, smallest first:

| Option | What crabc must provide |
| --- | --- |
| Static musl build: a Laputa recipe change, which also drops `libc.so` and the CRT from the guest | Nothing |
| Static link against the owned crabc sysroot | Keep the 27 `mdevd`-only symbols, and run a crabc-linked trial through `owned_rust_link.py` |
| Replace `mdevd` with an XSH script over devtmpfs | Nothing, but it loses hotplug and fails Laputa's device proofs |

The smallest path is the static musl build, and it needs no new crabc scope.
A crabc-native guest needs the second option. That step is a static link of
an existing Rust program, not dynamic-linker work.

Inside `libc.a`, members reference 595 public symbols, 529 of them outside
the union. This overcounts internal dependencies, because Rust codegen units
cross-reference symbols that section GC later drops. Subtracting the union
and those 529 leaves 2,216 global symbols with no consumer and no internal
reference. Not all of them are API:

| Kind | Symbols | N3 disposition |
| --- | --- | --- |
| Documented C API names | 1,595 | Cut inventory |
| Double-underscore ABI aliases (`__fpending`, `__isoc99_*`, `__*_l`) | 170 | Cut inventory |
| mimalloc C internals (`mi_*`, `_mi_*`, `__mi_*`) | 436 | Not API; they ship with the allocator. Hiding them is a visibility question |
| crabc internals (`__crabc_*`) and the C++ `get_new_handler` | 15 | Not API |

The 1,765 cut-inventory symbols map to `libc/src` by their `no_mangle` or
`export_name` definitions. Every export in 244 source files is in the
inventory (712 symbols), so those files can go whole. Another 141 files mix
inventory and retained symbols (1,301 inventory symbols, 340 of them in
`c_abi.rs`). The rest are generated by macros and need per-family review. The
check covers XSH and the Asterinas guest only. The `crabc-rs` facade is a
consumer too, for example `crabc-rs/src/net.rs` uses the ether routines, and
it was not scanned. Each removal still needs that check, the link and
behavior checks under [required
closure](#required-closure-and-current-family-dispositions), and the parity
and header inventories migrated with it.

To regenerate: take `nm --undefined-only` of every target rlib in the
`xsh` and `xsht` links and the dynamic imports of each guest ELF, and
intersect them with `nm --defined-only --extern-only libc.a`. Then take each
member's undefined symbols for the internal set.

### Joint guest qualification (2026-12-13)

This runs the [joint guest qualification](../roadmap.md#joint-guest-qualification)
steps on crabc `main` `3a986f00b`, which includes the CRT relocation cache.

**Step 1: userspace pin.** The product was rebuilt with
`owned-posix-static-products`. Its manifest is `7ad6645b…`, `libc.a` is
unchanged at `056c94e7…`, `rcrt1.o` is `c8732e14…` and the unwind provider
is `48c22269…`. XSH stays at the replay pin `5cfbcda1`. Both builds use Forge
`release-f69f189…` with `--no-store --no-llvm-fallback`, a fresh target
directory, the [build recipe](#build-recipe) and
`SOURCE_DATE_EPOCH=1797109913`, the XSH commit time.

| Build | sha256 | Size | Reproduced |
| --- | --- | --- | --- |
| crabc-linked (`net,ssh,tools`, owned linker) | `cea5da89749987c2ed474c3a68b283f3cea1de559698af9a42ba5ac3754fc0d7` | 32,169,328 | Two fresh target directories, with and without `SOURCE_DATE_EPOCH` |
| musl-linked (`net,ssh,tools,allocator-mimalloc`, `crabc-x86_64-mold-gcc`, Rust's self-contained musl) | `7a0777644116bf6748d4756f4b7f54c7f06eda91999d36bc3f130c5427d402e6` | 31,981,168 | Two fresh target directories, only with `SOURCE_DATE_EPOCH` |

The musl build needs `SOURCE_DATE_EPOCH` because `libmimalloc-sys` 0.1.49
compiles mimalloc's `options.c`, which embeds `__DATE__` and `__TIME__`.
Without it two builds differ only in that string. The crabc-linked build does
not compile that file. Its owned-link receipt,
`xsh.crabc-owned-rust-link.json` in the `xsh` build-script output directory,
names every product file by digest.

**Step 2: pass on the explicitly repinned alternate pair.** The
[exact XSH replay](https://github.com/laputa-systems/asterinas/blob/c798aeed70a56b3a32ad049fcc2b383c0f0cbf9a/docs/forge-pvh-xsh-consumer.md#exact-crabc-linked-xsh)
recovered the mixed control `34e18c3d…` and qualified the newer audited
native Forge core/alloc kernel `33ea85a4…` as the alternate candidate.
The same XSH SHA `cea5da89…` and the same initramfs per workload also
passed on the separate LLVM reference `3bf4b7d9…`: startup, SQLite, and
the missing-init negative on each kernel. This unblocks bounded Step 4
witnesses on the alternate pair, not the original `6b08c685…` candidate,
KVM, full compiler-builtins, or product promotion.

**Historical pin search (before recovery of the mixed control).** The pinned control kernel
(`34e18c3d…`) and the Forge-runtime candidate (raw `3730d6d9…`, OSDK
`6b08c685…`) were built from Asterinas `0fb0860c0af7433a74af51f55e46dd0c69907b49`
in a cloud sandbox whose native artifacts were not kept. A search on
2026-12-13 found none of them:

- `0fb0860c` is not reachable from any of the 438 refs on
  `laputa-systems/asterinas` (all heads and `refs/pull/*`) or from upstream,
  and neither remote serves it directly.
- No file on threadripper or the Mac hashes to either kernel or to the pinned
  `init.cpio.gz` (`461de04a…`) or `no-init.cpio.gz` (`2e78a4d3…`).
  Regenerating the archives from the preflight recipe gives different bytes
  (`9adbc524…`, 633 bytes, against 557), so the recipe is not reproducible
  either.
- The Forge guest backend `8c65638e…` is not identified by source revision
  and is not on any host. The Nov 9 musl toolchain image and the Forge sources
  of the two reviewed runtime objects (`review/asterinas-memory-native`
  `d888ee5e`, `review/asterinas-i128-div-native` `503049cc`) are still
  available.

The pair runner also requires QEMU 11.0.5 and its own initrd. Threadripper's
QEMU 11.1.2 already matches the runner's firmware pins (`bios-256k.bin`,
`pvh.bin`). Its binary is `e507a412…`.

The earlier search concluded that Step 2 needed a new pair built at a reachable
Asterinas commit with a named Forge backend and requalified by its own link
replay and ownership review. That is Asterinas Forge-kernel work, not a crabc
runtime question, and a new pair would not reproduce the recorded pins.

A new pair built with the reviewed Forge release that pins the XSH userspace
(`release-f69f189…`, backend `71afc2dd…`) is not possible: the release
rejects `x86_64-unknown-none` ("target `x86_64-unknown-none-elf` is not
supported by Forge yet"), with or without `FORGE_EXPERIMENTAL_X86_NONE`, and
the earlier release backend `e8e4a2a0…` has no such support either. The lost
`8c65638e…` was an unreleased build with that flag. Freestanding x86 support
lives on Forge `review/asterinas-freestanding-x86` (`b7efc558`), tracked as
[FRG-3](https://github.com/laputa-systems/forge/blob/main/work/tickets/FRG-3.json). The
attempt also found that Asterinas `a9ca5325f` lacks the PVH note retention
for Forge links (`76e76801f`), and that the pair and replay scripts hard-code
the lost images, QEMU 11.0.5 and the old entry addresses, so a new pair needs
them parameterized.

**Step 2 on fresh kernels under KVM, 2026-12-13: pass.** The Asterinas
[KVM qualification receipt](https://github.com/laputa-systems/asterinas/blob/9b4ee881bd7ea9f673827ba48c293e7e6dcbd1a8/docs/forge-pvh-kvm-qualification.md)
built a fresh control and candidate from Asterinas `68256e43c` on threadripper
(AMD Ryzen 9 9950X, Linux 7.2.9, `kvm_amd`). They are not the lost pins. The
LLVM kernel is `0b817cb1…`. The Forge kernel `0c57f041…` uses the
freestanding x86 backend from Forge
[PR #8](https://github.com/laputa-systems/forge/pull/8) at `debee9a0`, which
is open and unmerged and adds the CPUID fix `be0fe2bc`. Without that fix, the
Forge kernel resets before any serial output. QEMU 11.0.5 ran with explicit
KVM, confirmed through QMP `query-kvm`, and Firecracker v1.18.0 ran as a
separate gate.

| Case | LLVM | Forge |
| --- | --- | --- |
| PVH pair: PID 1 marker, missing-init rejects | pass | pass |
| crabc XSH `cea5da89…` and musl XSH `7a077764…`: startup, SQLite, missing-init, process/filesystem and its deliberate mismatch | pass | pass |
| Firecracker PVH pair | pass | pass |
| ext2 writer, `e2fsck -fn`, blank-disk negative | pass | pass |
| ext2 fresh-VM reader on a read-only device | fail | fail |

The byte-identical crabc-linked XSH behaves the same on both kernels, and so
does the musl control. The ext2 reader returns the exact record, then fails
unmount with EIO on both kernels and both runtimes. The single rejected block
request is a WRITE of inode 12's access time from the read-only mount. This is
an Asterinas ext2 defect, not a crabc or Forge one.

Caveats: the native core/alloc candidate could not be rebuilt, because its
guest source `0fb0860c` is lost. Two plugin builds from the same commit differ
only in `.rustc` and `.note.gnu.build-id` (identical `.text`). The
refactored LLVM kernel build no longer reproduces the first run's
`0616fb9a…`. Step 4 can proceed on this pair, sending the ext2 read-only
atime write to Asterinas.

After the N3 scope cuts, crabc-linked XSH rebuilds reproducibly as
`df64629c5d27674bc5c7b9659fa57e28e9d65c6c9c6cfc4f87101e2943be50fc` (main
`257a4bba9`, `libc.a` `dce05c23…`). Its code is unchanged; only member
placement moved. The same KVM matrix, rerun with that binary on both
kernels, gives identical outcomes, markers and block traces
([receipt](https://github.com/laputa-systems/asterinas/blob/e8241cb6ecd8775f03cb385dd92d396282578acc/docs/forge-pvh-kvm-qualification.md)):
startup, SQLite, missing-init, and the process/filesystem witness with its
deliberate mismatch pass. The ext2 writer, no-read and blank cases pass. The
read-only reader still fails on the inode 12 atime write.

**Step 3: pass.** Both builds ran as `/init` on one fixed kernel, the
Asterinas `main` kernel `fdd83111…` recorded under [Asterinas
guest](#asterinas-guest). QEMU 11.1.2 used TCG, Q35, `-cpu max`, one vCPU,
1 GiB and `-no-reboot`, with
`console=ttyS0 earlycon loglevel=error panic=-1 -- ARGS`. The initramfs came
from Asterinas's newc writer. It holds `/dev` nodes, `/proc`, `/tmp`,
`/init` and the script.

| Case | crabc-linked | musl-linked |
| --- | --- | --- |
| `/startup.xsh` (`print "ready"`) | `ready` | `ready` |
| `/sqlite.xsh --database /tmp/settings.sqlite` (XSH's `sqlite-settings.xsh` example) | `1 rows updated`, `feature = enabled` | same |

Every run logged `running /init as the init process` and
`The init process terminates with code 0`. An initramfs without `/init`
reported `neither an initramfs init nor a usable root filesystem was
available` and never started init. The two builds share the codegen backend,
so this comparison isolates the libc and allocator. The earlier LLVM+musl
result stays the distribution control.

**Step 4: first process/filesystem witness passes on the alternate pair.**
The [same pinned Crabc-linked XSH](https://github.com/laputa-systems/asterinas/blob/33e4b115ed8d559781b3253581250d080bca27aa/docs/forge-pvh-xsh-step4.md#matching-musl-control)
spawned and reaped both children, verified binary pipe input through EOF,
and created, read, renamed and unlinked temporary files in one boot on all
three kernels. The byte-identical previously attested musl control
`7a077764…` matched all results using the same codegen, including all
deliberate wrong-status controls (12 cases total). This compares runtime
and allocator together, not libc in isolation. It does not qualify disk
persistence, full lifecycle, KVM, or promotion.

The subsequent [ext2 restart diagnostic](https://github.com/laputa-systems/asterinas/blob/d0c80727436ae1c443d93b4b0178bd9c643ef7db/docs/forge-pvh-xsh-ext2.md)
confirmed exact XSH record readback in fresh VMs on LLVM and native Forge.
Both fresh readers then returned EIO unmounting the read-only block device.
This is a shared kernel/device lifecycle issue, not a Crabc or Forge
regression finding; full disk qualification remains open.

**ext2 read-only fix, 2026-12-13.** The read-only failure was Asterinas
ext2 setting atime on every read and `readdir`, even on a read-only mount.
The unmount sync then wrote the inode back. With the fix
([PR #16](https://github.com/laputa-systems/asterinas/pull/16)), fresh LLVM
`bd65e088…` and Forge `c14ab7b8…` kernels pass the stricter ext2 matrix with
both crabc `df64629c…` and musl `7a077764…` XSH
([receipt](https://github.com/laputa-systems/asterinas/blob/c1b2518987215d760b09db37c5e2f9cc0f1825f6/docs/forge-pvh-kvm-qualification.md)).
The read-only reader, the writable clone mounted read-only, the no-read
control and the blank disk must each unmount cleanly with zero WRITE
requests. The stricter matrix still fails on the unfixed kernel.

**Step 4: bounded XSH workload as PID 1, 2026-12-13.** XSH `5cfbcda1`'s own
selected test files run in the guest, with their test bodies unchanged. A
copier turns them into plain scripts, because the pinned binary has no
`test` subcommand. They run on the fresh LLVM `0b817cb1…` and Forge
`0c57f041…` kernels under verified KVM, with crabc `df64629c…` and musl
`7a077764…` XSH ([receipt](https://github.com/laputa-systems/asterinas/blob/7a78efe25f074c8e195528774fbed9b17eef964a/docs/forge-pvh-kvm-qualification.md)).

All four cells pass 111 cases:
- startup and the SQLite example;
- core wc, sort, awk, traversal and JSON;
- the spawn and pipeline workloads, and the par-map work-list thread case;
- the sqlite, numeric, regex, fs, process, `unix_process` and `unix_poll`
  test files, and process lifecycle cases.

A deliberate mismatch fails on every cell. crabc and musl, and LLVM and
Forge, give identical results, so no crabc or Forge defect appeared. The one
failure, `pid1::orphan`, is an Asterinas defect. When a process exits while it
still has a child, the child is not reparented to PID 1, so init cannot reap
it. It hung on every cell. The cause was a self-deadlock: a non-main last thread
held the PID-namespace lock into `exit_process`, and reparenting took the same
lock again. With the fix
([PR #17](https://github.com/laputa-systems/asterinas/pull/17)), fresh LLVM
`94a8f5a3…` and Forge `dd61043c…` kernels pass all 112 cases on every cell,
including `pid1::orphan`
([receipt](https://github.com/laputa-systems/asterinas/blob/9e9d671f00bb014b2f756d2a010043fa7daf98c1/docs/forge-pvh-kvm-qualification.md)).
Those kernels also carry the ext2 fix.

Sixty-one cases are not run, each with a recorded reason:

| Reason | Cases |
| --- | --- |
| Needs the XSH test runner's fixtures or the `xsht` binary | 27 |
| Needs a POSIX `sh`, which the guest lacks | 24 |
| Needs a non-root user | 4 |
| Needs `unshare` | 1 |
| Needs Perl and networking (the `net_redirects` cases) | 5 |

### Cost attribution and proposed decision

The [measurement pass](#measurement-pass) puts numbers on the replaced
components:

- **Runtime:** crabc replaces the CRT, libc, compiler helpers and unwinder.
  Static admission needed one bounded linker change and a target C header
  boundary, and no crabc runtime defect appeared in the selected rows. Measured
  effect: one gain and one regression, both attributed. crabc's string
  routines account for part of the 16% traversal gain. The hardened
  relocation check in the CRT caused most of the 19% startup regression. With
  it fixed on x86-64, startup is level with the control.
- **Allocator:** the product already gives XSH one allocator for Rust and C.
  Its mimalloc 3.5.0 configuration cuts page faults about tenfold, which buys
  11% CPU on sort, and costs 14–31% more peak RSS. Burst and idle memory show
  no measurable difference. Nothing measured motivates the donor allocator
  (N1). The fault-versus-residency tradeoff is a configuration question about
  the allocator already shipped.
- **Compiler:** LLVM remains the distribution control. After FRG-1, Forge
  builds the same product against the owned runtime and matches on the
  selected rows. Its whole-program mode stands in for fat LTO. Its store
  reuses every library unit, always relinks through the owned linker, and is
  reproducible. Store-mode output still differs from `--no-store` output
  (FRG-2).

Against the proposed budgets: no priority row (startup, JSON, spawn/pipeline)
improves by 10% or more, startup regresses by more than 5%, and memory misses
the 25% budget in the wrong direction on peak RSS. The two rows that clear 10%,
traversal and sort, were not preselected priorities.

**Owner decision, 2026-12-12: narrow go, no expansion.** Keep and
maintain the static sysroot. Run N3, cutting scope against the 239 referenced
symbols once Asterinas userspace has had the same check. Run one targeted N4
item, the CRT relocation check, and re-measure startup. Drop N1, and drop
broad N4 runtime work. Scope N2 to qualifying the existing sysroot for these two
consumers, with no new ABI. The spawn disposition queries and the allocator's
residency tradeoff are recorded but not scheduled. Neither has a measured CPU
or memory cost on a priority row.

The owner decided on 2026-12-12 to keep the static XSH path and to hold
allocator adaptation, runtime expansion and Forge distribution claims. After the
Forge rerun passed, the owner lifted the Forge hold the same day. Forge may be
named the distribution codegen for this product within the evidence above, and
LLVM remains the retained control. Scope deletion still needs the evidence listed
under [required closure](#required-closure-and-current-family-dispositions).

## AArch64 static replay, 2026-12-14

This replays the static product natively on AArch64 with XSH as the consumer,
as roadmap Status item 5 directs. Every build and row ran in the ctrs `crabc`
devbox: native arm64, Linux 7.3.7, 4 KiB pages, 8 CPUs, no emulation. The
checkout and scratch were on the devbox's ext4 `/work` volume.

### Identities

| Input | Identity |
| --- | --- |
| crabc | `77628554d`, origin/main `87bc00bc8` plus the AArch64 image re-pin |
| AArch64 core image | `sha256:f5297b84784eb45fd7360a7a216d9168e95021f1aab4314fb02096ab1afece48` (OCI index; manifest `c06168cc…`, config `915e5cf2…`). Built once from `docker/Dockerfile.aarch64` on 2026-12-14 with `./scripts/dev-x86_64.sh image`. The build is fresh and not reproducible. The old `7b7cd03d…` image was lost when the devbox was recreated. A `docker save` copy is at `/work/crabc-images/sha256-f5297b84….tar` in the devbox (sha256 `fdd34bc6…`). |
| Toolchain | rustc 1.102.0-nightly `5b7b37aef` (`nightly-2026-11-09`), LLVM 23.1.5, Alpine gcc 15.2.0, mold 2.39.1 |
| XSH | `5cfbcda1b38030662a7b9135a9b4e225c169f90a`, the x86-64 replay pin |
| Test image | XSH's pinned `oci.17166969.xyz/xsh/test@sha256:ac0dd7fc…`, arm64 entry `927a5fd2…`. It has Perl with `IO::Socket::INET`. |
| Forge | `release-f69f189…` asset `forge-0.2.0.nightly20261109-aarch64-unknown-linux-musl.tar.xz` (sha256 `2cfa4b2e…`; `forge` `2734b882…`, backend `8f080486…`) |

`owned-posix-static-products` built the product. The primary and
reproduction archives are byte-identical (`b3fe7b2e…`).

| Product file | sha256 |
| --- | --- |
| `share/crabc/manifest.json` | `41d7e42a9b6e5c6f6bc87f58937b6c1b9f624adb20e74b85608996c4756db387` |
| `usr/lib/libc.a` | `0836aaa6f717f2a71f79dae72d4c418344975e1e988d6023c5464260ce897ccd` |
| `usr/lib/libcrabc-builtins.a` | `aaa735b2bcafeb0647b45c21b4bbb0dce17a1b5b02ae11d0391d6982d355e2a3` |
| `usr/lib/rcrt1.o` | `349cc8645cd8627c366712fcf14f1884d52efd369338aeab3e76f5ee501951de` |
| `usr/lib/crt1.o` | `23240bb6b6ec48645d7b7137dea4e52ccd41c4275fbce1cb13439b04e740027b` |
| `usr/lib/Scrt1.o` | `d3d8b6a41beb8e98acc62a85729107c12ffc76c03eed080131a7d64940508b9f` |
| `usr/lib/crti.o`, `usr/lib/crtn.o` | `b0049b49…`, `bb623e31…` |
| Unwind provider `libcrabc-unwind.a` | `ab097cacf5c8a1f687637354ab5ddd4fe7669eb9e686bfdfb4ba9e95ba91548f` |

The CRT/TLS witness passes in both link forms. `bin/crabc-cc -static` and
`-static-pie` built
[`owned_static_startup_tls_probe.c`](../../compat/x86_64/owned_static_startup_tls_probe.c).
The ET_EXEC and static-PIE executables each print `hi` and the thread pointer,
and exit 0.

### Build recipe on AArch64

The [x86-64 recipe](#build-recipe) carries over with these AArch64 values:

- Target `aarch64-unknown-linux-musl`. XSH's AArch64 CPU policy is
  `-C target-cpu=neoverse-n2 -C target-feature=-sve,-sve2` with
  `CFLAGS_aarch64_unknown_linux_musl=-mcpu=neoverse-n2+nosve+nosve2`.
- Host build scripts link with `/usr/local/bin/crabc-aarch64-mold-gcc`.
- `SOURCE_DATE_EPOCH=1797109913` is set, and `RUSTC_WRAPPER` is unset, so
  kache cannot serve a unit across the fresh target directories.
- The control is `net,ssh,tools,allocator-mimalloc`. It links with
  `crabc-aarch64-mold-gcc` (`-Wl,` spellings) against Rust's self-contained
  musl. cc-rs used the image's `cc`, Alpine gcc 15.2.0.
- The owned build is `net,ssh,tools` with `unwinder/owned_rust_link.py`, the
  product, the provider and the `gcc -nostdinc` header wrapper. It also passes
  `-C link-arg=-static-pie`. On this target, rustc spells a crt-static
  executable `-static -no-pie`, and the owned linker admits it only with an
  explicit trailing `-static-pie` request. Without it the link fails with
  `rustc static executable spelling lacks the requested static-PIE link`.
- `xsht` uses `native-tests`, plus `allocator-mimalloc` for the control.
  Each `xsht` was built in its own fresh target directory.

The XSH checkout must not sit under the crabc tree. Cargo reads crabc's
`.cargo/config.toml` from any parent directory and merges its
`[target.aarch64-unknown-linux-musl]` rustflags (`-C link-dead-code`,
`-C target-feature=-crt-static`, `-Ztls-model=initial-exec`) into XSH's.
With `link-dead-code`, `-Z build-std` then codegens core's SVE types under
`-sve`, and `core` fails with 56 errors of the form `this function definition
requires the \`sve\` target feature`. LLVM and Forge fail identically. The
x86-64 replay was not exposed: crabc's config sets no x86-64 target rustflags,
and the target variable overrides `[build] rustflags`. The replay used
`/work/aarch64-replay`, outside the clone.

### Artifacts

Both variants were built with LLVM, twice each, from fresh target directories.

| Build | sha256 | Size | Reproduced |
| --- | --- | --- | --- |
| crabc `xsh` | `baea9ed27b056793a7c689dfc9b8ccffd9164daec1a98ef929ac7cbed30d5baf` | 25,737,960 | Identical across two fresh target directories |
| musl `xsh` | `e114dfc82b789c31e32ab57af3b4de277ae5f22396fb64a9bffafdaa73343d57` | 25,622,744 | Identical across two fresh target directories |
| crabc `xsht` | `ac1ce26e0f28ef699943f1161a1829c11e2ab942b626b0191fefc760ec7d4eac` | 36,665,448 | Built once |
| musl `xsht` | `19c430245ee26416a1eb17bbf08f8645bd484495ab88c96382c44d824014abeb` | 37,840,472 | Built once |

The crabc `xsh` is a static PIE with no `INTERP` or `NEEDED`, with
`BIND_NOW`, RELRO, a TLS segment and a SHA-1 build ID. The control is ET_EXEC,
rustc's default for this target. The owned-link receipt and mold's
`--trace` show these runtime inputs:

- `rcrt1.o`, `crti.o`, `libc.a`, `libcrabc-builtins.a`, `crtn.o`, and
  `crabc-unwind.o` from the provider;
- one allocator member, `libc.a(mimalloc-v3.5.0-static.o)`;
- 106 application native members: XSH 2, BLAKE3 1, SQLite 1, zstd 25 and
  lzma 77;
- nothing else. The trace names no input outside the product, the provider and
  the application, and Rust's `compiler_builtins` is omitted.

### Forge

Forge `release-f69f189…` ships an aarch64-linux-musl host build, but it cannot
build XSH with `--no-llvm-fallback`. Forge assembles a function containing
inline assembly with the system GNU assembler. That assembler rejects a local
label reference written with a space before its direction, which LLVM's
integrated assembler accepts. Graviola spells every such reference that way:
its `Label!` macro expands to `stringify!(4 b)`, which is `4 b`. The
failure, from the `graviola` unit:

```text
graviola-….rcgu.asm.s:38514: Error: unexpected characters following instruction at operand 2 -- `cbnz x4,2 b'
```

A one-file binary reproduces it. LLVM builds it and the binary prints `0`;
`forge build --no-store --no-llvm-fallback` fails the same way:

```rust
pub fn count_down(mut x: u64) -> u64 {
    unsafe { core::arch::asm!("2:", "sub {0}, {0}, #1", "cbnz {0}, 2 b", inout(reg) x) };
    x
}
fn main() {
    println!("{}", count_down(std::hint::black_box(5u64)));
}
```

This is a Forge defect, not a crabc or XSH defect. It is not filed in Forge
yet. LLVM is therefore the labeled codegen of record above. A Forge build
that allows the fallback (`--no-store`, same owned inputs) also ran. Its
timing log routes 244 units through Forge and 10 through LLVM. The LLVM units
are the 7 proc-macros, the host `proc_macro2` and `thiserror` libraries, and
`graviola`, the one target unit that fell back. That crabc `xsh` is
`0468449a331964edebccad6610bcf959fc0083e7fac8f6927a8fecae0c83291d`
(25,843,816 bytes, static PIE), and its `xsht` is `8ff9786b…`.

### Behavior

The rows are the [selected rows](#selected-replay-and-measurement-rows). They
ran in the arm64 test image as uid 1000, from a git checkout of the XSH pin,
with a per-variant `HOME`. Each variant's `xsh` and `xsht` shared one
directory. The core cases ran `core_bench` with five repeats; each run must
match its oracle. Timings are waived and not reported.

| Row | crabc (LLVM) | musl control (LLVM) | crabc (Forge with fallback) |
| --- | --- | --- | --- |
| Startup script | PASS: `ready\n`, exit 0 | PASS | PASS |
| SQLite example | PASS: `1 rows updated\nfeature = enabled\n`, exit 0 | PASS | PASS |
| `stdlib/sqlite.xsh` | PASS 20/20 | PASS 20/20 | PASS 20/20 |
| `stdlib/numeric.xsh` | PASS 5/5 | PASS 5/5 | PASS 5/5 |
| `stdlib/regex.xsh` | PASS 6/6 | PASS 6/6 | PASS 6/6 |
| `stdlib/process.xsh` | PASS 38/38 | PASS 38/38 | PASS 38/38 |
| `stdlib/fs.xsh` | PASS 29/29 | PASS 29/29 | PASS 29/29 |
| `stdlib/unix_process.xsh` | 31 pass, 1 FAIL, 2 NOT RUN | same | same |
| `stdlib/unix_poll.xsh` | PASS 7/7 | PASS 7/7 | PASS 7/7 |
| Thread work-list case | PASS | PASS | PASS |
| Both network redirect cases (Perl present) | PASS 2/2 | PASS 2/2 | PASS 2/2 |
| Core wc, sort, awk, traversal, JSON (small) | PASS: every run matched its oracle | PASS | PASS |

Every variant fails the same `unix_process` case, and it is not a runtime
failure. `test_unix_write_fd_writes_one_chunk_and_reports_errors` calls
`test.error_kind`, and the `test` module exists only in an `xsh` built with
`native-tests`, which the distribution feature set excludes. The x86-64
replay records the same harness selection. The two NOT RUN cases need root
(`test_unix_credentials_transition_inside_namespace`,
`test_unix_identity_does_not_require_a_group_database`). No row shows a crabc
runtime defect.

Classified failures:

| Failure | Class | Repro |
| --- | --- | --- |
| `unix_process` `test.error_kind` unresolved | XSH harness selection | The row above, on any distribution-featured `xsh` |
| Forge rejects `cbnz x4,2 b` | Forge (system-assembler path) | The one-file binary above |
| `core` fails on SVE types in a checkout nested under crabc | Environment (Cargo config inheritance) | Any `-Z build-std` build under the crabc tree with `-C target-feature=-sve` |
| No static PIE without an explicit request | Owned-linker contract, expected | Omit `-C link-arg=-static-pie` |

The devbox's balloon held about 22 GiB at the start. With Forge's
memory-aware scheduler, the first build waited on `MemAvailable`.
`FORGE_SCHEDULER_MEM=0` let the guest reclaim the balloon by its
deflate-on-OOM path. No build ran out of memory, and the ctrs VM settings were
not changed.

[xsh]: https://github.com/laputa-systems/xsh/tree/120482655f235559b9ac030b0689c06cc7f9fa03
[asterinas]: https://github.com/laputa-systems/asterinas/tree/1b328a52a952e491095ba6634916c790b4ac78c2
[forge]: https://github.com/laputa-systems/forge/tree/aaf861b4359779e39baf840737882b4073bbb10c
[forge-frg1]: https://github.com/laputa-systems/forge/pull/5
[forge-frg2]: https://github.com/laputa-systems/forge/tree/main/work/tickets
[forge-fixed-release]: https://github.com/laputa-systems/forge/releases/tag/release-f69f189183dca49437143aad9144c8ffb0cbc62e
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
[xsh-replay]: https://github.com/laputa-systems/xsh/tree/5cfbcda1b38030662a7b9135a9b4e225c169f90a
[asterinas-main]: https://github.com/laputa-systems/asterinas/tree/dd6cc02a3207f7ca92dd5cbd748c96671f5a4f0f
[xsh-test-image]: https://github.com/laputa-systems/xsh/blob/5cfbcda1b38030662a7b9135a9b4e225c169f90a/dev/images.lock
