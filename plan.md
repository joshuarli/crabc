# crabc plan

> **2026-12-12 native campaign:** [the roadmap](docs/roadmap.md) is the governing
> owner direction. The historical F0–F3 compatibility contracts below are
> retained for old evidence and validator migration only; they do not authorize
> new parity work, fixed allocator-port completion or release promotion.
> Retained semantics, safety and raw evidence still apply. New native
> acceptance is consumer-driven; see the roadmap.

This is the retained F0–F3 plan for historical validation. The owner's 2026-11-12 direction governed that campaign:
**finish the selected feature surface first, waive every performance and memory
budget until then, and run a continuously replenished parallel campaign.** It
supersedes the S0–S5/R2–R4 scheduling rules and serial defaults in shared campaign
skills. Parallel implementation gives way to bounded F2 closeout when the feature
queue is closed. Status takes precedence over general dispatch instructions.
Git retains the earlier plans; do not maintain a second handoff or log.

## Status and first action

**F2 accepted 2026-12-01 (D25 dual-native correctness milestone).** The tested
commit is `61f6b56faaa6843c4baab9c5b8eb4b9915141042` on `candidate/arm-cand4`
(pushed; main plus the provisional declaration). Both native candidates
completed with `complete: true`, `fresh: true`, all 86 steps and all seven
correctness gates (`compat.abi-differential`, `compat.posix-process`,
`compat.resolver-network`, `compat.loader-corpus`, `consumer.rust-std-lto`,
`consumer.source-build`, `capability.accounting`) at that SHA. The chain is
`complete_profile: true` with `complete_chain: false` only because
`performance.release` is deferred under D23.

| Native | Product source sha256 | Candidate evidence |
| --- | --- | --- |
| x86-64 | `9a45af5c…7ab573a2` | threadripper `~/repos/crabc/.work/wt/x86-cand4`: `.work/x86_64/feature-complete/summary.json`, chain `.work/x86_64/qualification-receipts/chain-capability.accounting-1796092838498176602-cqfaoeee/receipt.json` |
| AArch64 | `0cbf0956…b79f1ef9` | ctrs devbox `crabc:/work/crabc/.work/wt/arm-cand4`: `.work/aarch64/feature-complete/summary.json`, chain `.work/aarch64/qualification-receipts/chain-capability.accounting-1795996593825193046-hlmkeq6n/receipt.json` |

The x86 run recovered once from an orchestration kill at step 41; steps 00–40
resumed at the same revision, step 41 reran with its interrupted output set
aside, and the final summary is `fresh: true`.

Core images: x86-64 `sha256:b243d937…`, AArch64 `sha256:7b7cd03d…` (the
2026-11-22 build of `6161b069d`, rustc `nightly-2026-11-09`).
`capability.accounting` reports all 223 frozen capabilities
implemented-foundation; the ledger validates 26 families with 25
foundation-verified and only `performance.release` planned
(`promotion_ready=False`, `public_support=False`). Installed products cover
static ET_EXEC, static PIE, dynamic PIE/non-PIE, the owned static and dynamic
sysroots, hardened CRT/interpreter products, Rust std/LTO and the Lua source
consumer. Compatibility and hardened are the two selected product contracts;
the hardened link interface rejects non-PIE requests. Tested platforms are
native Linux x86-64 (threadripper, kernel 7.2.9) and native Linux AArch64 in
the ctrs devbox, both with 4 KiB pages; 16/64 KiB page conditions remain
untested. Intentional differences stay in
[COMPATIBILITY-PROFILE.md](COMPATIBILITY-PROFILE.md) and the
[allocator known differences](compat/allocator/known-differences.md).
Unresolved and not claimed fixed: CRAB-6 (unreproduced fork-child timer wait
failure; a required-behavior recurrence still blocks), CRAB-11's `getset`
progress proof (pinned musl stalls identically in the VM), CRAB-24 (the Rust
allocator drops C's `EFAULT` report), the x86 allocator M2 receivers below, and
CRAB-9/CRAB-10 debt. Historical F2 holds from `8fb1553b6` (permission-held
fixtures, access refusals, CRAB-5/CRAB-6 observations) remain preserved; denied
actions were never retried and no hold is claimed fixed. Performance
qualification is deferred, not passed, and public x86 promotion is not claimed.

Next phase (authorized 2026-12-01): the downstream consumer is accepted and F3
has started its rebaseline; see the post-F2 paragraph below. F2 itself stops
here.

**Post-F2 next phase (authorized 2026-12-01).** Downstream consumer accepted:
zlib 1.3.1's `example` and `minigzip` build through the installed static
sysroot on the accepted product (product source sha256 `9a45af5c…7ab573a2`;
archive sha256 `9a93b2b7…b72df23`; round trip `2312394b…3a415e9`) and pass;
the retained report is `.work/x86_64/downstream-consumer/run-1/report.json` in
the consumer checkout. The runner and its four archive-boundary tests are on
main. The F3 rebaseline updated the native fixture profile to pin the
current Cargo configuration (`eacb05ac4`, `8ae3f253b`) and the pinned
Rustybench/Rustix inputs are prepared. The perf-c implementation smoke passes
execution for all 114 rows but 38 rows fail its CPU gate, led by
memmem/strstr (1.85–1.96x), strlen (1.32–1.38x), `dlsym_1024` (1.31x),
`dlopen_graph` (1.26x) and startup (1.21x). The first full-budget C attempt
on Threadripper refused admission under the
host-load policy. Lisa is now the designated x86 measurement host.

F3 continues on `main` after integrating `lane/f3-opt`. The results below
refer to the lane's installed product unless a later revision is stated.
Lisa's installed dynamic build passed
the pinned-musl `strstr` differential, including guard pages and early
matches. The native facade smoke and `./scripts/dev-x86_64.sh perf-native-test`
passed on Threadripper after the reader was aligned with the toolchain already
in the pinned image. F3 still needs a current correctness receipt, a complete
three-attempt C roster, a full native-facade report, and the eight-gate full
candidate. On Lisa, the one-sample implementation smoke at `9980c8a19`
executed 114 rows with contended load snapshots. A separate pinned-image
`perf-c counts` run confirmed excess startup instructions. The follow-up
reuses the registered initial task ID at exit, retains admitted runtime
relocation writes, shortens the interpreter's RELR bitmap loop, and avoids
repeated C allocator option scans when the environment has no allocator
options. The pinned exit matrix and 163 loader tests passed. The installed
allocator matched the prior product for the default, mixed-case option and
secure cases. Pinned counts now pass for `dlsym_1024` and the focused aligned
64-byte copy. A follow-up on the same installed product on Threadripper
passed all 18 aligned and unaligned `strlen`, `memmem` and `strstr`
instruction rows at 64, 16,384 and 262,144 bytes against matched LLVM musl
(`perf-c counts`, using the corresponding `--row` names). The range of
instruction ratios was 0.25x–0.98x. These are development instruction
measurements. Startup (1.95x), constructor/destructor startup (1.94x), the load
graph (1.60x), and dynamic TLS growth (2.08x) remain above the 1.10x instruction
limit. Reproduce on Lisa with `perf-c counts`, the lane's installed dynamic
sysroot, a fresh work directory and `--row startup --row
startup_constructor_destructor --row dlopen_graph --row
loader_dynamic_tls_growth`.

The `perf-c counts` route now retains raw counter output and product/source
identity and uses the timed route's isolated peers for all seven network
rows. The four loopback rows passed the focused instruction checks. The
hosts and DNS instruction trials exceeded the deterministic spread.
For the fixed dynamic TLS row, `perf-c counts --row
loader_dynamic_tls_growth` ran 31 interleaved pairs and measured a one-sided
95% upper instruction ratio of 2.082x.
Replaying the release collector reports absent matched-LLVM instruction
evidence as a blocker. The attempt route still needs release instruction
collection and raw replay, including paired observations for
scheduling-dependent workloads.

The current-product `perf-c run --implementation-smoke` on Threadripper
replayed successfully at `3f93dbe5e` across all 114 rows. Exact raw trace
classification of musl's startup heap reservation admitted its two `brk`
calls and guard mapping as reductions. Startup passed the syscall gate
(marked 0/0, whole 8/11 candidate/reference). Across the roster, 76 passed
the syscall gate and 38 failed. These were one-pair diagnostics on a
contended host. Reproduce with the installed dynamic sysroot from this lane
and replay the resulting `report.json` with `perf-c check`.

The first `pthread_create` on the initial task initializes pinned C mimalloc
before publishing a worker. With automatic NUMA discovery its Unix primitive
probes five absent sysfs node paths in the TLS-growth fixture. The development
route records five extra `access` calls after allocator attribution, even
though the raw whole-process totals are 101 candidate and 128 reference. The
release collector compares the original scope totals and still rejects every
unclassified call or error difference. In the production smoke,
`allocator_64` made 14 marked calls against a reference of zero.
`memchr_guard63` made 14 against three. The latter calls C `mmap`, which
initializes the backend before reserving application mappings so the pinned
allocator's one-shot page map remains available. Both numerical failures
remain even with full syscall classification. See also the prior [instruction
attribution](docs/evidence/x86-d16-relocation-transaction.md).

Forcing inlining of `word_value` and `word_resolution` in the compatibility
product reduced startup from 136,804 to 134,314 retired user instructions
(1.95x to 1.91x against matched LLVM musl) and added 1,808 bytes of ELF
text. The experiment was left out of the correctness candidate. Reproduce
by adding `#[inline(always)]` to those two functions in
`ldso/src/x86_64_general_relocation.rs`, rebuilding the installed dynamic
product and comparing `perf-c counts --row startup` on one native host.

The earlier fresh native x86 correctness run on Lisa is pinned to `4e9a9935a`.
The static products passed. The dynamic qualification runner passed 231
cases over the installed, independent second build and extracted products,
which all had the manifest digest `b6f570b2…1c4d7a`. The correctness
profile remained in progress beyond that product milestone.

The integrated `main` source removes the duplicate private startup evaluator
and routes the runtime relocation tests through the installed loader's
`dlopen` relocation engine. The pinned x86 image passed 160 loader tests in
each of the compatibility and hardened profiles, the installed synthetic
loader suite, and the focused C and native-facade harness tests. Focused
matched-LLVM counts for this build remain above the 1.10x instruction cap:
startup 1.93x, constructor/destructor 1.91x, `dlopen_graph` 1.59x and the
TLS-growth paired upper bound 2.074x. Main needs its own fresh correctness
receipt.
Release qualification and public support remain open.

**M6 candidate `84a8b07b3`** (started
2026-11-24 ~07:20 UTC). It is main `529358665` plus the provisional
declaration; both dry-runs had 86 steps and no preflight blockers.
arm: that run was on another arm host and is not used in this phase; the Mac's
`crabc` machine had no M6 checkout on 2026-11-27.
x86 ran on threadripper and is not accepted. It kept product digest
`dea3c1bc…` and resumed across `origin/lane/d25-m6-candidate` (`84a8b07b3`),
`-candidate2` (`c976d3d6a`) and `-candidate3` (`33534c46b`). Step 71 failed
first (fixed by `70ee00219`), then step 84 at `capability.accounting` (fixed by
`858a98552`), then step 84 at `consumer.rust-std-lto` with `GateError: consumer
gate product cohort changed`. The cohort that
`owned_posix_family_execution.input_products` records includes
`source_seal.seal()`, Git revision and all, and `consumer_rust_std_lto.py`
compares the whole cohort. The recorded and recomputed cohorts differed only in
`/evidence/source/revision`. This CRAB-21-class reader defect is still on main (CRAB-25).
It rejects a same-product resume after a harness-only commit; a fresh run at one
SHA does not reach it. The summary has `complete: false` and `fresh: false`.
Main's product digest is now `c65ca3f7…`, so the next x86 candidate needs a new
cohort. The run records are on `archive/crabc-x86-scratch`.

On 2026-11-27 arm was re-pinned back to
`sha256:7b7cd03d19a2e65ea35addb5358bcb849dd935e8cb717581e42233356d40d683`, the
2026-11-22 build from `6161b069d` (rustc `nightly-2026-11-09`, commit
`5b7b37aef`). It survives in the Mac's ctrs `crabc` devbox, moved from the OrbStack
machine with `docker save`/`docker load` on 2026-11-28; the interim
`7ac9c379…` pin was built on another host that this phase does not use, so arm
evidence collected in it is not admitted. The devbox is Alpine 3.23 with 16
CPUs and 28 GiB; the clone and `.work` live on its ext4 `/work` volume (67M
inodes), and its Docker Engine keeps its data root on a second ext4 volume.
Nothing is accepted.

| Step | Done on x86-64 | Still needs native arm64 |
| --- | --- | --- |
| M1 | Toolchain check, current-pin docs and `campaign-status`; check passes | Integrated: manifests collected natively, CI runs the check, readers pass under the new pin |
| M2 | Canonical CI image, readers migrated, recipe deleted, bounded smoke | CI now runs the M1 check |
| M3 | Integrated with the AArch64 no-alloc `Buffer` import fix; no_std profiles and process/signal tests pass | Done in the rebuilt image: no_std profiles, process/signal tests, `verify_signal_process.py --readelf readelf --objdump objdump`; CRAB-12 closed |
| M4 | Futex-backed TSD and worker-registry locks; static FIFO reproducer fails before and passes after, and passes again after the arm port | Reproducer ported and runs; arm proof invalid in the VM (see CRAB-11); the x86-only TSD producer has no arm route |
| M5 | Three readers accept same-product resume; x86 producers pass | Resume tests pass on arm; static product and signal legacy alias producers pass; the dynamic product, including classic netdb, passes under the new pin; five older arm fixture failures remain in `test_compiler_helper_evidence.py` and 40 in `test_owned_posix_product_evidence.py` (x86-only fixture identities) |

Arm64 sequence:

1. Create the devbox using [CRAB-8 host setup](docs/rfc/CRAB-8-linux-aarch64-feature-completion.md#host-setup-ctrs-devbox).
   Keep the clone on the VM's disk and `.work/aarch64` on ext4 with about 40M
   inodes. Install Docker Engine inside the VM, and never use a macOS bind mount
   or emulation.
2. Confirm `docker image inspect sha256:7b7cd03d19a2e65ea35addb5358bcb849dd935e8cb717581e42233356d40d683`
   succeeds. The arm image is not reproducible, so a rebuild with another ID is
   a re-pin that changes the frozen inputs: stop and ask the owner before
   adopting it.
3. M1: collect actual tool identities from that image and repair
   `owned_resolver_alias_image_inputs_aarch64.json`,
   `owned_resolver_network_image_inputs_aarch64.json` and
   `owned_classic_netdb_image_inputs_aarch64.json` together. No dedicated
   collector command exists. Never copy x86 values. Run their readers, then
   confirm `python3 -B compat/x86_64/source_image_toolchain_check.py` changes
   from exit 1 to exit 0. Add it to `.github/workflows/ci.yml` between
   `make test` and the fetch/smoke step.
4. M3: rebase `lane/d25-m3` on main, run the exit proof above, integrate and
   close CRAB-12. `compat/crabc-rs/coverage.toml` is a frozen input and keeps
   its stale atfork entry.
5. M4: build an owned static sysroot, then run
   `compat/pthread-stress/run_tsd_fifo_progress.sh --sysroot <sysroot>` with
   `CAP_SYS_NICE`, plus the pthread producers. Dynamic routes such as
   `owned-dynamic-pthread-exit` and `owned-dynamic-fork` need
   `CRABC_X86_64_CORE_IMAGE` or `CRABC_AARCH64_CORE_IMAGE` set because the
   dispatcher does not call `ensure_image` for them.
6. M5: run the owning arm producers and readers for `6161b069d` and `9c8056050`.
7. Before the candidate, re-collect `compat/x86_64/native-abi-exports.json` from
   a validated collection, because anonymous hashes change with any libc change.
   Check `native-abi-exports-aarch64.json` natively. Never refresh frozen
   AArch64 inputs to absorb drift.
8. M6 at one SHA on both hosts, then M7. The x86 run needs this Linux host or
   another native x86-64 host.

x86 sequence, on a native x86-64 Linux host. Threadripper's `.work/` was
deleted on 2026-11-28. Resuming needs only `origin` and the external inputs
named here.

1. Clone `git@github.com:joshuarli/crabc.git`. On Ubuntu 24.04,
   `scripts/setup-dev` covers steps 2 to 4.
2. Run `docker image inspect sha256:b243d937bf906259565a2e3e1b4162a6d1162a5209405995b12a62a9beccd394`.
   Threadripper's Docker tags it `crabc-core-evidence:pinned-x86_64`, and
   `~/crabc-x86-image/image.tar` there is its OCI archive
   (sha256 `c8df84c2…`) for `docker load`. If it is missing, `./scripts/dev-x86_64.sh image` rebuilds
   it from `docker/image/sources.lock.json`. 147 inputs come from the
   `core-image-inputs` release mirror. The eight Rust `nightly-2026-11-09`
   archives come only from `static.rust-lang.org`. Only one build, on
   2026-11-22, has produced this ID. A different ID is a re-pin of a frozen
   input: stop and ask the owner.
3. Alpine `v3.24/main` has dropped five pinned corpus archives. Restore them
   from the mirror by digest; `fetch_x86.py` rechecks every pin:
   `python3 -B -c 'import tomllib,urllib.request,pathlib;d=pathlib.Path("compat/corpus/.cache/apks");d.mkdir(parents=True,exist_ok=True);[urllib.request.urlretrieve("https://github.com/joshuarli/crabc/releases/download/core-image-inputs/"+h,d/n) for n,h in tomllib.load(open("compat/corpus/manifest-x86_64.toml","rb"))["archive_roster"].items() if n in {"libffi-3.5.2-r1.apk","pyc-3.14.10-r1.apk","python3-pyc-3.14.10-r1.apk","python3-pycache-pyc0-3.14.10-r1.apk","zstd-libs-1.5.7-r2.apk"}]'`.
   The other 54 still download from Alpine; 11 of those are not mirrored.
4. `git worktree add .work/wt/<name> -b <branch> origin/main`, then run
   `scripts/lanes/prepare-worktree.sh` inside it. It fetches and vendors the
   locked Cargo closures. It seeds `os-test@5e9456d5`, `libc-test@68edb8bd`,
   the Lua 5.4.8 archive, the Rust std/LTO vendors, the package corpus with a
   fresh signed index, and `.work/x86_64/inputs.json`.
5. Run the x86-only proofs recorded as pending above. Then build the M6
   candidate: main plus a regenerated provisional declaration (F2 closeout
   step 5). Its first check is
   `./scripts/dev-x86_64.sh qualification-candidate --work .work/x86_64/feature-complete --profile correctness --inputs .work/x86_64/inputs.json --dry-run`.

Recoverable from git: the M6 x86 checkout,
`git worktree add --detach .work/wt/d25-m6 origin/lane/d25-m6-candidate3`, and
the toolchain-bump snapshot that built the x86 image,
`git worktree add --detach .work/wt/rust-1100 6161b069d`. Neither keeps its
physical outputs; rerun to recreate them. Restore the small run records with
`mkdir -p .work && git archive origin/archive/crabc-x86-scratch | tar -x -C .work`.

Scratch: passing dynamic cases now keep digests and receipts instead of their
execution roots, cutting a run from about 15 GiB to about 4.3 GiB. Failed cases
keep everything. Loader-synthetic, package-corpus and DNS cases still keep their
roots because their readers replay them. Remove root-owned `.work` paths through
the pinned image before retiring a worktree.

Current environment facts (verify, do not trust): `rust-toolchain.toml` selects
`nightly-2026-11-09` since `6161b069d`, which also rebuilt both core images
(`compat/x86_64/core_image.py`: x86 `sha256:b243d937…`, arm `sha256:7b7cd03d…` since the 2026-11-27 re-pin).
The 2026-11-21 cold-capsule and two-build reproduction results proved the earlier
`c689abaa…` image on the earlier nightly at `b82313a51`; they are historical and
prove nothing about the current pair.
Last accepted revision: `61f6b56fa` (F2, both native candidates). Last
integrated checkpoint before it: `5add38189` (x86-64 side of M1, M2, M4 and M5).
Last candidate `lane/a5-final8` `909d825dc` was stopped for wind-down (x86 at
step 03, arm at 01); not accepted, never resumed.
Hosts: x86 on native Linux ([development setup](docs/development.md)); arm in a
native arm64 Linux VM whose work directory is ext4 (nonzero statvfs `f_files`,
roughly 40M inodes; btrfs breaks it), never macOS Docker or emulation.
Uncommitted orb leftovers stay on `park/orb-*`, never integrated.
Superseded and parked candidates: `lane/a5-final`–`final8`, `lane/a5-pnative`,
`lane/f2-fresh-final`–`final7` and the F2 repair/proof branches; unpicked commits
on earlier `lane/a2-*`–`a5-*` branches were never integrated. Deleting any needs
`-D`, the owner's call.
Debt outside D25: CRAB-9 and CRAB-10 apply only as local repair rules. CRAB-6
stays open. Earlier F2 holds (permission-held fixtures, access refusals,
CRAB-5/CRAB-6 observations) are recorded at `8fb1553b6`; preserve them and never
retry denied actions. Performance stays deferred; F3 needs its own
authorization, and the next phase is proposed in the acceptance above.

## Owner direction 2026-11-27

The owner reopened all work that can run on the Apple Silicon Mac, in parallel:

- **Allocator:** Rust port development and correctness qualification under
  [Allocator work](#allocator-work).
- **Linux/AArch64 feature completion:** every remaining
  [CRAB-8](docs/rfc/CRAB-8-linux-aarch64-feature-completion.md) and D25 AArch64
  obligation.
- **macOS backend:** [CRAB-7](docs/rfc/CRAB-7-macos-libsystem-backend.md),
  D0 through D3, with the owner's decisions recorded there.

Linux work runs in the ctrs arm64 devbox with Docker Engine inside it
([host setup](docs/rfc/CRAB-8-linux-aarch64-feature-completion.md#host-setup-ctrs-devbox)). The macOS backend builds and tests natively on macOS.
Never use the Mac's own Docker engine, a macOS bind mount or emulation. Work in
fresh worktrees from main, never in the M6 candidate checkouts.

The end state of this phase is all Mac and arm64 work complete on main. The
owner then finishes the remaining roadmap on a native x86-64 Linux host: the
x86 side of D25 and the dual-native candidate at one SHA, M7, and any x86
allocator qualification or promotion. Until then, x86-only proofs are recorded
as pending, not run or substituted. The owner holds the open decisions in this
phase's scope and has delegated them to the coordinator: settle them, record
each in its owning document and continue.

### Mac and arm64 phase progress

Owner direction 2026-11-28: dogfood the owner's ctrs engine
(`~/repos/ctrs`) instead of OrbStack for the arm64 VM, and implement the ctrs
features this work needs (CTRS-17 to 20). The relay scripts are
`scripts/lanes/vm-run.sh` and `vm-lane.sh`; the next arm candidate runs on
ctrs.

Host: the ctrs devbox `crabc` with the clone and lane worktrees on its ext4
`/work` volume ([host setup](docs/rfc/CRAB-8-linux-aarch64-feature-completion.md#host-setup-ctrs-devbox));
arm image `sha256:7b7cd03d…`, all 18 arm manifest tool hashes verified in it.
The arm allocator unit suite passes there (1634 tests, `4e9279e5a`).

Integrated: arm re-pin `be0b2ec70`; aarch64 corpus closure re-solve
`db3eb2f5a`; relay scripts `ae2c95b34`; M5 arm evidence fixtures and the
compiler-helper reader `daa754630`; corpus runner fixtures `48f3e33b4`;
CRAB-11 lock-free current-thread TSD `4b6de3e7c`; the allocator engine
converged onto one route for both arches `b57623927` (1,626 lib tests and
every native target pass on AArch64; the cfg-expanded x86 source differs only
by moving `PageSize` and deleting the dead asymmetric fence).

Also integrated: the allocator harness on AArch64 through M1 `759bbfaf3`
(native arm evidence image, unit, native integration, M1 producer and reader;
the normal-engine audit now builds the fat-LTO `dist` profile it documents,
which also repairs the x86 check left stale by `6161b069d`); the M2 bitmap
differential per architecture `a20fa89b2`; CRAB-7 D1 `70802121a`.

Open in this phase: allocator M2 and later milestones. M2 is incomplete on
x86-64 as well: VM primitives, arenas, initialization and fault seams keep
remaining conditions in their x86 fragments, and M3 requires a complete M2.
This is engine fidelity work, closed component by component with native
AArch64 C/Rust evidence and recorded as pending for x86.

CRAB-7 is complete: D1 `70802121a`, D2 `53da80782`, D3 `ff334bb8f`; the macOS
facade runs 395 native tests, the Linux suite (852) and the rustdoc public
API are unchanged, and the RFC records decisions 1–9 and the final module
table. Its x86-64 tests run in the x86 phase.

Arm candidate: the baseline at `db3eb2f5a` passed 60 of 86 steps and exposed
four harness defects, now fixed on main: VM worktrees outside the clone's
`.work` (`e504dc870`), no arm re-collection for the reviewed anonymous export
rosters (`c661da885`, since replaced; see candidate 3), toolchain-hashed
binary128 helper names (`7825f0851`, `fd1916f19`) and label-based helper
transfer matching (`6b0f6e5f9`, a product-tree change that ended the
baseline). The next run at `6b0f6e5f9` passed 61 steps and found a real
runtime defect: AArch64 `__divtc3` called compiler_builtins' Rust-ABI
`__rust_divtc3` as C, crashing complex `long double` division
(`ae60e0f8b`), plus two stale compiler-helper reader checks (`b24656ac5`,
`e367a4188`). Candidate 3 at `e367a4188` passed 56 steps and stopped at
`abi-evidence` (step 57): `static_archive.extra` +475/-494, every name an
`anon.<hash>.<n>` constant and no named export changed. Those hashes change
with any product-source change on both arches (x86 refreshed 407 by hand in
`41997cf6f`), so the static export check now ignores `anon.` names as it
ignores `_R` names; the shared-library export check still gates every dynamic
export. Candidate 4, the first on ctrs, runs at `3976806d0` in the devbox
clone's `.work/wt/arm-cand4` (log `.work/wt/arm-cand4-run.log`; dry run 86
steps, no preflight blockers). Its `dynamic-products` step exposed four ctrs
guest gaps, each fixed in ctrs with a `tests/kernel-features.sh` check: a seed
missed by hand-copying (use `prepare-worktree.sh`), `/proc/<pid>/task/<tid>/children`
(`170f165`), and `process_vm_readv`, `PR_GET_TID_ADDRESS`, kcmp, userfaultfd,
dnotify and loop devices (`0a2aff8`). The fourth run failed one case once:
the pinned musl `aio` submit-handoff probe exited 26 (an attempt child ended
neither 90 nor 91, so its `alarm(2)` likely fired) in the `extracted` tree only.
It passed in the other two trees and in 160 reruns (100 idle, 60 under 24 CPU
hogs). Suspected cause: a VM stall from host memory pressure while five VMs ran
(9 GB of Mac swap in use). The idle OrbStack machine was stopped and the step
resumed. A recurrence needs root-causing before acceptance. The fifth run passed
76 steps, including the aio case, and stopped at `rust-std-lto`: all 13 gates
failed because the pinned nightly passes `-mfix-cortex-a53-843419` on every
aarch64 gnu-cc link, which the owned Rust link refused (`cd162175f` admits
it). That file is product source, so candidate 4 restarted on fresh work at
`cd162175f`, on an engine rebuilt at ctrs `e40865c` (wire protocol 10).
Its resumes then cleared step 84 gate by gate: the static C ABI differential
now runs natively on aarch64 (`1fa0d953d`); the candidate branch
`candidate/arm-cand4` carries the provisional chain declaration (`bca2cc46f`,
pattern `5be77042f`); rust-std-lto compares its cohort by product, not
revision (`bcafae7c6`, CRAB-25); ledger receipts resolve below the native
work root (`f1fa87aa3`). POSIX, resolver, loader, rust-std-lto and
source-build gates passed on resume. Capability accounting then rejected
family evidence bound to the pre-declaration ledger, as designed, so a fresh
run started on `candidate/arm-cand4` at `4ecbfaf51`. Lua evidence is bound to
the revision, so any harness commit reruns its four steps. That fresh run passed
83 steps and stopped at capability accounting, which rejected the c-abi-compat
assessment: the c-abi-compat and text family readers still passed the
unmapped `.work/x86_64` path to their admission readers (`24ab6c549`). Merged
as `cb88207ac`, the ledger validator passes natively on the retained evidence;
a resume then passed the six other chain gates, and capability accounting
rejected the POSIX admission receipt as changed. A fresh run started at
`cb88207ac` on 2026-11-29. It passed steps 0–84, the whole qualification chain
included, and failed step 85: `parity-ledger` replayed receipts on the host,
where the Lua report's pinned oracle compiler path does not exist. Step 85
now replays them in the pinned image through the dispatcher (`db31816bd`),
proved on that run's evidence in the image (26 families pass). Step 85
repeats step 84's gate check but stays, so the 86-step rule is unchanged. A
fresh run started at `61f6b56fa` on 2026-11-29; one resume at that revision
replaced a capability-accounting gate timeout under host load.

**AArch64 M6 result, 2026-11-30: complete.** `candidate/arm-cand4` at
`61f6b56faaa6843c4baab9c5b8eb4b9915141042` (product content sha256
`0cbf0956…79f1ef9`) finished all 86 steps with `complete: true` and
`fresh: true`, profile `correctness`, no preflight blockers. The
qualification chain passed all seven active gates (abi-differential,
posix-process, resolver-network, loader-corpus, rust-std-lto, source-build,
capability.accounting); `performance.release` is deferred under D23, so the
chain reports `complete_profile: true`, `complete_chain: false`. Evidence is
in the devbox clone `crabc:/work/crabc/.work/wt/arm-cand4`: summary
`.work/aarch64/feature-complete/summary.json`, chain receipt
`.work/aarch64/qualification-receipts/chain-capability.accounting-1795996593825193046-hlmkeq6n/receipt.json`.
This was the AArch64 half of M6. The native x86-64 half completed fresh at the
same SHA on 2026-12-01, so F2 is accepted at `candidate/arm-cand4`; keep that
pushed branch fixed as the tested commit.

Allocator M2 on AArch64: all eight components run natively with no C/Rust
mismatch; bitmaps and recursion are complete (`f9d27ec12`). `0dbeffd7e` closed
the arena unown and unabandon interleavings by page-protection pauses at the
exact source access on both sides, made both concurrent-reserve tests
deterministic, and narrowed the VM conditions to source facts. Still open and
not host-limited: the VM reserve/commit/purge/reuse callers, explicit
reservations beyond the compared trims and the narrowed hint, THP and
statistics rows; installed-product initialization, the process-body callback
interval (the engine admits no pre-startup callback) and the M7 error-site and
statistics differentials on arm. `540c445df` added arm receivers for
`mi_subproc_new` failure cleanup, thread-local key and slot-table refusal,
ambient detection, deferred-free callbacks and repeated process
initialization; the slot-table receiver records that Rust drops C's `EFAULT`
report (CRAB-24). The arena unown retry for unmapped and OS-list pages
closed with an arm64 hardware-watchpoint pause (`6785d275c`), and the OS-page
prefix trim has a receiver (`69425dba9`); arenas now keep only host-limited
conditions. Pending for x86: the interleaving and prefix-trim receivers, the
two concurrent-reserve fields, and an x86 route for the unown-retry pause
(x86 data breakpoints trap after the access).

Blocked here: allocator conditions that need hugetlbfs pools, physical NUMA
nodes or 16/64 KiB pages, and the CRAB-11 `getset` SCHED_FIFO progress proof
(pinned musl stalled in the OrbStack VM as often as crabc, 3 of 6 each). ctrs
lane `guest-kernel-features` is adding hugetlbfs pools, NUMA emulation and a
16 KiB-page kernel and diagnosing SCHED_FIFO (CTRS-17 to 20); 64 KiB pages need
non-Apple arm64 hardware.

## D25 dual-native milestone

**D25 — owner decision, 2026-11-23.** It replaces the A5/F2 resume handoff and
extends F2 acceptance to both native architectures at one SHA. F2 closeout steps
1–6 still govern each candidate. Use "integrated checkpoint" for reviewed code on
main and reserve "accepted" for completed qualification. M1–M5 are independent
lanes unless noted; integrate coherent reviewed batches and continue without
waiting for steering when the next step is clear.

| Step | Work | Exit proof |
| --- | --- | --- |
| M1 — environment | Collect actual tool identities from the current pinned native arm image and repair the three stale arm manifests together, keeping their independent expected identities and hash checks (never copy x86 values or relabel old outputs). Run their product and resolver readers natively. Add one small structured check, for both arches, that the current toolchain's expected compiler path appears in every active relevant source-image manifest; native collection still establishes the hashes. Reconcile `docs/development.md` and `campaign-status` with the current image/source pair. Then freeze toolchain, images, profiles and dependencies for the acceptance window; batch any later change a demonstrated correctness blocker forces. | Manifest readers pass natively on arm; the new check fails on the old manifests and passes on the repaired ones; setup docs name the current pins and label the old capsule historical. |
| M2 — CRAB-22 | Move `ci.yml`/`lint.yml` to `docker/image/build.py` + `sources.lock.json` (or its verified pinned result) with cache reuse, migrate every remaining `Dockerfile.x86_64` reader (parity ledger, header/ABI inventories, `owned_posix_native_execution`, `parity.toml` `source_owners`) in the same change, then delete the recipe once it has no consumers. Keep the fast host builder/dispatcher tests. Add a bounded native installed-product smoke (existing runners, selected static and dynamic behavior). It runs M1's consistency check and claims only that; it never stands in for the seven-gate milestone, and CI does not run the full chain. | `rg Dockerfile.x86_64` finds no active consumer; CI catches the old manifest mismatch and runs real installed behavior. |
| M3 — CRAB-12 | Adapt `lane/crab12-facade-atfork` `e41d722fe` (unverified material) to current main. Remove only the AArch64 facade `process::fork`, `process::register_atfork` and their registry. Keep the documented unsafe raw fork, prepared-exec (errors, cleanup, `Child` ownership), libc C `fork`/`pthread_atfork` and existing state-repair and callback-ordering coverage. Docs and coverage references name the current shared C owner; keep arch-specific qualifications where APIs still differ. `!` subject plus `BREAKING CHANGE:` footer. Do not reopen the bridge design or treat this as license to shrink other obligations. | `scripts/lanes/rust-check.sh` focused builds and crabc-rs process/signal native tests on both arches, plus `compat/crabc-rs/verify_signal_process.py` in native arm64; then integrate and close CRAB-12. |
| M4 — CRAB-11 correctness | Separate TSD contention cost (deferred under D23) from progress. Build a bounded native reproducer: controlled affinity and `SCHED_FIFO` priorities, external watchdog, waiter spinning on `SELECTED_TSD_LOCK` while the preempted owner shares its CPU. If reproduced, fix the progress mechanism with the smallest correct design after reading the pinned musl oracle and current ownership; preserve key deletion, destructors, fork interaction and worker-mapping lifetime, and rerun the affected pthread producer. If the environment cannot run it (for example no `CAP_SYS_NICE`), record exactly which proof is missing and keep CRAB-11 open as a correctness item. Unrelated lock optimization stays out. | Reproducer fails before and passes after the fix under the watchdog, plus the pthread producer; or a recorded missing-proof statement. |
| M5 — CRAB-21 and product boundaries | Finish the reader paths (`owned_resolver_alias_contract_reader._source_identity`, `owned_resolver_family._validate_admission_sources`, `compiler_helper_evidence._source_seal`/`_aggregate_record`) that reject a same-product development resume only because the Git revision moved, using the existing source-seal/content-identity model. Keep the checks on product content, tool/image identity, inputs, retained outputs, clean source and changed-during-collection. Test both a permitted harness-only revision change and a forbidden product or evidence-input change. Development reuse stays `fresh: false`. Separately run the owning installed-product producers and readers for the recent toolchain (`6161b069d`), symbol-localization and linker-fixture (`9c8056050`) repairs; a unit fixture alone does not close them. | Both resume cases behave as stated in the owning readers; the named producers/readers pass natively. |
| M6 — candidate | After M1–M5 pass their focused producers, build one clean candidate from main plus the provisional declaration (F2 closeout step 5; regenerate it rather than reuse `5be77042f` if the ledger moved). Inspect the actual dry-run for blockers; capability totals and provisional declarations are readiness inputs only. Run all seven correctness gates natively on x86-64 and AArch64 at the same SHA with full product-mode, hardening, ABI, Lua and Rust std/LTO/unwind obligations and the accepted page-size limit and gaps. On failure: classify (runtime, test/oracle, reader/publication, environment), one owner plus independent review, prove through the smallest test and the owning producer/reader, resume unchanged products only where contracts allow, then one fresh run after all known repairs. Keep healthy checkouts and environments fixed; never run full candidates to discover whether a local fix worked. | Both native summaries report `complete: true` and `fresh: true` at one SHA with complete gates and accounting validated. |
| M7 — report | A status-only commit records the tested commit, both image IDs, both candidate results and evidence paths, installed artifacts, supported linkage/hardening modes, intentional differences, unresolved observations (CRAB-6), tested platform/page-size coverage and deferred performance qualification. It does not restart acceptance. Then propose, without starting it, the next phase: one real downstream consumer through the installed sysroot, followed by measured performance and memory work with the existing harness. | Status names accepted evidence; next phase proposed to the owner. |

Local repair rules during D25: when a lane touches a test family, replace its
redundant source-text mirrors with behavioral checks (CRAB-9); when repairing a
blocked producer, move duplicated architecture facts into `native_arch.py`
(CRAB-10). Keep useful ABI and dispatch checks. No whole-repository test
rewrite, rename campaign, provenance framework or new architecture. Allocator
and macOS backend work follow [owner direction 2026-11-27](#owner-direction-2026-11-27). CRAB-6: on recurrence use its existing diagnostics; never
widen the wait or call it fixed after unrelated green reruns.

## Goal and completion boundary

Finish the entire selected native Linux/x86-64 runtime in
[COMPATIBILITY-PROFILE.md](COMPATIBILITY-PROFILE.md) and
[docs/completion-requirements.md](docs/completion-requirements.md): C/POSIX
behavior, headers/ABI, direct Rust facade, loader/TLS, CRT/builtins/sysroot,
hardening and real consumers. Use the pinned C mimalloc backend. New work that
closes this already-selected surface is authorized; new platforms and unrelated
APIs are outside this campaign. The Rust allocator port and the macOS `crabc-rs`
backend proceed in parallel under
[owner direction 2026-11-27](#owner-direction-2026-11-27).

Feature-complete means all selected obligations have current behavioral proof
on both native x86-64 and AArch64 (D25),
all 223 capability mappings and 25 nonperformance family obligations are closed
(or any genuinely inapplicable case is justified within the existing profile),
and one clean integrated commit passes all seven correctness gates with a
`fresh: true` candidate summary. No selected-private placeholder, missing test,
known semantic failure, unavailable required proof or unbuilt product counts as
complete. Do not shrink the profile or relabel an unimplemented feature to reach
these totals. Ledger totals alone never establish completeness.

Feature completeness, performance qualification and public support are separate
claims. The seven-gate result explicitly defers `performance.release`; it never
implies a passing full chain, allocator-port completion or public promotion.
**Accepted F2 is the terminal deliverable of this campaign.** Report it and stop;
schedule F3 separately instead of silently extending the feature campaign.

## Sequence

| Phase | Work and ownership | Exit proof |
| --- | --- | --- |
| F0 — dispatch | Coordinator reads current status and makes file-disjoint assignments from the lane table; one integration owner seeds existing products and correctness evidence. Repair a shared harness problem only when it blocks a named feature test. This is a bounded startup step, not a new inventory project. | Every launched slice names its capability/failure, base revision, owned paths, real test command and expected behavior. Launch useful independent lanes immediately. |
| F1 — parallel feature closure | Implement missing selected behavior, fix existing failures and complete integration in parallel. Reconcile historical holds with admitted evidence before assigning work; reopen admitted behavior only for a concrete failure or missing obligation. Keep reviewers and an integration/check owner active; refill freed slots from actual remaining work. | Each slice passes its focused behavior/ABI/hardening checks on the integrated tree; update existing capability/family evidence only after it proves the claim. |
| F2 — feature-complete milestone | Follow [F2 closeout](#f2-closeout): reconcile the retained attempt, repair demonstrated blockers with focused checks, then qualify one fixed clean candidate. | All seven gates pass in one complete fresh run; `capability.accounting` closes the full selected surface. Record the accepted commit and evidence path in Status, then stop this campaign. |
| F3 — optimization and full qualification | Separate follow-up after F2, not an automatic next iteration. Rebaseline the completed runtime using existing `perf-c` and `perf-native` commands, resolve retained cost failures, and run a candidate with explicit `--profile full`. | Actual current-source performance evidence and all eight full-chain gates pass under the retained release contracts. Public support/promotion still needs its separate authorization. |

Run focused tests per slice and the affected family suite per coherent integration
batch. A long correctness run uses one clean snapshot while other lanes continue
on separate worktrees; its evidence proves that snapshot. Reuse intermediate
results only under existing product-input/source rules. Final F2 acceptance must
be fresh on the accepted integrated candidate. Never rerun the entire candidate
chain for every leaf edit or treat an old receipt as proof of changed code.

## F2 closeout

Follow the active candidate and phase named in Status.
The remaining task is to accept or reject the selected runtime with evidence,
not to open another feature inventory, proof framework or general review tour.
Useful independent blocker repairs may run in parallel, but there is only one
active acceptance candidate. Extra slots are optional when no independent
selected blocker remains.

1. **Reconcile the active candidate first.** Inspect its actual process state,
   `candidate.json`, summary, terminal chain receipt and last useful output.
   If running, keep its checkout, SHA, image, inputs and outputs unchanged.
   A missing or inaccessible summary does not establish failure. Classify a
   terminal result immediately. A complete result must have all 86 steps,
   seven passing correctness gates, strict receipt-backed parity validation,
   `complete: true` and
   `fresh: true`; counters or provisional declarations cannot replace them.
   Validate it under the owning readers before integrating its declarations.
2. **Name the actual blocker.** Separate runtime behavior, test/oracle defects,
   evidence-reader/publication defects and missing environment. Give each
   demonstrated failure one repair owner and independent review. Record its
   command, expected/actual result, source and evidence path in Status; do not
   reopen every family because one reader failed. Any failing required behavior
   stays blocking, including a suspected timing flake. Keep CRAB-6 unresolved:
   passing repetitions do not establish its cause or prove host noise. Use its
   existing diagnostics on recurrence instead of another blind stress campaign.
3. **Prove the repair before paying for a new full run.** Run the affected
   producer/case and its publication and owning gate reader in the environment
   used by final qualification; a helper unit test alone does not prove that
   boundary. Batch demonstrated repairs. Use the existing same-product-source
   candidate resume for harness-only development with unchanged product inputs.
   Continue through the remaining chain before another fresh attempt, subject
   to every existing input, output and reader check. If reuse is rejected,
   identify the exact reason and rebuild only what the contract requires.
   Never edit receipts, relocate physical evidence, force a stale reader or
   call a mixed-revision run fresh. Inspect the structured result:
   `complete: true`, `fresh: false` and exit 1 solely for revision reuse proves
   development completion, never F2 acceptance. Changed product inputs need a
   new cohort. Follow the existing
   [candidate contract](compat/x86_64/qualification-chain.md#one-command-candidate-run),
   not a new resume protocol. After two materially different failed repairs,
   apply P4 to the specific blocker before another acceptance attempt.
4. **Keep the verification loop practical.** CRAB-5's bounded repair is landed;
   its full-run speedup remains unmeasured. Reopen implementation or measurement
   only if current evidence shows verification overhead obstructing completion.
   Keep changed-during-collection rejection intact. Do not interrupt a healthy
   candidate, impose a numerical budget or start a harness rewrite.
5. **Freeze the acceptance candidate.** Finish the permitted diagnostic path
   and known repairs before a fresh attempt. Inspect the candidate's `--dry-run`
   output for blockers using the actual seeded inputs and intended work path.
   A dry-run exit of zero alone is not readiness. The candidate branch is the
   integration head plus one provisional declaration commit: the seven chain
   families in `compat/x86_64/parity.toml` set to `foundation-verified` with
   verified evidence, and the regenerated `aarch64_parity_inventory.json`
   (pattern: `5be77042f`). Without it, `prerequisite-families` fails step 84.
   That commit integrates only after its fresh candidate is accepted. Use the existing
   `./scripts/dev-x86_64.sh qualification-candidate --work .work/x86_64/feature-complete --profile correctness`
   with the actual `--inputs` file. A fresh attempt uses an isolated prepared
   checkout with the ledger's expected relative receipt paths; preserve earlier
   work directories. Keep the clean candidate SHA and inputs fixed; only that
   run may write its outputs. No rebases, status edits or concurrent writers in
   that checkout. A failure returns to its named repair, not an automatic
   `finalN` rebuild. Do not add unrelated
   features, audits or optimization while waiting for this result.
6. **Accept once and stop.** Record the exact tested SHA, product source digest,
   candidate/chain evidence paths, seven-gate result, 223 accounted mappings,
   25 closed nonperformance families, hold reconciliation and any unresolved
   observations in Status. Missing required proof keeps F2 open. A later
   status-only commit reports that tested SHA; it neither claims its own SHA was
   tested nor requires another full run just to record acceptance. Any change
   to product, test, gate or contract inputs needs the applicable checks and a
   fresh accepted candidate. Under D25 every step here applies to both native
   candidates at one SHA. Leave performance explicitly deferred, preserve
   unresolved observations such as CRAB-6 without claiming them fixed, and stop.

## Performance and memory waiver

**D23 — owner decision, 2026-11-12.** Until F2 is complete, all runtime performance
and resource-efficiency acceptance gates are waived, including:

- wall/CPU time, throughput, latency, startup/first-use cost and tail behavior;
- retired instructions, per-operation/whole-process syscalls and musl ratios;
- RSS, PSS, cgroup `memory.peak`, allocation counts, retained bytes and footprint;
- linked/code size and the old S0–S5/D17 numerical reduction budgets.

No before/after benchmark, quiet host, PMU access, cgroup delegation, matched
performance compiler or favorable ratio is needed to start, accept or integrate
a feature slice. No lane is assigned optimization, benchmark infrastructure or
cost-only cleanup while selected feature work remains. Optional existing
measurements are diagnostic, off the critical path, and never create work ahead
of a feature. Do not manufacture a green report: skipped cost gates are
**deferred**, and an observed regression remains an observed regression.

Memory safety, ownership, allocation-failure behavior, leaks caused by broken
lifecycle, bounded parsing, termination, race freedom and hardening remain
correctness obligations. Practical worker/build limits prevent exhausting the
host; they are scheduling controls, not product memory targets. A defect that
prevents a functional workload from completing is fixed as a correctness blocker.

The default qualification profile and ledger scope are `correctness`, with
`performance.release` explicitly deferred. Explicit `full` and the existing cost
readers remain available for F3; their thresholds and raw evidence are preserved.
The waiver does not silently pass them or authorize a release claim. The retained
[performance methodology](docs/design/performance.md) governs measurements when
used; it imposes no F0–F2 gate.

## Parallel execution

**D24 — owner decision, 2026-11-12.** Parallel work is the default for independent
selected features. Fill useful available slots within the actual harness caps
(current repository settings: 16 Codex threads, 24 Claude subagents; a hosted
session may expose fewer). Keep one coordinator/integrator, sufficient independent
review/check capacity, and a ready queue of component-sized implementation slices.
During F0/F1, do not cap the campaign at one writer or leave slots idle while
independent implementation, tests, failure reproduction or review is ready.
During F2, use only the remaining blocker/review/acceptance work above; do not
replenish from completed families or invent work to maintain agent utilization.

Use the existing `orchestrate` routing/tiers and worktree helpers; no new agent
framework, queue service or receipt schema. This owner direction overrides shared
skills' serial-first and performance-readiness scheduling defaults. The detailed
ownership map, initial workstreams, brief contract and resource policy are in
[docs/lanes.md](docs/lanes.md). Each writer gets an isolated worktree and exact
paths; shared manifests, dispatch, exports and product wiring have one owner.

A prerequisite blocks only work needing its unfinished interface. It does not
block independent implementation against an already-available owned interface.
Final family acceptance remains dependency ordered. Integrate small reviewed
slices continuously; replenish the queue after each completion, failure or merge.
Use one owner to repair a shared blocker while other lanes progress. If review or
builds saturate, move capacity to those stages instead of starting conflicting
writers. Track landed behavior and closed obligations, not agent counts or docs.

## Allocator work

Owner direction 2026-11-27 reopens allocator work. The selected backend stays
pinned upstream C mimalloc v3.5.0 (`[mimalloc]` in `compat/upstreams.toml`);
upstream C source remains unedited. Its crabc integration in `libc/` stays open
for selected feature work and correctness fixes: initialization, options,
lifecycle, wrappers, errno, fork/threads and failure handling. A focused
reproducer is sufficient; do not wait for an R1–R4 cost gate to authorize a fix.

The Rust port (`crabc-mimalloc/`) and the `compat/allocator/` harness, receipts
and milestones are open for development and correctness qualification on
Linux/AArch64 in the native arm64 VM ([host setup](docs/rfc/CRAB-8-linux-aarch64-feature-completion.md#host-setup-ctrs-devbox)). Before the first
port change, reassess its scope against the
[allocator obligations](docs/completion-requirements.md#native-allocator-obligations)
and record the result there. The port stays a faithful semantic port of v3.5.0
with the provenance in [`crabc-mimalloc/UPSTREAM.md`](crabc-mimalloc/UPSTREAM.md);
do not advance the pin. Alternate allocators stay out of scope. Native-default
promotion and backend selection keep their differential and performance evidence
requirements, so they wait for the x86 phase. Any optional cost observation
retains the `allocator-attributed` label. Old G2, A0–A5, M1–M10, T4, allocator
P0, O3/O4 and allocator C0/C1 branches stay parked; reuse their material only
through reviewed changes on current main.

## Runtime hardening

PIE, non-executable stacks, page-level W^X, effective RELRO, eager binding and
explicit library search rules stay mandatory under the selected
[profile](COMPATIBILITY-PROFILE.md#runtime-hardening-profiles). Each change runs
its area's behavioral protection and failure-path tests. Hardening work runs
alongside implementation; it does not wait until optimization.

## Rules for every agent

1. **Finish behavior.** Prefer the smallest correct implementation within the
   existing ownership model. Broad simplification or tuning is not a prerequisite.
2. **Keep correctness checks.** Never hide a semantic failure, shrink upstream
   workloads or disable hardening. D23 waives cost gates, not test assertions.
3. **Checks test behavior (D22).** Do not rebuild per-symbol ELF/receipt proof
   machinery. Keep caller-visible coverage and necessary ABI/purity boundaries.
4. **One writer per file set.** The coordinator resolves cross-lane edits; no
   worker invents a local substitute for another owner's shared interface.
5. **Native execution per architecture.** Under D25 both arches are in F2:
   x86-64 runs on native x86 Linux, AArch64 only in its native arm64 Linux VM.
   Never emulate either or refresh old baselines to absorb drift.
6. **Pins stay.** After D25 M1 freezes them, do not change `rust-toolchain.toml`,
   `compat/upstreams.toml`, the Alpine base digest or either pinned core image
   except as one deliberate batch forced by a demonstrated correctness blocker.
   Do not run the destructive `./scripts/dev-x86_64.sh image` rebuild as routine
   preparation.
7. **Repository work only.** No unrelated host changes, release or publication.
   The coordinator may commit reviewed changes to main under the owner's direct
   commit instruction; workers never commit, switch branches, stash or push.
8. **Honest status.** Required unavailable proof keeps the affected obligation
   open. A lane blocker does not stop other authorized lanes. A waived cost gate
   stays deferred, never pass.

## Standard procedures

### P1 — Change runtime code

Reproduce a bug with a focused failing behavior test; for new behavior, name the
missing contract and its oracle. Implement the complete slice, run the narrow
behavior/ABI/hardening checks, and hand the diff to independent review. The
coordinator verifies the integrated result. No performance measurement is
required before F2. Preserve cancellation, errno, TLS, ownership and atomics;
never trade correctness for speed or expedience.

### P2 — Measure a row

Deferred from required F0–F2 work. If a bounded diagnostic is directly useful,
use existing `perf-c counts`/`perf-native` machinery and the
[measurement contract](docs/design/performance.md), label unavailable/loaded-host
results honestly and return to the feature. Full performance campaigns wait
until F3. Do not stop feature workers to obtain a quiet measurement window.

### P3 — Remove a mechanism

Only when needed by the feature or to fix its shared blocker: find consumers
with `rg`, retain behavior in existing tests, and delete without stubs or a
parallel framework. Do not turn the feature campaign back into a reduction tour.

### P4 — Handle a blocker

Diagnose the exact failure. After two materially different unsuccessful attempts,
hand the bounded problem and raw evidence to an expert/reviewer or park it with a
retry condition, then refill the slot. A shared blocker gets one owner. Permission,
profile expansion or unbatched pin work remains out of F2 scope;
park only the dependent slice. A denied tool action is stopped with its exact
reason preserved; do not reroute it. No destructive cleanup on stop.

## Preserved decisions and holds

D23/D24 override earlier numerical cost/structure budgets, mandatory measurements,
R3-before-feature sequencing and restrictions on selected-feature parallel lanes.
They do not change these boundaries:

- **D25** extends F2 to both native architectures; D23/D24 still apply.
- **D1/D9:** allocator-attributed observations stay labeled, never hidden.
- **D2:** generated musl assembly and its generators stay untouched.
- **D4/D5/D14:** matched LLVM and quiet-host rules still govern any qualifying
  performance claim in F3; they do not gate F0–F2 work.
- **D20:** one definition of each `mem*` symbol in `libc.so`; self-relocation
  makes no `mem*` call.
- **D21:** hardening outranks cost. Its startup/loader/TLS concerns are deferred
  with all other cost work; no new owner-supplied CPU/memory bound is needed to
  execute F0–F2.
- **D22:** qualification tests caller-visible behavior; the allocator harness
  remains excluded from its machinery cleanup.
- `77e5dfc3` explicitly records closure of the October 25 C-ABI admission hold.
  Do not assign that admitted family as missing implementation; its current
  F2 aggregate must still pass.
- **Math reference (closed).** `7a8839caf`/`f3edf363c` admit exact corrected
  binary64 power identities and `f4aa674bf` bounds arm64 musl departures by
  named difference contracts with rejection tests. Preserve that fix and its
  tests; do not reopen it as an unresolved investigation. A new failing math
  case in a candidate is an ordinary blocker under F2 closeout step 2. Never trim
  the libc-test aggregate or invent an exception.
- Existing `archive/*`, `cohort/*`, `integration/*`, `lane/*`, `parked/*`,
  `proof/*`, `recovery/*` and `review/*` branches are not automatically adopted.
  Never merge parked allocator branches. New scoped lanes use reviewed current
  main; inspect existing work before any reuse.
- `git worktree list` is authoritative; never delete unique source, failed
  evidence or unresolved ignored files.

## Needs environment

Native product/correctness execution requires the pinned x86-64 and AArch64
images on native hosts and their existing fixtures/network capabilities. M4
needs real-time scheduling permission for its reproducer. If unavailable, preserve the exact command
and blocker, continue host-side checks and other independent slices, and leave F2
open. PMUs, a quiet host and delegated cgroup memory accounting are only F3 needs;
their absence cannot block feature completion.

## Non-goals

New architectures or non-Linux runtimes; Rust allocator-port
restart or backend replacement; new cryptographic/numerical algorithms; weaker
semantics, safety, hardening or tests; a new orchestration/validation framework;
whole-toolchain integration; public-support promotion without authorization.
