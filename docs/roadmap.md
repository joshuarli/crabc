# Roadmap

## Status

The owned x86-64 static and dynamic products now select `crabc-allocator`.
This selection is not completion of [CRAB-82](../work/tickets/CRAB-82.json):
native AArch64, XSH/XTTY, Asterinas, and installed recovery evidence remain
open. The dated sections below retain the decisions and evidence as recorded.

### Native runtime convergence, 2026-12-31

[CRAB-82](../work/tickets/CRAB-82.json) is P0. Ship the existing native
Crabc allocator and eliminate mimalloc and musl libc from the maintained
fleet's owned runtime closures. The pinned C provider remains a temporary
comparison during qualification. Stop investing in its tuning or Rust port.
Remove both implementations, their build paths and redundant adapters once
the native provider covers their callers. Preserve independent test cases.

Start with XSH and XTTY. Check each link and loaded dependency on both Linux
architectures, then qualify actual Asterinas consumers and installed recovery.
The [runtime gate](completion-requirements.md#owned-linux-runtime) applies
even when an archive or compiler target name still contains `musl`.
Existing ABI and distribution checks remain in force through cutover.

### Owned Linux sysroot, 2026-12-28

The owner reopened allocator adaptation and the Forge Linux sysroot work.
This authorizes those parts of N1 and N2 alongside consumer evidence collection.
Keep other investment decisions, production switches and the stopped fleet
mission separate. The [completion gate](completion-requirements.md#owned-linux-runtime)
now requires zero compiled C/C++ through the final executable.

The [private static allocator](../crabc-allocator/README.md#native-tests)
passed its fixtures as static ET_EXEC and PIE on native Linux arm64 and
x86-64, including allocation in a child forked from a threaded process.
That child reuses the partly free pages of the threads it did not inherit.
The seven exported arm64 inputs reproduced their hashes. With
[Forge's abort profile](https://github.com/laputa-systems/forge/tree/fc4b875da48a8196a74dbafa32cd00465631c576/scripts/linux)
the arm64 XTTY executable passed PTY, frame, headless and Sway checks.
The compiler ran on Darwin. Follow XTTY's `scripts/build-forge.sh` for
the consumer link. Keep this provider opt-in. Static startup installs TLS
before preinit. A preinit allocation survives constructor resize and use
by another thread. Pre-TLS malloc and dynamic loader ownership remain
outside this profile.

On XSH's startup, JSON, traversal and parallel map workloads the private
provider matches the shipping allocator in CPU time and peak RSS.
[XSH's optional idle hook](https://github.com/laputa-systems/xsh/commit/ee61662b2691424f60a3984e3d0d064e81c8face)
returned over half the resident memory after a burst on Linux x86-64
and arm64. The arm64 comparison used the pinned compiler's prebuilt
standard library. Qualify the distribution build separately once its
source build of core works on Armv8-A without SVE.
The static probes also recovered idle pages in a constrained Linux KVM
guest, including after the kernel killed a separate allocation probe.
The Asterinas guest still needs its own pressure and recovery checks.
The released archive still contains mimalloc.

1. **P0, Forge and Crabc.** Forge owns compiler selection, source-built std,
   feature selection and cache keys. Crabc owns CRT, libc, loader, compiler
   helpers and runtime ABI. Qualify abort without backtraces first. Compare
   clean and reused builds with the same inputs and deliberately change each
   provider. Require explicit failure on a missing provider or unsupported
   codegen. Keep LLVM as a labelled comparison only.
2. **P0, allocation.** Adapt [XSH's allocator](https://github.com/laputa-systems/xsh/tree/29e03d431bf5031b24408b0bde174b6e385ee957/crates/xsh-allocator)
   in Crabc. Follow the [allocator contract](#allocator-xsh-first-asterinas-aware)
   and reuse the allocator corpus. Cover C allocation and Rust System, alignment,
   overflow, errno, usable size, bootstrap, TLS teardown, remote free, threaded
   fork, loader ownership, OOM, reclamation and fragmentation. Compare XSH and
   XTTY workloads with shipping mimalloc before switching XSH to the same core
   and removing its copy. Retire the parked Rust mimalloc port with the C path.
3. **P1, runtime closure.** The [owned provider](../unwinder/README.md) passes
   its static recovery check on both architectures with LLVM and Forge. Extend
   the cleanup matrix to shared objects on AArch64 and to real consumers. Audit
   builtins and remove remaining foreign objects. Start with XSH and XTTY.
   In XTTY run `make test-crabc` on both native targets. Its pinned d783a643
   reference still uses C mimalloc and Rust's bundled libunwind. Retain the
   musl comparison, PTY, Sway, physical audio and four-terminal gates.
4. **P2, Buildlib.** Only after both native proofs, distribute qualified profiles
   with exact compiler, target, runtime and std identities. Recheck cache
   invalidation and the executable closure per fleet consumer before adoption.

### Historical handoff, 2026-12-27

The fleet mission stopped on 2026-12-27 at 18:22 UTC, on the owner's word. Nothing is running. This section is what the next person needs for the Crabc part.

**Done on 26 and 27 December.** Real Alpine programs ran on Crabc beside musl, and every difference that was a fault got a fix and a test. The last code merge is [PR 146](https://github.com/joshuarli/crabc/pull/146), `949b244cc27808354cd1d6710cfe1049a2af227a`. On main since then:

- programs start that did not: Go, with and without C, Mesa, lvm, rustc, and programs with no library; a program that can't start names what it lacks;
- a forked child can allocate and use the locale; threads start and are found quickly in large programs; `realloc` of large blocks reserves room;
- name lookups follow musl for long replies, letter case, the AD bit and a changed `resolv.conf`;
- pull requests build and run the ARM library, and [`owned-checks`](../.github/workflows/owned-checks.yml) runs every owned check on Saturdays at 06:17 UTC.

**Open pull requests.** The fleet's coordinator, a Claude session, read all four and found no fault. No person has read them. Merge in this order, each with every GitHub check green:

| PR | Head | What | State |
| --- | --- | --- | --- |
| [140](https://github.com/joshuarli/crabc/pull/140) | `47b50069c82a791948fe2e810598fcc177091cea` | tests: run the check scripts that no job used | five checks green; the two hour `owned checks` job was still running at 18:32 UTC |
| [147](https://github.com/joshuarli/crabc/pull/147) | `a3674961937542a33fa28864d6aa19010f5e2411` | tests: run probe scenarios that no list named | all checks green |
| [148](https://github.com/joshuarli/crabc/pull/148) | `6684b65bf58068e8c1fa174ba28d461388b0305a` | `localtime` and `mktime` as fast as musl | all checks green |
| [149](https://github.com/joshuarli/crabc/pull/149) | `cc6cddeb8e062981490d59b9cff27d1d8d180149` | the same lock change for fork and spawn; holds 148's commit | all checks green, library set not finished |

PR 36, PR 150 and the `dot/*` and `test-*` branches belong to others.

**Tested.** The full library set, `./scripts/dev-x86_64.sh materialized-dynamic-sysroot`, passed 219 of 219 on main joined with 140, 147 and 148 (tree `41a6e200693d0772733dc48b9895026a39f73906`, before this text). With 149 added it was stopped at 195 of 219, with no failure until then.

**Not tested.**

- The library set on main itself after these merges.
- `owned-resolver-network` since PR 146, and `owned-calendar-component` for PR 148: the first needs IPv6 and the second a download from IANA. The Saturday job runs both.
- ARM only in GitHub's jobs and in emulation. No physical ARM machine, and no real machine of the owner's.
- No release was made. The release workflow is started by hand.

**Next step.** Merge 140, 147 and 148. Run the library set once on main with 149 joined, then merge 149. If a check fails, find its cause before running it again.

**Open choices for the owner.** Nothing is built for any of them. The details are in [work/tickets](../work/tickets).

- `decision:CRAB-70/alpine-api` — C functions cut from the Alpine compatibility surface.
- `decision:CRAB-72/locale` — acceptance of ordinary locale names.
- `decision:CRAB-75/purge` — memory return by the shipping mimalloc provider.
- `decision:CRAB-77/encodings` — older `iconv` encodings.

CRAB-78, growing large blocks without a copy, needs the proofs in its ticket first.

**Branches.** [`wip/musl-comparisons`](https://github.com/joshuarli/crabc/tree/wip/musl-comparisons) (`ba7605c002413cbdd0c2f7b5b203ba5b1712ad65`) holds the programs that compared Crabc with musl. It is unfinished, unreviewed and not meant for main. `test/arm67-broken-shmget` was a deliberate failure to prove the ARM job; its owner cleanup is `decision:CRAB-79/branch-cleanup`.

### Consumer-owned static runtime (P0)

Start this narrow slice now, in parallel with the existing joint guest replay.
Crabc owns the static Linux userspace runtime for XSH/Laputa on Linux and the
Asterinas Linux ABI. Musl is the control and current shipping fallback, not
the design target. The useful precedent is ClickHouse's
[workload-owned libc](https://news.ycombinator.com/item?id=50861276), not a
Cosmopolitan-style cross-platform product or a wholesale musl fork.

1. **Close the consumer surface and audit environment reads.** Use the
   existing public-surface manifest, owned-link check and guest harness.
   Classify actual XSH/PID 1, Rust std, selected mdevd and native dependency
   imports. Remove unused non-reentrant/ambient-storage functions and
   replace or drop dependencies that need them; test absent declarations
   and archive definitions plus neighboring reentrant APIs. Start with
   `tmpnam` only after exact zero-use evidence; keep `mkstemp`/`mkdtemp`.
   Audit each live `getenv` use by source, lifetime, trust and concurrent
   mutation: PATH (exec/spawn), PWD, HOME, TZ, LOGNAME, locale selection,
   allocator configuration and secure lookup. Parse immutable startup
   settings once or copy borrowed values while holding the selected
   runtime's environment lock where necessary. Keep secure execution and
   documented foreign `environ`/`putenv` ownership boundaries explicit.
   No fake POSIX successes. Require exact provider closure and static ELF.
2. **Remove locale machinery without removing text support.** Keep fixed
   Unicode/UTF-8 and deterministic numeric behavior; no ambient locale
   catalogs or language-dependent libc policy. XSH's embedded locale
   metadata is its own feature. Its long-double bridge currently calls
   fixed-C `newlocale`, `uselocale`, and `freelocale`; mdevd's
   `setlocale` is a separate downstream edge. Replace or prove away each
   import before deleting the relevant entry points. Keep decimal parsing
   and formatting invariant under hostile or unsupported locale settings.
   Use [ClickHouse's removal](https://github.com/ClickHouse/musl/pull/31)
   as a precedent, not as a silently incompatible ABI template.
3. **Exercise clock and descriptor assumptions in CI.** Start with
   deterministic test-only shifts crossing 2038 as in
   [ClickHouse's clock fixture](https://github.com/ClickHouse/musl/pull/29).
   Cover wall/monotonic domains, realtime aliases, relative intervals,
   absolute deadline inverse mapping, nsec and overflow; prove that the
   ordinary artifact has no test controls. Define the source of randomness
   and log a replayable seed for inherited, sparse, high and reused
   descriptors in the actual XSH spawn/redirection/poll workload. Then
   prototype opt-in randomized allocation at the owned boundary, preserving
   0/1/2, explicit dup targets, CLOEXEC/inheritance, limits, select/fd-set
   rules and descriptors returned over IPC. Refuse hidden translation or a
   default change without an intended consumer and paired semantics proof.
4. **Own the measured primitives and resolver.** Attribute real XSH/PID 1
   traces before replacing `memcpy`, `memmove`, fill and string hot
   paths. Check size/alignment distributions, overlap where defined,
   page-edge correctness, and exact lowering on selected x86-64/AArch64.
   The x86-64 `memcpy` from #64 was measured with real XSH work on Zen 5
   (Ryzen 9 9950X, 2026-12-23, main at `bbd896f68`): startup, script loading
   and JSON do not change, copy-heavy work indicates about 1 to 2% fewer user
   cycles, and nothing got slower. The host was busy, so this is an indication
   and not a passed performance gate. Keep the 4,096-byte limit: `rep movs`
   wins from about 1.5 KB in cache there, but such copies are under 0.6% of
   calls. XSH takes it with its next Crabc pin move; it does not justify one.
   Keep bounded local DNS fixtures for timeout/retry, truncation, IPv4/IPv6,
   cancellation and failure classification; only fix named consumers'
   resolver issues, with no daemon or new guest device prerequisite.
   Adapt the proven XSH allocator after its mimalloc replacement gate,
   keeping a recursion-free ownership boundary and measuring XSH and guest
   behavior before any default changes. No generic allocator rewrite.
5. **Qualify hardening on the code that ships.** Extend the existing
   artifact check to inventory reachable indirect assembly entries and
   DWARF call-frame coverage; prove cross-frame backtrace and cleanup where
   unwinding is expected. Then qualify AArch64
   [BTI landing pads](https://github.com/ClickHouse/musl/pull/24),
   [PAC-protected saved jump state](https://github.com/ClickHouse/musl/pull/7)
   for retained setjmp/sigsetjmp paths, and scoped
   [compiler CFI](https://github.com/ClickHouse/musl/pull/19) at real
   typed-call boundaries. Require native Linux ARM enforcement and benign
   positive/negative test controls under pinned LLVM before separately
   claiming Forge or Asterinas coverage. Verify final ELF markings and
   actual enforcement, never force ELF properties over unqualified code.
   Startup termination frames and narrow CFI exceptions need explicit
   justification; don't turn a flag into a blanket claim.

#### Co-develop Crabc and Rustix for owned userspace

**Design decision:** the owned static Linux/Asterinas XSH and selected Laputa
builds target Crabc as the normal runtime for [Laputa Rustix](https://github.com/laputa-systems/rustix/blob/main/AGENTS.md#xsh-and-crabc), Rust
std and C. Rustix keeps its typed API and descriptor ownership; Crabc owns the
retained libc policy. Start with Rustix's existing libc backend linked to the
owned Crabc sysroot. No parallel Rust API, new backend or compile-time Crabc
dependency in Rustix unless a proven consumer requirement cannot use that
boundary. Raw Linux remains a control and a named exception for a required
mechanism, not the preferred route for owned builds.

First qualify clock observation/deadlines and fd handoff/reuse across
Rustix, std and C in the [existing XSH gate](https://github.com/laputa-systems/xsh/blob/master/docs/roadmap.md#crabc-linked-xsh-on-asterinas). On one kernel compare
raw Rustix + musl (current control), libc Rustix + musl (routing change only)
and libc Rustix + Crabc (runtime change only). Keep source, allocator, compiler
and workload fixed. Capture the actual backend and auxv selection for every
linked Rustix package (owned and upstream), plus provider/link evidence. Test
a Crabc clock fixture without changing the host clock. A `libc::syscall` call
through Crabc still bypasses a typed libc wrapper: account for that and for
any direct syscall/vDSO exceptions before claiming runtime policy coverage.
Preserve fd identity, errno, CLOEXEC and deadlines; no fd remapping by default.
Replay exact candidate bytes on Asterinas before expanding. No shipping pin
or general Rustix crate default changes here.

Use [the XSH boundary witness](../compat/rustix/xsh-provider-witness.xsh) with
each exact executable, for example
`timeout 10s "$XSH" -- compat/rustix/xsh-provider-witness.xsh`. Rust std supplies
`time.now` and `time.monotonic`; Rustix supplies boot time, clock resolution,
and descriptor open/poll/read. The child reads the remaining binary bytes at
the shared offset and exits 7; the parent then sees EOF. This is a behavior
witness, not a provider receipt. Capture the selected `--cfg libc` or
`--cfg linux_raw` and auxv features from each package's actual target rustc
invocation (`cargo build -vv`, fresh target root); retain the existing owned
link-provider receipt for the Crabc row. None of these clocks is shifted by
the consumer fixture.

Landed: [owned clock ABI](https://github.com/joshuarli/crabc/pull/43),
[borrowed PATH](https://github.com/joshuarli/crabc/pull/37),
[copy/fill boundaries](https://github.com/joshuarli/crabc/pull/38),
[descriptor reuse and inheritance](https://github.com/joshuarli/crabc/pull/42),
and [resolver classification](https://github.com/joshuarli/crabc/pull/39) plus
[UDP/TCP fallback](https://github.com/joshuarli/crabc/pull/47).
The native owned Rust [ELF stack gate](https://github.com/joshuarli/crabc/pull/36)
is still a separate qualification.

[XSH #270](https://github.com/laputa-systems/xsh/pull/270) fixes the statfs
signedness mismatch at the Rustix boundary. The first native libc+musl XSH
binary passes the clock, descriptor and filesystem-magic witnesses. Recheck
both musl rows on the same shipped Forge pin and profile, then compare against
the sealed libc+Crabc row with the same settings and an owned link receipt.
These results do not qualify the complete static product or change defaults.

Run the full Rust and native XSH suites against sealed Crabc + Forge on
native x86-64 and AArch64. XSH’s mimalloc removal landed in
[#169](https://github.com/laputa-systems/xsh/pull/169) and
[#170](https://github.com/laputa-systems/xsh/pull/170); qualify the new
shipping XSH allocator on both Crabc and stock musl. Keep System comparisons
for diagnosis. Audit linked test executables and release-shaped binaries,
record skips separately, require no target LLVM fallback, and keep the
release default unchanged until qualification.

The [sealed native x86-64 build](https://github.com/joshuarli/crabc/actions/runs/49429136725)
built release-shaped XSH `95fc173b` with the pinned Forge backend and no
target LLVM fallback. The static artifact `e3d685da…` emitted the owned
link receipt and passed the clock/descriptor witness. The native `xsh` and
`xsht` companions each matched their own sealed link receipt. The
[unfiltered corpus rerun](https://github.com/joshuarli/crabc/actions/runs/49441046612)
uses the corrected non-root launcher. The [official Oxish Rust unit gate](https://github.com/joshuarli/crabc/actions/runs/49441169339)
passed 27/27 on the static, receipt-bound `185b72ae…` executable using
Forge without target LLVM fallback and the unchanged linker. Broader Rust
and privileged tests remain open. The [Forge ARM64 fix](https://github.com/laputa-systems/forge/pull/14)
passed [native Linux compiler and label checks](https://github.com/laputa-systems/forge/actions/runs/49438807351);
an exact Crabc + Forge ARM64 XSH build and its corpus are separate gates.
The current sealed ARM core image `5b5a51f0…` is recorded only on the
native ARM Crabc guest; a host-equivalent GNU result or rebuilt image
does not replace that exact proof.

The receipt-bound x86-64 [full native corpus](https://github.com/joshuarli/crabc/actions/runs/49441046612)
ran 17,474 tests: 16,594 passed, 389 failed, 491 skipped. Failures include
filesystem permissions, process signals and test-environment expectations;
do not classify them all as Crabc defects without a paired control.
[Three offline Oxish suites](https://github.com/joshuarli/crabc/actions/runs/49442770529)
passed 43/43. The [official XSH library suite](https://github.com/joshuarli/crabc/actions/runs/49445185108)
ran after a narrow Cargo-native archive candidate: 3,497 passed, 1 failed
(child SIGQUIT reset), 16 ignored. The [matched filesystem/timezone cases](https://github.com/joshuarli/crabc/actions/runs/49447586844)
returned identical results on stock musl and Crabc: four failures, three
passing controls. The original [Rust signal test](https://github.com/joshuarli/crabc/actions/runs/49447548690)
also failed on both; the [shell-free test](https://github.com/joshuarli/crabc/actions/runs/49449264499)
passed on both with the original reset behavior and an inherited-ignore
control. Only these cases are classified; do not extrapolate to all 389.
On post-cutover XSH `a9b1734`, the [matched System run](https://github.com/joshuarli/crabc/actions/runs/49466862220)
passed all seven focused cases on both providers in the pinned XSH image.
The full Crabc test timed out after 1,300 seconds before the full stock-musl
test started; no full-corpus comparison is claimed. The [shipping-allocator
cohort](https://github.com/joshuarli/crabc/actions/runs/49471946022) on XSH
`8902ee42` verified `xsh` and `xsht` with their Bun-derived Rust allocator.
Startup and all eleven focused cases passed with both sealed Crabc + Forge
and stock musl; no selected case skipped. Crabc link receipts still show a
C mimalloc object. Collect independent matched shards with complete
test-ID coverage and explicit skips, so a timeout cannot hide a control.
The [Bun native shard comparison](https://github.com/joshuarli/crabc/actions/runs/49484915501)
covered all 17,486 discovered IDs on each provider. Crabc: 17,121 passed,
341 skipped, 24 failed. Stock musl: 17,122 passed, 341 skipped, 23 failed.
No parity pass. Both still fail fixtures needing a staged `xsh-test-helper`,
setgroups access, or expected PTY attributes and nice errno. Do not add
permissions or waive their assertions. The only pass/fail differential
was the sleep case: SIGBUS timed out after its unmodified 2-second wait on
Crabc (`-1`), while stock returned `135`. The
[alternating exact-artifact replay](https://github.com/joshuarli/crabc/actions/runs/49509267243)
reproduced that exact timeout: Crabc passed 0/10, musl 9/10. Both inherited-ignore
and ordinary-sleep controls passed 10/10 on each. The original host has
unlimited core size and pipes cores to systemd-coredump. In an
[independent parent-wait replay](https://github.com/joshuarli/crabc/actions/runs/49509898283),
every SIGBUS and SIGSEGV child entered `CoreDumping` and exited with the
correct signal. Post-signal wait took 2.76–3.68s for Crabc versus 1.23–1.30s
for stock in this runner. This explains why the fatal status can outlast
the assertion window; it does not identify why core dumping took longer
or establish a libc correctness defect. No host settings or assertions changed.
[Provider-matched complete test siblings](https://github.com/joshuarli/crabc/actions/runs/49509437587)
cleared the missing-helper cohort; setgroups, PTY and nice still failed on
both sides. Isolate those against the ordinary XSH Rustix backend and
official entry before any new full run. Shipping defaults remain unchanged.
No promotion; never merge diagnostics.

[Matched XSH promotion, 2026-12-18](evidence/xsh-promotion-2941d0c8.md)
is **NO-GO** on both hosts at XSH `2941d0c8` under the skip ruling of that day.
Outcomes and skip reasons matched on all 17,780 native IDs per host with no
failure; 96 skips per host fall outside the four classified classes. Keep stock
musl. The x86-64 reflink guest could not be provisioned (HTTP 404 from the
Alpine mirror), and the ARM load still ends early (CRAB-41).

[Matched XSH promotion, 2026-12-16](evidence/xsh-promotion-b19c6521.md)
remains **NO-GO** at XSH `b19c6521`. Keep stock musl. The lifecycle replay
passed on both x86-64 providers. Outcomes and skip reasons matched across
all 17,579 native IDs per host, but all 16 exact shards exited 2. Provide
the missing fixture and namespace coverage, qualify ARM reflink in the
required guest and resolve the x86-64 musl lint timeout before repeating
the gate. The ARM diagnostic load still ends early (CRAB-41). CRAB-42
is fixed: the allocator arena no longer charges RLIMIT_DATA at startup.

**Owner ruling, 2026-12-18: the native promotion gate accepts classified,
identical skips.** A native shard that skips only cases whose reason is a
classified environment reason counts as complete when Crabc and stock musl
skip the same IDs with the same reasons on that architecture. The classes are
private util-linux IPC, mount and PID namespaces; unavailable unprivileged user
namespaces; missing fixture environment; and architecture-specific instruction
selection. Any difference in skip set or reason between providers, any
unclassified skip and any failure is still NO-GO. A shard exit of 2 is accepted
only when its summary shows skips and nothing else non-passing. Skips are
reported with the verdict, never dropped. The privileged and namespace cases
stay covered by the separate [joint guest gate](#joint-guest-qualification).
The rule and its reason patterns live in
[`xsh_compare.py`](../.github/scripts/xsh_compare.py), with its tests beside it;
a new class needs an owner ruling.

**Owner ruling, 2026-12-19: three more skip classes.** Privileges the native
runner lacks (root, credentials, supplementary groups, `CAP_NET_RAW` and
network namespaces, which the joint guest gate runs as root); cases for another
platform or host configuration (macOS requests, and fallbacks a Linux host with
the feature never takes); and host tools the test image does not install. Fixture
variables and the frozen checkpoint commit join missing fixture environment.
Each new reason is named exactly, so a reworded or new reason stays
unclassified. XSH's two self-tests of `skip`, which pass by skipping, are
accepted by case ID and exact reason. [Re-judged offline](evidence/xsh-promotion-2941d0c8.md#re-judged-under-the-2026-12-19-classes),
run 50409147603's native gate is GO on x86-64 and AArch64. Promotion still
waits on the joint guest gate: the x86-64 reflink guest was not provisioned
in that run.

Sequence independent x86/Linux tests and inventories first. Keep the same
source/settings/codegen musl control on a fixed kernel, then replay exact
Crabc artifact bytes on Linux and Asterinas. Promotion requires the
existing joint guest gate and native x86-64/AArch64 receipts. No new dynamic
linker, macOS libc, KVM requirement, broad ABI parity or fleet repin.

**Owner direction, 2026-12-12: crabc is the native userspace runtime for XSH and
Asterinas, not a general-purpose musl replacement.** Optimize for those two
consumers on modern Linux and the Asterinas Linux ABI. Radically reduce the
surface to what they actually need; preserve correctness for everything retained.
A musl-compatible product is historical evidence, not a permanent second product.
No general-purpose allocator, drop-in binary compatibility, or libc feature
parity objective. This direction supersedes all conflicting earlier campaign,
scope, allocator, parity and performance rules. No new runtime qualification is
claimed by this roadmap change.

**Owner direction, 2026-12-13: simplify the runtime and its qualification;
qualify a usable crabc-native XSH/Laputa guest.** The narrow-go decision and
the performance waiver stand. No ABI expansion, musl parity, new allocator or
dynamic-linker work. In order:

1. Finish the guest work in flight: joint guest step 4 as a bounded,
   substantive XSH workload (process lifecycle, concurrency, filesystem, poll,
   PID 1; loopback networking only if the guest supports it, with no new guest
   devices), the Asterinas ext2 read-only fix, and Forge PR #8 (FRG-3). Step 4
   runs 111 selected XSH cases as PID 1 on both kernels with crabc and musl,
   identically; its one failure, an Asterinas orphan-reparenting deadlock, is
   fixed in Asterinas PR #17, and the fixed kernels pass all 112 cases. Forge
   PR #8 merged to Forge main (`7a4e068ef8`); the kernels still use a
   local build of it, since no Forge release carries it yet
   ([evidence](evidence/native-consumer-closure.md#joint-guest-qualification-2026-12-13)).
   The ext2 fix is Asterinas PR #16.
2. Treat the scope-cut settlement machinery as transitional. Consolidate the
   active qualification contract around retained behavior, explicit
   exclusions, owned artifacts and real consumers. Retire the frozen AArch64
   settlement, the historical parity pins and the `plan.md` dependencies
   as gates; their history stays in Git. Done: the frozen AArch64
   settlement is no longer a gate (`6827adf8b`); one contract,
   `compat/x86_64/public-surface.toml`, checked by
   `python3 -B compat/x86_64/public_surface.py` and by every owned static
   product build, replaces the scope-cut matrices and settlement
   (`f0eeff538`, `45b7bdcdd`); `plan.md` is folded into the
   [F0–F3 record](#f0f3-record) (`d1c98f5c7`); and one test command passes
   at the head on macOS, in the pinned image and offline (`d8387c2bb`,
   `df49133ab`).
3. Cut utmp whole: no consumer needs it, and tests do not set the product
   contract. Keep C11 threads, which are ordinary standard C over the retained
   pthreads. Done (`110b55cff`, `81e087c00`): `<utmp.h>`, `<utmpx.h>`,
   `<lastlog.h>`, their 16 calls, the three `_PATH_` accounting macros and
   their probes and runners are gone, recorded as the `utmp-cut-v1`
   exclusion. `login_tty` stays and is declared in `<pty.h>`. Rebuilt against
   the cut product (`libc.a` `263cf8df…`), crabc-linked XSH is still
   byte-identical at `df64629c…` in two fresh target directories (same
   recipe as the second slice), and its startup and SQLite rows print the
   same output natively.
4. Investigate the `mdevd` and `mdevd-coldplug` boundary. Prefer static
   builds or existing XSH/Laputa mechanisms; report the smallest path, with no
   new libc or loader scope. Done: the
   [boundary](evidence/native-consumer-closure.md#measurement-pass) is a Rust
   program built dynamic only by Laputa's recipe; a static musl build works
   today, and a crabc static link needs no new scope.
5. Replay the current static product natively on AArch64 in its arm64 VM.
   The pinned arm image `7b7cd03d…` was lost when the devbox was recreated
   on 2026-12-13, with no saved copy. This step authorizes one native rebuild
   from `docker/Dockerfile.aarch64` and a re-pin of the AArch64 entry in
   `core_image.py`, labeled fresh, since arm images are not reproducible.
   Done: the rebuilt image `f5297b84…` is pinned and saved in the devbox, and
   crabc-linked XSH matches the musl control on every selected row on
   AArch64 ([replay](evidence/native-consumer-closure.md#aarch64-static-replay-2026-12-14)). LLVM is the
   codegen of record there: Forge cannot assemble `graviola`'s spaced
   local-label references without fallback
   (FRG-4).

**Owner decision, 2026-12-14: put a pinned XSH in both crabc images so crabc's
Python automation can move to XSH.** This plan step authorizes:

- adding the fleet's pinned static `xsh` and `xsht` release binaries to the
  x86-64 image lock and to the AArch64 Dockerfiles, downloaded by URL and
  verified by SHA-256, never built in the image;
- one x86-64 `./scripts/dev-x86_64.sh image` rebuild and a re-pin of the
  x86-64 entry in `core_image.py`;
- one native AArch64 rebuild and a re-pin of the AArch64 entry, labeled fresh;
- running XSH tests from `scripts/test_python.py`.

Done: both images hold XSH `439ecf3d`; the x86-64 image is `abdb1e4a…` and the
arm image, labeled fresh, is `5b5a51f0…`
([XSH tests](lanes.md#xsh-tests)). Porting individual scripts is later work,
one slice at a time.

Dead runtime source went with the simplification. Nothing compiled the
22,470-line `libc/src/c_abi.rs` or the 101 files only it reached, including
the old `c_abi/aarch64/` tree and the top-level `*_exports.rs` and `math_*.rs`.
Every product build with a `compile_error!` probe in each of those files
passed. They were deleted in `a70829c31` and `bd4430dd9`, and `libc.a` stayed
byte-identical on x86-64 (`263cf8df…`) and AArch64 (`d69258ea…`). The
Python suite now passes from a fresh checkout (`ecb891775`) and on a Linux
host outside the image (`f8ffd98a5`–`d43248107`).

Open decisions: whether to merge Asterinas PRs #16 and #17, and whether to
switch Laputa's `mdevd-rs` recipe to a static build.

FRG-2 and FRG-3 are tracked in Forge, not duplicated here. Allocator
adaptation (N1), dynamic-linker work and broad performance work stay parked;
the consumer-owned P0 slice above authorizes only its bounded runtime work.
Dynamic-linker work reopens only for a named consumer that static linkage
cannot serve; start then from the loader/libc interface in
[Decoupling the Unix Dynamic Linker from the C Library](https://arxiv.org/abs/2612.23815)
and the load-time work in [Faster Program Loading on Linux](https://arxiv.org/abs/2612.23814).

**Owner addition, 2026-12-12: Forge integration and coevolution are in scope.**
Use the shared Forge compiler/build path already used by XSH and Asterinas;
improve its concrete crabc integration, codegen and cache correctness where
consumer evidence requires it. XSH and the selected Asterinas userspace remain
the runtime scope drivers. [Forge integration](#forge-integration) is part of
N0–N5, not a new general toolchain or portability campaign.

**Owner waiver, 2026-12-12: timing and performance gates are waived until
further notice.** The owner approved the bounded N0
[measurement pass](evidence/native-consumer-closure.md#measurement-pass).
The later consumer-owned P0 slice also measures only named hot-path changes;
there is no general timing, RSS or attribution gate.

**N0 executable replay, 2026-12-12: Linux static proof PASS; Forge PASS after FRG-1.** The
[replay](evidence/native-consumer-closure.md#executable-replay-2026-12-12)
covers the Linux static path, the guest and Forge:

- **Linux static:** an unchanged, release-shaped XSH links against the existing
  owned static product through a bounded admission in `owned_rust_link.py`
  (the `dist` profile, three closed linker spellings, and Cargo-bundled native
  members that cannot shadow the owned runtime). It matches an LLVM+musl control
  on every selected row.
- **Guest:** the same hashed executable runs its startup and SQLite rows as
  Asterinas `/init` on a kernel built at Asterinas `main` with the
  qualification recipe. Asterinas's own input lock has drifted, so this is not
  the locked qualification kernel.
- **Forge:** the pinned release could not build the `-Z build-std` product
  (FRG-1). With [the fix](https://github.com/laputa-systems/forge/pull/5),
  Forge builds it with no LLVM fallback for any target unit, links it with the
  owned runtime, and matches on every selected row and both guest rows. Its
  store is reproducible and relinks through the owned linker every time, but
  store-mode and `--no-store` executables differ by one function's stack
  layout (FRG-2). Forge
  [`release-f69f189…`](https://github.com/laputa-systems/forge/releases/tag/release-f69f189183dca49437143aad9144c8ffb0cbc62e)
  ships a backend byte-identical to the one the rerun used, and XSH's tool lock
  pins it ([xsh#172](https://github.com/laputa-systems/xsh/pull/172)).

**Owner decision, 2026-12-12:** keep this static XSH path; hold allocator
adaptation, runtime expansion and Forge distribution claims. LLVM remains the
distribution control; rerun the Forge candidate once FRG-1 is fixed. This is not
an N1–N5 go decision or permission to delete scope. The rerun passed the same
day.

**Owner decision, 2026-12-12 (after the rerun):** lift the hold on Forge
distribution claims. Forge may be named the distribution codegen for this static
XSH product, within the recorded evidence: no fallback on target units, the
selected Linux rows, and guest startup and SQLite. LLVM stays the retained
control. Allocator adaptation and runtime expansion stay held. The two Forge
questions left open by this decision are settled: Forge's whole-program mode
stands in for fat LTO, and the store relinks every time; store and
`--no-store` builds still differ (FRG-2).

**N0 measurement pass, 2026-12-12: no gain on a priority row.** The owned and
control `xsh` binaries were compared in 20 alternating pairs on the native
host, with instruction, fault and syscall counts and sampled attribution.

- Startup was 19% slower in CPU. Most of the gap was the CRT's
  per-relocation program-header scan. Fixed: owned x86-64 startup is now level
  with the control, and the AArch64 bootstraps use the same cache.
- JSON, spawn and pipeline show no measurable difference.
- Traversal (−16%) and sort (−11%) improve. The gains come from crabc's string
  routines and from the allocator's configuration, which cuts page faults
  about tenfold.
- Peak RSS is 14–31% higher. Burst and idle memory show no difference.
- XSH references 239 of `libc.a`'s 3,009 public symbols.

**Owner decision, 2026-12-12 (after the measurement pass): narrow go, no
expansion.** Maintain the static sysroot. Run N3 against the referenced set
once Asterinas userspace has had the same check (done: the
[union](evidence/native-consumer-closure.md#measurement-pass) is 264 symbols
and leaves 1,765 API symbols to cut; the owner reviews the list before any
deletion). Run the single N4 startup
fix and re-measure startup (done).
Drop N1 and broad N4. Scope N2 to qualifying the existing sysroot for XSH and
Asterinas, with no new ABI.

**N3 cut, 2026-12-13: parity migration landed; the cut can resume.** The
owner kept ordinary C and POSIX interfaces (string copy, ctype, pthread condition/rwlock/once, `exec*`, `select`,
`mkstemp`, `uname`, `alarm`, `popen`, `syslog` and the like) even where no
consumer references them, and limited cuts to niche families: `ether`, crypt
and DES, utmp, SysV IPC, `getdate`, `wordexp`, `strfmon`/`fmtmsg`, nameser,
clock administration, C11 threads, the `drand48`/BSD random generators and
similar. Facade code whose only purpose is a cut mechanism goes with it; the
`crabc-rs` facade imports no public libc symbol, so it blocks no C cut.
Branch `n3/cut-niche` (`e2c446205`) removes the `ether` family: `libc.a`
defines no `ether_*`, every `crabc-rs` feature set checks, and the product
builds. It was parked because the old parity apparatus rejected any removal:
the validator pinned the musl callable visibility matrix, the AArch64
inventory required the public headers to equal the frozen oracle, and
`compat/crabc-rs/coverage.toml` was pinned by digest in the immutable
settlement.

The owner directed the migration on 2026-12-13, and it has landed. Removals
are recorded as exclusions in `compat/x86_64/public-surface.toml`, each
naming its callables, removed public headers and reason, and the owned static
product build checks the product against it; an unrecorded removal fails
([public-surface contract](evidence/x86-aarch64-parity-inventory.md#public-surface-contract)).
**Cuts landed, 2026-12-13 (`d38f7e672`).** The native header-closure
runners derive their rosters from the recorded exclusions (CRAB-35 closed).
Seven families are cut: `ether`
(with `netinet/ether.h`), `insque`/`remque`, `a64l`/`l64a` (with
`crabc_rs::numeric`), `getusershell` and its pair, `cuserid`, `getpass`,
and `lfind`/`lsearch` (with the facade's linear-search helpers). Rebuilt
against the cut product (`libc.a` `afaaefe3…`), crabc-linked XSH is still
byte-identical at `cea5da89…`, so the step 1 and step 3 results carry over
unchanged. One of four fresh builds, made right after a failed attempt in
the same tree, gave `507d7222…` instead; the cause is not established.

**Second slice landed, 2026-12-13 (`a82e9f3aa`).** Exclusions cover
non-callable declarations too: an exclusion lists `declarations` (enum, macro,
record, typedef or variable names) beside its callables and headers, and the
rustix harness counts a cut variable as recorded. Nine more groups landed:

- `getdate` with `getdate_err`, file handles (`name_to_handle_at`,
  `open_by_handle_at`, `struct file_handle`, `MAX_HANDLE_SZ`), `hsearch`
  (with `ENTRY`, `ACTION`, `struct hsearch_data`) and `L_cuserid`;
- `fanotify_init` and `fanotify_mark`; the event record layouts and
  `FAN_EVENT_NEXT`/`FAN_EVENT_OK` stay;
- `ecvt`/`fcvt`/`gcvt`, together with the private exact-decimal engine in
  `float_parse_locale.rs`, which had no other caller;
- the `rand48` family, with the project-only `lrand48.h` and its runner;
- `strfmon`/`strfmon_l` with `monetary.h`, the owned-strfmon runner and the
  strfmon row of the text/locale numeric receipt;
- the SysV message-queue and shared-memory calls with `sys/msg.h` and
  `sys/shm.h`, and the SysV message cancellation probe (all but `shmctl` of
  the shared-memory calls are back, see below). `ftok` keeps its own
  owner, fixture and `libc-sysv-ftok` runner; `semctl` and `sys/sem.h` are
  untouched.

Rebuilt against the cut product (`libc.a` `be997ffe…`), crabc-linked XSH builds
identically in two fresh target directories at `a3e50e7f…` (Forge
`release-f69f189…`, `--no-store --no-llvm-fallback`,
`SOURCE_DATE_EPOCH=1797109913`, XSH `5cfbcda1`). The same recipe on the
pre-cut product still gives `cea5da89…`, so the change comes from the cuts. It
is placement only: `libc.a` renumbers its codegen units when functions leave,
the link extracts 36 fewer members, and the two binaries have the same size
and sections and the same multiset of instructions once addresses are masked.
The startup script (`ready`) and the SQLite example (`1 rows updated`,
`feature = enabled`) print the same output natively from all three binaries.
Steps 1 and 3 were qualified on `cea5da89…`. The new binary is the same code
in a different order; no guest rerun was made on `a3e50e7f…`.

**Third slice landed, 2026-12-13 (`801a381f8`).** Eight family commits cut these:

- crypt and legacy DES (`crypt`, `crypt_r`, `encrypt`, `setkey`, `<crypt.h>`,
  `struct crypt_data`) and `fmtmsg` with `<fmtmsg.h>`, together with their
  runners, receipts and candidate steps;
- `wordexp` and `wordfree` with `<wordexp.h>`; the shell-pattern bridge in
  `owned_pattern.rs` stays, since `fnmatch` and `glob` use it;
- legacy clock administration: `adjtime`, `adjtimex`, `clock_adjtime`,
  `settimeofday` (back, see below) and `stime`; `clock_settime` and the
  `<sys/timex.h>` types stay;
- the SysV semaphore calls `semget`, `semop` and `semtimedop`. `semctl` and
  `<sys/sem.h>` stay, with a `semctl`-only probe that creates its set through
  the raw `SYS_semget` syscall; the POSIX `sem_*` calls are not part of the cut;
- BSD random: `initstate`, `random`, `setstate` and `srandom`, with their
  fork-lock handling and the `abi-bsd-random` and `owned-bsd-random` steps;
  `rand`, `srand` and `rand_r` stay;
- `ioperm` and `iopl`; the `<sys/io.h>` inline port I/O and `arch_prctl` stay.
  Neither name is in the measured AArch64 boundary, so this cut changes no
  capability;
- nameser: `ns_initparse`, `ns_name_uncompress`, `ns_parserr`, `ns_put16` and
  `ns_put32`, with the `NS_PUT16`, `NS_PUT32`, `PUTSHORT` and `PUTLONG` macros.
  `ns_get16`, `ns_get32` and `ns_skiprr` stay. The dynamic library no longer
  exports the three parsers; the resolver's address and PTR answer readers
  keep them as private functions. The exclusion lists the two function-like
  macros under `macro_callables`.

The libc-test chain units that called a cut symbol fail honestly. Each commit
passed the pinned-image acceptance: every generator `--check`, the cargo
checks over the `crabc-libc`, `crabc-core` and `crabc-rs` feature sets, the
Python modules with the same failure set as the base, and an
`owned-posix-static-products` build whose `nm` diff showed only the cut
symbols leaving.

Rebuilt against the cut product (`libc.a` `dce05c23…`), crabc-linked XSH builds
identically in two fresh target directories at `df64629c…` (same recipe as
the second slice; 32,169,200 bytes against 32,169,328 for `a3e50e7f…`). The
startup script (`ready`) and the SQLite example (`1 rows updated`,
`feature = enabled`) print the same output natively. The binary and the `libc.a`
it linked are kept for a guest rerun; no guest rerun was made on
`df64629c…`.

Not touched, by the precedent of the first slice: `compat/ratchet/aarch64-dynamic.json`,
the frozen measured list at the top of `coverage.toml`, `owned_dynamic.list`,
the static replacement roster, `bits/syscall.h` and the syscall table in
`source_seal.py`, and the negative-scope lists in runners.

Not cut, with the reason:

- C11 threads (`threads.h`, `mtx_*`, `cnd_*`, `thrd_*`, `tss_*`, `call_once`).
  The retained pthread probes use the C11 spelling to assert C11 behavior, not
  as scaffolding, so replacing it with pthread calls changes what they prove.
  The assertions that would change: `libc_pthread_identity_probe.c` (the
  `thrd_t`/`pthread_t` type identity, `thrd_current`/`thrd_equal` results and
  the address equality of `pthread_self`/`thrd_current` and
  `pthread_equal`/`thrd_equal`); `libc_pthread_detach_probe.c` (`thrd_detach`,
  the `thrd_exit(-17)` worker and `thrd_join` after detach returning
  `thrd_error`); `owned_pthread_scheduling_probe.c` (the `thrd_exit(33)`
  status, the `tss_*` key in a detached worker, `thrd_sleep` with a zero and an
  invalid request); `owned_pthread_cond_timed_probe.c` (`cnd_timedwait` and
  `mtx_trylock` status codes with errno preserved);
  `owned_pthread_mutex_probe.c` (`mtx_timedlock` owner and `tss` destructor
  cases); `owned_pthread_family_composition.c`, `owned_pthread_spin_probe.c`
  and `owned_pthread_join_cancel_probe.c` (`call_once` contention and `tss`
  destructor re-arming); `owned_pthread_alias_contract_probe.c` (address
  equality of `pthread_detach` with `thrd_detach` and `pthread_getspecific`
  with `tss_get`); and a C11 worker beside the pthread worker in
  `owned_pthread_lifecycle_consumer.c`, `owned_native_worker_lifecycle_probe.c`,
  `owned_pthread_signal_probe.c`, `owned_native_allocator_fork_probe.c` and
  `owned_signal_handler_fork_probe.c`, a `thrd_sleep` cancellation case in
  `owned_sleep_wait_cancellation_probe.c` and the `mtx_lock` and `mtx_unlock`
  rows of `owned_static_replacement_probe.c`.

Brought back, on the owner's decision of 2026-12-26 (CRAB-47):
`settimeofday`, `shmget`, `shmat` and `shmdt`, with `<sys/shm.h>` except its
`shmctl` declaration. Alpine's coreutils needs the first, and its
`libcrypto.so.3`, which curl, openssl and ssh load, needs the other three.
Without them none of those programs started. The rest of both families stays
cut. For any later cut, the 34 Alpine workloads of `package-corpus` count as
a consumer beside XSH and Asterinas: a function that one of them needs stays.

Brought back, on the owner's decision of 2026-12-30 (CRAB-70):
`random`, `srandom`, `initstate` and `setstate`; `crypt` and `crypt_r` with
`<crypt.h>`; and `getpass`. A survey of Alpine 3.24 found 204 programs and
libraries that miss a cut function and so end before `main`. These three
groups complete 106 of them, among them nginx, PostgreSQL, Perl, Ruby and
rsync. `crypt` has the SHA-256 and SHA-512 schemes only. The other groups that
the survey found stay cut; CRAB-70 lists them with their consumers.

**Joint guest qualification, 2026-12-13: steps 1, 2 and 3 pass; step 2 on fresh kernels under KVM.**
Step 2 passes on a fresh LLVM and Forge kernel pair under KVM and
Firecracker ([evidence](evidence/native-consumer-closure.md#joint-guest-qualification-2026-12-13)).
The originally pinned kernels, their source commit and initrds were lost, so
the pair is a fresh build. Its Forge backend is the freestanding x86 branch
(Forge PR #8, FRG-3), since no released Forge compiled `x86_64-unknown-none`.
Crabc-linked XSH `df64629c…` (after the N3 cuts) and the musl control give
identical outcomes on both kernels. The Asterinas ext2 reader on a read-only
device still writes inode atime and fails at unmount.

F2 at `61f6b56faaa6843c4baab9c5b8eb4b9915141042` passed 86 steps and seven
correctness gates on both native Linux architectures. Main ships C mimalloc;
F3 has no accepted correctness/release receipt on main. Preserve those facts,
raw failures, branches, pins, and receipts. Stop dispatching general F3 parity
and allocator promotion work; checkpoint any in-flight run rather than discard
its evidence. Do not wait for full F3 or finish the Rust mimalloc port/mallocng
promotion before beginning this campaign. Existing correctness regressions that
affect retained scope remain open. The [previous roadmap](https://github.com/joshuarli/crabc/blob/aeecc2cba227ca6f70bf7c4f8851d22b3c54ba2e/docs/roadmap.md)
is the exact handoff for old runs, not a second active queue. The
[F0–F3 record](#f0f3-record) keeps what still binds from that campaign.

## Investment gate (N0, before substantial implementation)

Source-reviewed inputs (refresh and repin before executable replay): [XSH
`120482655f235559b9ac030b0689c06cc7f9fa03`](https://github.com/laputa-systems/xsh/tree/120482655f235559b9ac030b0689c06cc7f9fa03)
and [Asterinas
`1b328a52a952e491095ba6634916c790b4ac78c2`](https://github.com/laputa-systems/asterinas/tree/1b328a52a952e491095ba6634916c790b4ac78c2),
plus [Forge `aaf861b4359779e39baf840737882b4073bbb10c`](https://github.com/laputa-systems/forge/tree/aaf861b4359779e39baf840737882b4073bbb10c).
These are source snapshots, not tested crabc consumer/toolchain pins. Use
Forge's exact consumer-pinned release assets and backend compiler identity;
the upstream-facing README is not the Laputa release lock.

- XSH is a Rust/std program already using laputa-rustix (including direct
  Linux mechanisms), libc, bundled SQLite and other transitive dependencies.
  Linux XSH now defaults to its [Bun-derived Rust allocator](https://github.com/laputa-systems/xsh/pull/169),
  not its C malloc. At the historical comparison below, mimalloc was the
  incumbent; see the earlier [Cargo.toml](https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/Cargo.toml),
  [entrypoint](https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/src/lib.rs)
  and [allocator results](https://github.com/laputa-systems/xsh/blob/120482655f235559b9ac030b0689c06cc7f9fa03/docs/roadmap.md#bun-derived-allocator-experiment).
  Switching libc alone does not switch Rust allocations or accelerate syscall
  paths that already bypass libc. Do not port all of rustix or Rust std to
  crabc-rs; require evidence of a missing mechanism, safety benefit or hot path.
- The December 10 XSH verification-build comparison (busy x86 VM) found Bun
  startup 5.53 vs 4.85 ms, JSON 77.72 vs 97.53 ms, usr sync 583.75 vs 642.49 ms
  and burst RSS after two idle seconds 28,392 vs 145,676 KiB. These are
  promising but mixed exploratory results, not quiet-host release evidence.
  Reuse XSH's existing workload/oracle suite and current release comparator
  before adapting the allocator. If a donor fix belongs upstream, record it;
  do not fork XSH's active optimization campaign.
- Asterinas is a kernel, not intrinsically a libc consumer. Target an
  explicitly selected, separately built XSH/Laputa guest userspace, beginning
  with a minimal initramfs and an executable smoke witness. Asterinas's
  [existing roadmap](https://github.com/laputa-systems/asterinas/blob/1b328a52a952e491095ba6634916c790b4ac78c2/docs/roadmap.md)
  (P17, LC-26–32/36) requires pinned musl Laputa/XSH and existing glibc kernel
  differential lanes; its regular initramfs uses BusyBox/Nix. Keep those
  controls unchanged. Do not port AsterNixOS, BusyBox, Hydrogen, LTP, the
  entire Laputa package corpus or the kernel's allocator. Extend the native
  guest image only by named boot/runtime requirements. Same executable across
  kernels isolates kernel differences; different runtimes on the same kernel
  isolate runtime differences. Never use a crabc workaround to pass a kernel
  conformance test that failed under musl.
- Audit the existing Forge paths in both consumers, exact backend/rustc and
  release pins, host/target routing, build-std, native C inputs, owned-linker
  selection and cache invalidation. Establish an LLVM control and an explicit
  Forge candidate with the same product inputs; record target-crate LLVM
  fallbacks. XSH currently keeps distribution and coverage builds on LLVM,
  so ordinary Forge development success is not distribution qualification.
  This inspection and a bounded integration proof share the N0 spend cap.
- First demonstrate an unchanged, pinned release-shaped XSH build against the
  existing crabc static sysroot on x86-64 Linux, then run its minimal script,
  bundled SQLite, filesystem/process/thread/network smoke and representative
  short-command/corpus oracles. Disable conflicting application allocator
  exports for the system-allocator variant; keep normal XSH as control.
  Audit link maps, ELF, archive members, imports and compiler invocations
  (including Rust self-contained CRT selection, `libc` layouts, libunwind,
  compiler helpers and C build scripts); prove no ambient musl/glibc or
  duplicate allocator/CRT was linked. A hosted Rust executable, an ABI
  symbol count or a successful link alone is insufficient.
- Run that identical static artifact on Asterinas if a boot environment is
  available; first run a tiny syscall/CRT/TLS witness to separate kernel
  defects from runtime defects. Reuse Asterinas qualification profiles and
  existing PVH/QEMU guest machinery. TCG is acceptable for functional
  evidence, not comparative native timing; KVM/native access missing is a
  named blocker, not permission to claim guest support.
- Before dispatch beyond N0, record a small ranked required-capability list,
  actual runtime/allocator cost attribution (sampling or bounded diagnostic
  counters), static-link and guest witnesses, baseline results, candidate
  numerical budgets, estimated remaining work and a go/hold/stop decision.
  Default spend cap for the first decision: two bounded exploratory passes,
  at most eight aggregate active worker-hours, no broad qualification or
  toolchain rewrite; a missing environment or unbuilt artifact is a hold,
  not grounds to extend the budget automatically. Isolate Linux work if
  Asterinas is blocked; reauthorize the next investment tranche explicitly.
  If the existing static sysroot needs extensive fixes or little measurable
  runtime cost is attributable to crabc, stop and reassess narrower
  allocator/facade integration rather than expanding the libc project.

## Native product contract

- Primary products: the Rust-native mechanisms XSH actually uses, plus the
  smallest owned C ABI, headers, CRT, builtins, loader, unwinder and sysroot
  required by XSH and the selected Asterinas userspace/boot closure. Start with
  the current static sysroot and static PIE if supported/required for ASLR;
  no dynamic-loader development until a named consumer cannot be served by
  static linkage. Park rather than destroy existing dynamic evidence until
  closure is established. Do not assume a kernel-space
  allocator or link libc into the Asterinas kernel; crabc targets its userspace.
- Linux x86-64 and AArch64 little-endian only, with the Asterinas architecture
  matrix driven by actual bootable targets. Use modern Linux as the development
  and differential host. Audit the current 5.10 floor; choose a modern minimum
  from deployed XSH targets and Asterinas syscall support, not a version number
  alone. Do not silently assume clone3, rseq, futex2, pidfd, vDSO, or newer
  madvise behavior on Asterinas. Probe and test necessary facilities; prefer
  simple shared mechanisms to speculative fallbacks or kernel-specific forks.
- Own the native ABI, interpreter identity, public layouts, and toolchain
  target/configuration. Existing interpreter names are already distinct
  (`ld-crabc-x86_64.so.1` and `ld-crabc-aarch64.so.1`). Preserve the current
  musl-shaped layouts, triples and symbols wherever sufficient to build
  unmodified Rust std, libc bindings and C dependencies against owned inputs.
  Independent product identity does not require incompatible layouts or a new
  Rust target triple. Change ABI only for a concrete safety/performance win,
  with verified compiler/headers/bindings and migration cost; no speculative
  Rust fork. Rebuild consumers from source; no promise of musl or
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

## Forge integration

Forge is a shared compiler backend and Cargo/build integration dependency,
not another userspace runtime consumer. Improve the common
[laputa-systems/forge](https://github.com/laputa-systems/forge) source rather
than maintain a crabc-private backend. Coordinate tested revisions across the
crabc sysroot, XSH products and Asterinas kernel/guest builds; a Forge-built
kernel does not prove a Forge-built crabc userspace, or the reverse.

1. **N0: pin and prove the interface.** Record the Forge source/release,
   backend digest, matching rustc identity, target and actual per-crate codegen.
   Reuse the consumers' Buildlib tool locks and Forge entry points. Preserve
   the current LLVM distribution control. Start with existing no_std/CRT/TLS
   and Rust-consumer fixtures, then the unchanged XSH product recipe; qualify
   `build-std`, `dist`, panic strategy, CPU flags, static PIE and LTO explicitly.
   Differences or LLVM fallback are labeled, never silently called equivalent.
   Do not bump the pinned compiler, rebuild the core image or broaden the
   toolchain merely to obtain a first green Forge result.
2. **N2: close owned inputs through Forge.** Forge must honor the selected
   crabc linker, CRT, headers, libc, builtins and required unwind provider.
   Disable automatic musl/self-contained target inputs for the owned path.
   Separate host build scripts/proc-macros from target objects, and route every
   target C/assembly build through the audited compiler/archiver environment.
   Reuse crabc's existing link/member/ELF checks; add only bounded support for
   the actual consumer's native archives, profiles and flags. Include crabc's
   direct rustc CRT/builtins producers in backend accounting; a Cargo wrapper
   does not change them. Reuse Asterinas FG-1–FG-3 for kernel codegen/boot work.
   Forge backend defects belong in Forge with reduced correctness tests; runtime/ABI defects
   belong in crabc. Preserve raw failures and consumer semantics.
3. **N2/N3: make cache identity follow product identity.** Initially use fresh
   Cargo target directories and isolated Forge stores (or `--no-store`) for
   each runtime, allocator and codegen cohort. Prove that changed headers, CRT,
   libc/allocator, linker helpers, backend or effective flags invalidate the
   affected objects and final link before sharing caches. Audit inputs selected
   indirectly through crabc linker environment, not just paths in rustc argv.
   Reuse Forge's existing store and diagnostics; do not add a second cache or
   receipt framework.
4. **N4: measure build and runtime improvements separately.** Compare cold,
   warm, no-change and bounded-edit builds with the same pinned source and
   product settings, recording wall/CPU time, memory and cache state. Runtime
   measurements keep codegen fixed when comparing runtimes or allocators,
   then vary Forge/LLVM on one fixed runtime/provider. Preserve per-workload
   behavior and tail-latency evidence; a faster build is not a faster program.
   Set build-time budgets from its own baseline, separate from runtime budgets.
5. **N5: promote a coherent integration.** Replay clean and cached builds from
   recorded Forge/compiler/product pins and inspect resolved target inputs.
   Run the selected native Linux and Asterinas consumers, keeping existing
   musl/glibc and LLVM controls. State the architecture, codegen, feature and
   fallback matrix. Share/upstream common Forge fixes and pin their release;
   do not remove an established control or claim full Forge coverage because
   a wrapper command succeeded.

These are consumer-driven integration obligations within the native gates.
They do not authorize a compiler rewrite, generic Cargo compatibility project,
new target platform or automatic N0 budget extension.

### Separate research: MetaISA compiler-runtime co-design

**Owner authorized 2026-12-19; not started, manually activated.** Crabc is a
first-class participant in the Forge-led
[MetaISA research campaign](https://github.com/laputa-systems/forge/blob/main/docs/meta-isa-research.md)
(R4, with an independent synthetic-provider pilot alongside R1). The research
tests whether a consumer-owned native runtime and compiler can share
machine-checkable semantic contracts, improving performance and correctness
without weakening the Rust, C or Linux ABI. It is separate from N0–N5, the
static-runtime P0 and allocator promotion work; none of their gates, waivers
or priorities changes.

Crabc owns the semantics and implementation of the exact runtime providers;
Forge owns representation, inference, validation, lowering and codegen.
Reuse the owned static product, typed Rust interface, link-provider receipts,
and existing copy/fill and allocation work. Do not invent a parallel runtime,
private compiler, general-purpose ABI, or additional receipt framework.

1. **Synthetic contract:** agree on a small versioned provider-bound contract
   and a negative identity/substitution test with Forge. Start with exact
   copy/fill extent, overlap and alignment semantics; distinguish initialized
   bytes, volatile/atomic effects and valid memory bounds. The normal ABI
   remains usable without experimental metadata.
2. **Owned-provider pilot:** bind the compiler assumption to the actual
   Crabc implementation selected at link time. Validate against independent
   semantics and the existing owned-link evidence. Link identity is not
   semantic proof. Reject a mismatched provider or recompile conservatively;
   never silently trust a symbol name.
3. **Allocation/lifetime pilot:** after the exact-memory witness, investigate
   freshness, layout, allocation-family matching and temporary storage
   elimination using existing Crabc and XSH allocator interfaces. Preserve
   failure/OOM, realloc invalidation, initialization, aliasing, lifetime,
   error and concurrency behavior. Typed resource contracts are a later
   bounded experiment, only if real consumer profiles justify them.
4. **Measure independently:** on a pinned native x86-64 workload compare
   optimized Forge + Crabc with MetaISA contracts off versus on, and retain
   the ordinary LLVM/Forge and musl controls from the authoritative plan.
   Seek at least 5% representative-workload throughput improvement or the
   plan's meaningful allocation/copy attribution alternative, plus a new
   mechanically checked cross-boundary invariant and passing negative
   provider controls. A separately justified correctness-only result may
   warrant a narrow feature. Report blocked or unverified properties.
5. **Qualify before adoption:** reuse XSH's sealed static artifacts and
   paired Linux/Asterinas guest replay; kernel and userspace experiments
   remain independent. Only after the x86 gate consider AArch64. Keep
   conventional C/Rust and kernel interfaces intact; no blanket memory-safety
   or hardware-capability claim on software-only x86.

All experimental changes live on a separate research worktree/branch coordinated
with Forge. No consumer repin, default change, automatic activation, production
allocator expansion, or displacement of existing qualification work. The
Forge plan owns the research gates; the
[fleet roadmap](https://github.com/laputa-systems/stuff/blob/main/docs/roadmap.md#campaign-metaisa-research)
owns cross-repository activation. This entry is not a second campaign queue.

### Hardware-backed memory tagging (MTT / MTE)

Owner requested 2026-12-19; parked pending manual activation. Participate in
[Forge's bounded memory-tagging research track](https://github.com/laputa-systems/forge/blob/main/docs/research/meta-isa-memory-tagging.md)
through the allocator and runtime boundary audit: allocation/free/realloc,
alignment/layout, tagged pointer representation and conversions, foreign calls
and syscalls, and the actual XSH allocator ownership boundary. Compare simpler
existing mechanisms first. No allocator replacement, new public contract, or
change to production hardening defaults; executable MTT support and a named
consumer are required before an implementation pilot. Existing N0–N5 and
promotion gates stay unchanged.
See the [Forge MTT archive and technical index](https://github.com/laputa-systems/forge/blob/main/docs/research/references/mtt/README.md) for the original specifications and page references.

### Joint guest qualification

Sequence the selected XSH userspace with Asterinas before expanding the
runtime. This is the N2/N5 guest gate, not permission to start allocator
adaptation, broaden libc, or replace the default guest.

1. **Pin and replay the userspace.** Use the existing N0 static XSH
   recipe with the reviewed Forge release. Record source/lock revisions,
   backend and runtime digests, exact link inputs, and the resolved
   CRT/libc/builtins/unwind/allocator providers. Start with a clean
   `--no-store` output and pin its SHA-256; keep warm-store evidence
   separate while FRG-2
   remains open. Preserve the existing LLVM distribution control.
2. **Vary only the kernel.** Boot the byte-identical Crabc-linked XSH
   as `/init` on the pinned Asterinas control and the
   [opt-in Forge-runtime candidate](https://github.com/laputa-systems/asterinas/tree/a9ca5325ff0bc0c421b1f3d7e312c03b73c85041).
   Use matching QEMU TCG settings and witness inputs. Require a PID 1
   marker, exact SQLite results, and the expected missing-init negative.
   An input-lock mismatch is not a pass: record it and qualify or repin
   it explicitly. The [alternate pair replay](evidence/native-consumer-closure.md#joint-guest-qualification-2026-12-13)
   now passes with recovered control `34e18c3d…` and audited native
   candidate `33ea85a4…`; the original `6b08c685…` remains unqualified.
3. **Vary only the runtime.** On one fixed kernel, compare the
   Crabc-linked XSH with a musl-linked XSH from the same source and
   settings. Match the codegen backend when isolating libc. Keep the
   existing LLVM+musl result as a distribution control, not a
   single-variable libc comparison if the backends differ.
4. **Expand after the pair passes.** Add only syscall and runtime cases
   needed by selected XSH workloads; send kernel ABI failures to
   Asterinas, runtime/ABI failures to Crabc, and backend/cache bugs to
   Forge. Keep broad timings waived and allocator adaptation and runtime
   expansion held. The consumer-owned P0 slice above uses these existing
   gates for its bounded cases. Full Forge-built kernel sysroot qualification runs
   independently; these guest results do not promote it or satisfy KVM
   or release gates.

## Sequence

Run independent evidence tasks concurrently; one integration owner reviews and
merges small tested changes. N0 is the initial funded feasibility tranche.
N1 donor inspection, baseline and a small dependency-cycle proof may run
alongside it within that cap; full adaptation requires the N0 decision.
N2–N5 require their stated prerequisites and a funded go decision.
No broad new compatibility campaign.

| Lane | Work | Exit |
| --- | --- | --- |
| N0 — Feasibility and consumer closure (P0) | Apply the investment gate above; refresh/pin XSH, Asterinas and Forge. Map binaries, PID1/coreutils, Rust std/FFI and transitive C dependencies, exact Forge/LLVM recipes, build/link/cache inputs and selected guest executables. Inspect imports, relocations, headers, runtime traces, error paths and syscalls, including enabled optional features. Classify current capabilities as required, internal dependency, parked or removable. | Investment-gate decision, consumer/build closure, executable witnesses or named blockers, cost attribution and proposed runtime/build budgets. |
| N1 — XSH allocator (P0) | Temporarily vendor the actual XSH allocator, then adapt to crabc's owned primitives. See allocator contract below. | Standalone donor tests plus native allocator lifecycle and C/Rust ABI tests pass; no libc recursion or hidden dependency. |
| N2 — Native ABI, Forge and kernel boundary (P0) | Qualify the existing native sysroot, Forge codegen/owned-input/cache integration and minimal shared Linux/Asterinas ABI; introduce incompatible changes only if justified. Measure syscall and memory semantics on both kernels; propose targeted kernel improvements where valuable. Simplify loader/CRT/TLS/thread/process paths against N0. | Rebuilt XSH executes the selected corpus with no foreign runtime; Forge/LLVM inputs and fallbacks are explicit, cache invalidation is demonstrated. Required kernel semantics pass; unverified facilities remain named blockers. |
| N3 — Cut scope (P0) | Prune unsupported public symbols, headers, facade APIs, dependencies, build modes, backends and tests only after dependency/ABI closure and runtime checks. Migrate the old parity/receipt dispatch to consumer-driven acceptance, keeping useful independent correctness tests and old reproducible evidence. Delete dead implementations rather than maintain a compatibility fork. | Smaller product and maintenance surface, no dangling symbols or references; removed capabilities explicitly recorded, existing relevant failures not hidden. |
| N4 — Performance and hardening (P1) | Profile actual XSH/Asterinas workloads and improve allocator, startup, mappings, threads, TLS, exec, IPC and filesystem paths. Measure Forge cold/warm/edit build costs separately; improve shared codegen where consumer evidence warrants it. Explore CFI, hardened jump/exit metadata, W^X/RELRO and CET/PAC/BTI where toolchain and kernel support them, prioritizing real threats and measurable cost. | End-to-end runtime and separately reported build improvements, relevant stress/fault tests and backend-specific hardening evidence; no unsupported mitigation claims. |
| N5 — Integration and promotion (P0) | Source-build through the pinned Forge integration and boot selected Asterinas userspace with crabc; run XSH scripts and substantial corpus, including init/PID1 if selected. Replay with clean/cached inputs and retained LLVM/runtime controls. Remove temporary backend after a shared-source decision and promote only on recorded results. | Coherent Forge/compiler/runtime pins, clean artifacts, independent replay, explicit architecture/codegen/feature matrix and no unresolved required safety/correctness blockers. |

## Allocator: XSH-first, Asterinas-aware

The authorized starting point is [XSH's `crates/xsh-allocator`](https://github.com/laputa-systems/xsh/tree/master/crates/xsh-allocator),
not a new general-purpose malloc or further mimalloc-port fidelity work.
It is an experimental no_std MIT Rust extraction of Bun's bitmap allocator, with out-of-line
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
   In particular, current Linux reserve uses MAP_NORESERVE, access changes
   use mprotect, purge uses madvise, and the donor uses pthread keys, atfork,
   compiler TLS and a scavenger thread. Verify actual guest semantics and
   limits (page granularity, zero-after-discard, lazy physical backing,
   fork/COW, futex waits, OOM/overcommit and VM accounting). The donor's two
   4-MiB emergency pools, large reserved arenas, optional huge-page paths,
   JavaScript-specific failure policy and diagnostics are candidates for
   removal or retuning, not invariants. Never infer resident or guaranteed
   committed memory from address reservation or mprotect alone.
3. Exercise early CRT/loader allocation before TLS, static and required dynamic
   startup, constructor/destructor reentry, pthread lifecycle, remote frees,
   multithreaded fork and child allocation, OOM, errno, zero-size/alignment,
   checked calloc overflow, realloc failure ownership, invalid/double-free
   detection and metadata isolation. Make bootstrap ownership explicit: a
   bounded raw-mapping or static bootstrap path with defined free/realloc
   ownership and transition to normal heap, no second permanent heap.
   Register fork/thread hooks before concurrent allocation; no allocation in
   child repair or failure reporting, no unwinding across GlobalAlloc/C.
   Verify allocator interposition/visibility, C/Rust ownership boundaries,
   aligned allocation, malloc/free/realloc and errno contracts, no duplicate
   global allocator or conflicting mi_* symbols, and untrusted environment
   handling in secure execution. Test selected C malloc-family contracts
   and Rust GlobalAlloc/Layout paths independently. C++ allocation only if
   N0 requires it. Never claim safe arbitrary raw-pointer use.
4. Benchmark the same XSH corpus and Asterinas processes against current XSH
   allocator, crabc C mimalloc and pinned musl/mallocng where runnable. Use
   a controlled matrix: unchanged XSH on musl + default mimalloc, same
   musl + donor; owned crabc + existing backend and equivalent XSH allocation
   selection; then crabc + integrated donor with XSH routing Rust allocations
   through the same provider. A same-runtime allocator comparison and a
   same-allocator runtime comparison are separate; pin exact mimalloc
   versions or report version effects. Check C/SQLite allocation separately.
   Capture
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
syscalls as diagnostics rather than hard universal musl ceilings. Predeclare
per-workload numerical budgets after baseline collection but before candidate
optimization. As initial proposed investment thresholds, require a reproducible
>=10% elapsed/CPU improvement on at least one preselected important workload or
>=25% improvement in post-idle/peak memory on a named pressure workload, with
no >5% elapsed/CPU regression on priority rows (or a baseline-derived absolute
noise allowance for sub-ms cases), no material growth in memory/footprint or
P95/P99 latency, and exact behavior. A security/maintenance-only win may justify
an explicitly approved alternative gate, not a silent waiver. Thresholds are
proposals to ratify at N0, not measurements or universal release requirements.
Use balanced interleaved release builds, warm/cold/cache-labeled runs, sufficient
samples and raw results; no aggregate score hiding per-row regressions.
Use same hardware, kernel, build mode and workload for comparisons; report
Linux and Asterinas separately. Security/correctness is never traded for speed.

Every retained boundary needs source and runtime evidence, including error
paths; missing PMU, KVM or native architecture access blocks only the affected
claim, not source work or other tests. Prefer cloud/native Linux and use
Asterinas VM/KVM where available; an ordinary Linux test is not an Asterinas
boot test. Maintain explicit blockers; no simulated or stale receipt is a
substitute. Promotion is an owner decision on recorded evidence, not feature
counts or a green historical F2 receipt.

Resume the [held N0 executable pass](evidence/native-consumer-closure.md):
restore the pinned environment, refresh consumer/Forge pins, close the bounded
link-admission gaps, prove static linkage and bound potential value. N1 may
inspect/stage the donor and run the baseline within the N0 cap; no full
allocator or ABI rewrite before the investment decision. No work on
expanding musl parity, speculative portability or generic allocator coverage.

## F0–F3 record

The native campaign superseded the F0–F3 feature-completion campaign. Its plan
and the F3 measurement log stay in Git (`git show 45b7bdcdd:plan.md`); the facts
below are still cited or still bind.

### F2 acceptance

F2, the D25 dual-native correctness milestone, was accepted on 2026-12-01 at
`61f6b56faaa6843c4baab9c5b8eb4b9915141042` on `candidate/arm-cand4` (main plus
the provisional declaration). Both native candidates completed all 86 steps with
`complete: true`, `fresh: true` and all seven correctness gates
(`compat.abi-differential`, `compat.posix-process`, `compat.resolver-network`,
`compat.loader-corpus`, `consumer.rust-std-lto`, `consumer.source-build`,
`capability.accounting`). `performance.release` was deferred under D23.

| Native | Product source sha256 | Candidate evidence |
| --- | --- | --- |
| x86-64 | `9a45af5c…7ab573a2` | threadripper `~/repos/crabc/.work/wt/x86-cand4`: `.work/x86_64/feature-complete/summary.json`, chain `.work/x86_64/qualification-receipts/chain-capability.accounting-1796092838498176602-cqfaoeee/receipt.json` |
| AArch64 | `0cbf0956…b79f1ef9` | ctrs devbox `crabc:/work/crabc/.work/wt/arm-cand4`: `.work/aarch64/feature-complete/summary.json`, chain `.work/aarch64/qualification-receipts/chain-capability.accounting-1795996593825193046-hlmkeq6n/receipt.json` |

Core images were x86-64 `sha256:b243d937…` and AArch64 `sha256:7b7cd03d…`
(the 2026-11-22 build of `6161b069d`, rustc `nightly-2026-11-09`). Both hosts
used 4 KiB pages; 16 and 64 KiB pages are untested. zlib 1.3.1's `example` and
`minigzip` built through the installed static sysroot of the accepted x86
product and passed. Unresolved and not claimed fixed: CRAB-6, CRAB-11's
`getset` progress proof, CRAB-24 and the CRAB-9/CRAB-10 debt. F2 qualified no
performance and claimed no public x86 support. The native campaign superseded
F3, the performance rebaseline, before it completed.

### Performance waiver (D23)

D23 (owner decision, 2026-11-12) waived every runtime performance and
resource-efficiency gate until F2: time, throughput, latency, instruction and
syscall counts, musl ratios, RSS, PSS and peak memory, allocation counts and
size budgets. A skipped cost gate stays deferred, never passed, and an observed
regression stays observed. Memory safety, ownership, allocation-failure
behavior, lifecycle leaks, bounded parsing, termination, race freedom and
hardening remained correctness obligations. Native measurement now follows
[Acceptance and measurement](#acceptance-and-measurement).

### Preserved decisions

- **D1/D9:** allocator-attributed observations stay labeled, never hidden.
- **D2:** generated musl assembly and its generators stay untouched.
- **D20:** one definition of each `mem*` symbol in `libc.so`; self-relocation
  makes no `mem*` call.
- **D21:** hardening outranks cost.
- **D22:** qualification tests caller-visible behavior, not per-symbol ELF or
  receipt proofs.
- **Math reference (closed):** `7a8839caf`/`f3edf363c` admit exact corrected
  binary64 power identities and `f4aa674bf` bounds arm64 musl departures by
  named difference contracts with rejection tests. A new failing math case is
  an ordinary blocker; never trim the libc-test aggregate.
- **Runtime hardening:** PIE, non-executable stacks, page-level W^X, effective
  RELRO, eager binding and explicit library search rules stay mandatory under
  the selected [profile](../COMPATIBILITY-PROFILE.md#runtime-hardening-profiles).
  Each change runs its area's protection and failure-path tests.
- **Branches and worktrees:** existing `archive/*`, `cohort/*`,
  `integration/*`, `lane/*`, `parked/*`, `proof/*`, `recovery/*` and
  `review/*` branches are not adopted automatically, and parked allocator
  branches are never merged. `git worktree list` is authoritative; never delete
  unique source, failed evidence or unresolved ignored files.
