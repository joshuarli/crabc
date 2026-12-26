Prefix: CRAB
Next: 48

### CRAB-9 · P2 · Harness tests assert source text instead of behavior

- **Area:** Qualification harness tests
- **Where:** compat/x86_64/tests/test_access_header_abi.py:63–79 and compat/x86_64/tests/test_owned_posix_signals.py:166–168
- **Problem:** The access header test requires literal phrases in the runner, and the signal test checks that scenario strings appear in the C probe. These assertions fail on equivalent source edits and can pass even if the runner or probe never executes the intended case. AGENTS.md requires behavioral checks. Both examples remain after the harness cleanup in `d8387c2bb`.
- **Recommendation:** Audit by module: delete assertions that only mirror source text where a compiled header-profile or runtime case already exercises the behavior, and replace the rest with a behavioral run; do this per family as each is touched, preserving checks that establish ABI or dispatch behavior.
- **Fix with:** test-audit
- **Effort:** L

### CRAB-10 · P2 · Native harnesses still duplicate architecture facts

- **Area:** Qualification harness / AArch64 convergence
- **Where:** compat/x86_64/native_arch.py:17–35, compat/corpus/run_x86.py:35–58 and :1205, compat/lua/run.py:1029 and :1052, compat/x86_64/qualification_candidate.py:56–57
- **Problem:** The candidate already derives its work root from `native_arch`, and the corpus and Lua runners import the same settings. The corpus still assembles the musl interpreter path in several places, and the native ARM Lua runner spells its interpreter path twice. Independent copies can drift when a producer or reader changes.
- **Recommendation:** Reuse the existing architecture settings where retained native producers and readers need the same loader or oracle facts. Migrate consumers as their families are touched. Keep architecture-specific probe data local.
- **Fix with:** single-source-of-truth
- **Effort:** L
- **Design:** docs/rfc/CRAB-8-linux-aarch64-feature-completion.md

### CRAB-11 · P2 · Native AArch64 TSD progress and dynamic signal reentry need verification

- **Area:** Thread-specific data
- **Where:** libc/src/c_abi/x86_64/pthread_tsd.rs:428 (`pthread_getspecific`) and :458 (`pthread_setspecific`), docs/rfc/CRAB-8-linux-aarch64-feature-completion.md:260 (CTRS-20)
- **Problem:** The original TSD and worker-registry spins could livelock under SCHED_FIFO; `3b7e26327` and `dc8b2094b` replaced them with futex-backed locks. Signal reentry previously deadlocked in both main and worker handlers (6/6 each on AArch64). Current-thread get/set now use the owned thread's atomic slots without either lock. On native AArch64, six trials each of `signal`, `signal-worker`, `delete`, and `registry` completed, including signal-handler get/set concurrent with key creation/deletion. The dynamic reproducer remains unrun. The separate `getset` setup stall is not specific to crabc: under the same pinned-image watchdog, SCHED_FIFO priorities and CPU affinity, the pinned-musl control also stayed in setup with zero waiter rounds until RLIMIT_RTTIME killed it; its owner had already executed billions of operations. A crabc trial showed the same state. Both implementations can also complete in this environment. The observation does not establish the underlying VM scheduling cause or rule out other crabc defects.
- **Recommendation:** Coordinate the shared FIFO setup stall with CTRS-20, or repeat the `getset` case on another native arm64 host with the same control and limits. Run the dynamic signal-reentry reproducer against a retained native product.
- **Fix with:** lifecycle-concurrency
- **Effort:** M

### CRAB-39 · P2 · Hosted ARM64 qualification lacks the pinned Crabc core image

- **Area:** Native qualification
- **Where:** compat/x86_64/core_image.py, scripts/lanes/rust-check.sh, https://github.com/joshuarli/crabc/actions/runs/49571063953/job/152636436183
- **Problem:** On ubuntu-26.04-arm, scripts/lanes/rust-check.sh cargo fetch --locked exited 1 because Docker could not inspect sha256:5b5a51f07a5c71474d2c5b6ca827cd8f0eb549de8c070b0eaee9db942daf1d53. The x86 ci-image loader excludes ARM64. The runner cannot start the sealed XSH comparison or establish any Forge result.
- **Recommendation:** Make an export of the pinned image from the native Crabc guest available to the ARM runner with its manifest intact. Verify identity and linux/arm64 before repeating the failed command and running the paired XSH suites.
- **Fix with:** none
- **Effort:** M

### CRAB-43 · P2 · Nested ARM filesystem replay loses the path of a directory permission failure

- **Area:** XSH qualification
- **Where:** .github/scripts/xsh_rust.py, https://github.com/joshuarli/crabc/actions/runs/49694489489/job/153076199868 and control run 49703635476
- **Problem:** Root cause unproven. The ARM musl nested test_fs_tree_metadata_install_and_locking failed with fs-dir EACCES. XSH reports this for opening home and for creating or opening the project directory. The original run kept no path. Both byte-identical provider pairs passed four isolated attempts and one nested replay each. Both reproduce the message with XDG_CACHE_HOME=/root/.cache and pass with a private writable cache. The induced failure does not establish the original path.
- **Recommendation:** Capture the failed directory syscall, effective identity, path and permissions at the point of failure during native nested runs. Keep the original fixture and require the unmodified test to pass on both providers. Coordinate path diagnostics with XSH.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-45 · P3 · The helper archive's reproducibility check can compare a cached object with itself

- **Area:** Compiler helpers · qualification
- **Where:** builtins/build_x86_64.py:419 (`--verify-reproducible`)
- **Problem:** The check compiles the same source twice with one kache directory, and the second compile is a `local_hit`. Every build at `f0d0f8391` showed it, with key `0947c93b…`. The provenance still records `"reproducible": true`. The static, dynamic and combined gates compile the helpers again in their second build, so their products are covered. The standalone `builtins/run_x86_64_*.sh` checks are not.
- **Recommendation:** Give the comparison build a private cache with `CRABC_PRIVATE_KACHE_DIR`. That directory must be below `.work`, and some callers write their output elsewhere, so choose its place first. Verify that the second compile is a `miss` and the archives still match.
- **Fix with:** root-cause
- **Effort:** S

### CRAB-26 · P3 · Ledger receipt replay depends on .work/<arch>/tmp and fails in promotion-closure

- **Area:** compat · qualification
- **Where:** scripts/dev-x86_64.sh promotion-closure; POSIX admission evidence under .work/<arch>/tmp
- **Problem:** POSIX admission receipts name artifacts under .work/<arch>/tmp (for example the retained companion profile requests). promotion-closure runs the ledger in a read-only container whose private tmp hides them, so its replay fails (missing or unreadable artifact), and any tmp cleanup would invalidate a retained candidate. Found while fixing step 85 (db31816bd). Qualification state: at `0d62e6011` fresh POSIX and text-family producers retain their companion evidence under the candidate. On Lisa the crypt collector passed with global tmp empty and rejected individual mutations to the request, command, compiler identity, product header and raw output. Its native inputs and evidence are retained at `~/qualification-evidence/crabc/0d62e60111dca3c426d73af29d3e634008ffb6d6/crypt-replay.tar`. The installed atomic companion also passed replay after scratch cleanup. Close this issue after read-only `promotion-closure` accepts the complete corrected candidate from a durable copy with global tmp empty.
- **Recommendation:** Have the producers keep admission inputs below the run work root instead of tmp, then make promotion-closure replay them; add a test that replays receipts with tmp empty.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-28 · P3 · Qualification cases with short bounds fail once under host load and do not reproduce

- **Area:** Qualification · asynchronous I/O, package corpus, resolver cancellation
- **Where:** compat/x86_64/owned_aio_evidence.py:71 and :727 (`fresh-signal`), compat/corpus/run_x86.py:51 and :1330 (`sqlite3`), compat/x86_64/owned_resolver_cancellation.py:142 (10 s runner bound)
- **Problem:** On Lisa at load 20–28 on 8 CPUs, the dynamic non-PIE `fresh-signal` AIO case once reported `fresh-signal-handler-close-pending=observed attempt=126`, and `sqlite3` hit its 12 s bound once while the disk was busy. The AIO row currently uses a 180 s hang guard. In the December 5 `combined-sysroot` run, the historical `dynamic-non-pie-direct-query-reuse-cancel-udp` case exited 124 with empty output. Its binary then passed 2,320 reruns and the pinned-musl control passed 1,000. The failed case took about 15 s against its 10 s bound, and a second product's container stalled for about 11 s at the same time. That points to a host stall, while the exact lifecycle failure remains unreproduced. PR #27 records the resolver observation. The current runner reports a subprocess timeout and has no `timeout-state.txt` capture.
- **Recommendation:** On recurrence, capture the blocked process state and correlate it with host stalls before changing any deadline. Check whether the corpus's 12 s limit is a correctness requirement or a hung-process guard. Preserve the AIO observation and the paired resolver control when investigating a possible runtime race.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-29 · P3 · Product builds pin CARGO_BUILD_JOBS=2 without a recorded reason

- **Area:** Product build
- **Where:** scripts/build_x86_64_owned_sysroot.py:1216, scripts/build_x86_64_owned_dynamic_sysroot.py:633 and :734, parked branch `perf/product-builds` at `eb17e0272`
- **Problem:** `2170211dc` bounded the producers' Cargo concurrency and gave no reason. Two from-scratch static mallocng builds with empty kache directories, at 2 and at 8 jobs, produced byte-identical products (1,172 files, same `libc.a` and manifest) in 121.6 s and 82.3 s at load 11–15. `eb17e0272` switches the three sites to the process's CPU count. It was not merged: the dynamic sites have no identity build of their own, and the three dynamic product chains run in parallel beside timing-limited cases, so more build threads raise contention exactly there.
- **Recommendation:** Record the memory or contention reason if the bound is still needed. Before changing it, compare two-job and higher-concurrency builds of the current dynamic product for identity and measure contention with timing-limited cases. Use the parked branch as historical evidence for the static comparison.
- **Fix with:** none
- **Effort:** S

### CRAB-30 · P3 · Repeated qualification work that only a contract change can remove

- **Area:** Qualification harness
- **Where:** compat/x86_64/owned_text_math_locale_stdio_family.py:957 and :978, compat/x86_64/owned_regex_component_receipt.py:537, compat/x86_64/crabc_cc_owned_dynamic.py:26, compat/x86_64/crabc_cc_static.py:32, compat/x86_64/run_materialized_dynamic_sysroot.sh:245–246
- **Problem:** The F3 wall-time findings in PR #26 identified repeat work that carries a qualification obligation. The retained text collector still validates the matrix at entry and again before publication. The regex reader still replays the oracle, the compiler drivers suppress bytecode writes, and the dynamic comparison still builds serially. The old call counts and timings describe the F3 candidate. Current costs for the retained paths are unmeasured here.
- **Recommendation:** Measure retained steps that affect native consumer acceptance. Before removing any work, identify the receipt, oracle, or publication guarantee it provides and preserve its evidence. The second dynamic build must keep its private compiler cache.
- **Fix with:** architect
- **Effort:** M

### CRAB-36 · P3 · The perf engine fixture sometimes reports zero thread CPU time, so the m9 gate module flakes

- **Area:** Harness tests, allocator perf engine
- **Where:** compat/allocator/perf-x86_64/engine-fixture.c (per-thread `CLOCK_THREAD_CPUTIME_ID` brackets); compat/allocator/perf_engine_x86_64.py `parse_timed_output`; compat/allocator/tests/test_perf_engine_x86_64.py `FixturePeakHookTests.test_every_timed_driver_pauses_once_at_its_peak_state`, run by compat/allocator/tests/test_x86_64_m9_gate.py
- **Problem:** At main `e8dbfba3f` in the pinned image on threadripper, the `realloc_grow` peak-hook case fails about one run in three with `fixture batch record must have positive time, CPU time, and operation count: 'batch ns=185143 cpu_ns=0 ops=36'`. The batch is too short for the participant's thread CPU clock to advance. The test checks peak-hook pausing, not timing, but it runs a real timed sample through the strict parser. So `scripts/lanes/rust-check.sh python3 -B scripts/test_python.py --all` is not deterministic. It passed twice and failed once in three consecutive runs of the module, once each with and without network.
- **Recommendation:** Give the peak-hook test batches long enough to register CPU time, or have it parse with the peak-hook grammar alone. Keep the strict positive-CPU check for real measurements. Acceptance: the module passes twenty consecutive runs in the image.
- **Fix with:** root-cause
- **Effort:** S

### CRAB-37 · P3 · Fresh worktrees lack durable package and mimalloc inputs

- **Area:** Worktree preparation, harness inputs
- **Where:** scripts/lanes/prepare-worktree.sh:29–40 and :342–349, compat/corpus/fetch_x86.py:85–133, compat/allocator/tests/test_x86_64_source_map.py:62, compat/upstreams.toml:57–67
- **Problem:** The December 14 fresh-worktree run hit upstream 404s for pinned corpus APKs. Native repins (`0333ed3c9`, `db3eb2f5a`) addressed earlier archive expiry, but preparation still relies on local seeds or the manifest URL and currently warns when the fetch fails. The fetcher supports an explicit mirror that preparation does not supply. Preparation copies mimalloc only from a populated primary cache. The source-map test reported UNVERIFIED without the archive, which was fetched manually and matched the pin. PR #30 seeds mallocng and leaves the mimalloc path as a cache copy.
- **Recommendation:** Wire a durable source for the exact pinned APKs into preparation and seed the pinned mimalloc archive when no local copy is available. On a host with an empty cache, verify that preparation materializes all pinned APKs and the image source-map check verifies against the archive.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-38 · P3 · Fixed subprocess and module timeouts fail the suite on a loaded host

- **Area:** Harness tests
- **Where:** scripts/test_python.py:51 (300 s default module cap), compat/x86_64/tests/test_owned_static_consumer_matrix.py:218 (2 s case) and :461 (5 s subprocess), compat/x86_64/tests/test_owned_loader_synthetic.py:155, compat/x86_64/tests/test_owned_pthread_stress.py:128
- **Problem:** At load 32–38 on 32 cores, full host and image runs with `--jobs=8` hit short subprocess deadlines and the module cap. The affected modules passed when rerun alone. PR #34 records two more failing attempts at the same revision: the higher-load attempt hit the 300 s cap in 12 modules and failed the loader and pthread cleanup tests. The full image suite passed at lower load without any test or deadline change.
- **Recommendation:** Give fixed wall-clock bounds headroom proportional to the work, or measure and report the host load and skip with a reason only when it is over budget (as CRAB-31 did for the kill tests). Split or speed up modules that sit near the module cap. Acceptance: both full suites exit 0 on threadripper while another `--jobs=8` suite runs beside them.
- **Fix with:** test-audit
- **Effort:** M

### CRAB-41 · P3 · Paired trace observations outlast the ARM background workload

- **Area:** XSH qualification
- **Where:** .github/scripts/xsh_observe.py observe, https://github.com/joshuarli/crabc/actions/runs/49694489489/job/153086236526
- **Problem:** Both ARM diagnostic jobs stopped at the live-load guard after shard 1 finished with explicit skips. The two jobs together completed only 72 Crabc and 73 musl trace attempts out of 200 each. This leaves the stress comparison incomplete even when all four scored native shards finish.
- **Recommendation:** Run a sufficiently long bounded workload covering shard 1 on both sides. Retain every terminal event and nonzero exit. Test early load completion and verify 100 alternating pairs per job under continuous load on native ARM.
- **Fix with:** none
- **Effort:** M

### CRAB-46 · P3 · The pinned raise-race case hangs on a busy machine

- **Area:** Signal qualification
- **Where:** compat/x86_64/run_owned_signal_handler_fork.sh:89 and :132, with libc-test `src/regression/raise-race.c`
- **Problem:** The upstream test checks `child` once, after its raise loop. If a fork signal arrives later, the new child goes on into the parent's `while (c1 < 100)` and spins forever, and its parent waits for it until the runner's 30-second limit. The orphaned children keep spinning and slow the next case. With twelve copies on four processors, pinned musl hung in 27 of 37 runs, `f0d0f8391` in 28 of 35 and the CRAB-6 fix in 28 of 34. It passes on a quiet machine.
- **Recommendation:** Keep the pinned source. Run this case without other load, or have the runner tell this hang from a product failure by first repeating it with the oracle. End the leftover children after a timeout. Do not accept a timeout as a pass.
- **Fix with:** root-cause
- **Effort:** S

### CRAB-47 · P2 · The dynamic gate cannot pass because pinned Alpine packages need functions the scope cut removed

- **Area:** Qualification · package corpus
- **Where:** compat/x86_64/public-surface.toml (`settimeofday`, `shmat`, `shmdt` and `shmget` exclusions), compat/corpus/manifest-x86_64.toml, compat/x86_64/owned_dynamic_qualification.py:128
- **Problem:** `package-corpus` fails 16 of its 34 workloads, so a complete `materialized-dynamic-sysroot` run exits 1. The loader stops with `reloc` and status 127. Alpine's coreutils 9.11 needs `settimeofday`, and its libcrypto.so.3 needs `shmat`, `shmdt` and `shmget`. The scope cut removed all four from libc. That stops coreutils, curl, openssl and ssh. The other 18 workloads pass. The product at `f0d0f8391` gives the same 34 results.
- **Recommendation:** This needs a scope decision. Either provide the four functions again, or replace the workloads that need them and state the reduced coverage. Do not make the loader ignore a missing strong symbol. Acceptance: the complete dynamic gate exits 0 on main.
- **Fix with:** root-cause
- **Effort:** S
