Prefix: CRAB
Next: 39

### CRAB-6 · P2 · Unreproduced fork-child SIGEV_THREAD timer wait failure

- **Area:** POSIX timers
- **Where:** compat/x86_64/owned_posix_timers_probe.c (`wait_count_at` and the fork child's `kernel_timer(0); thread_timer()`)
- **Problem:** In the fresh `f402e22c6` candidate, `dynamic-products` failed once on `installed/posix-timers`: the dynamic non-PIE consumer's fork child exited 1 at `CHECK(atomic_load(word) >= wanted)` after the ~2 s callback wait, so the parent failed `waitpid ... WEXITSTATUS == 0`. The same retained binary then passed 400 idle reruns and 300 reruns with every CPU saturated in the pinned image, and the identical runtime passed this case six times at `c3fd88bab`. It is either a rare fork-child timer race or a host stall over 2 s; the evidence does not separate them. Evidence is preserved in `.work/tmp/timer-flake-evidence/`. `9965c101d` adds failure-only caller, counter, observed/target values and PID/PPID while preserving the wait bound, atomic observation, errno and failure status. The pinned-image diagnostic regression passes, fails on the old probe, and the ordinary sealed static/static-PIE/dynamic PIE/non-PIE workload passes. The original failure's cause remains unknown.
- **Recommendation:** Use the retained context on recurrence, then stress the fork-child path under `perf sched`/`strace -f` to decide between a lost callback and a scheduling stall. Fix a lost callback in the timer owner; never widen the wait to hide one.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-9 · P2 · Harness tests assert source text instead of behavior

- **Area:** Qualification harness tests
- **Where:** compat/x86_64/tests/test_access_header_abi.py:64-80; compat/x86_64/tests/test_owned_posix_signals.py:164-166; compat/x86_64/tests/ (202 files read source text and assertIn)
- **Problem:** AGENTS.md forbids source-literal and prose-count tests, yet about 1,300 assertions across 202 test modules check that literal phrases, flags, scenario strings or roster counts appear in runner and probe source (e.g. `for phrase in (...): assertIn(phrase, runner)`). Equivalent edits fail them, a matching string proves no behavior ran, and every runner change, including the AArch64 convergence, must hand-edit these mirrors.
- **Recommendation:** Audit by module: delete assertions that only mirror source text where a compiled header-profile or runtime case already exercises the behavior, and replace the rest with a behavioral run; do this per family as each is touched, preserving checks that establish ABI or dispatch behavior.
- **Fix with:** test-audit
- **Effort:** L

### CRAB-10 · P2 · Architecture facts are hard-coded across hundreds of harness files

- **Area:** Qualification harness / AArch64 convergence
- **Where:** compat/x86_64/qualification_candidate.py:48; compat/corpus/run_x86.py:52; compat/lua/run.py:1235; compat/x86_64/ and scripts/ (`.work/x86_64` in ~353 Python/shell files, the musl loader path in ~73)
- **Problem:** Target triple, ELF machine, loader and oracle paths, relocation names and the `.work/x86_64` work root are written independently in producers and readers. The AArch64 convergence has repeatedly failed one step at a time on a missed x86 literal (oracle paths, control loader, COPY relocation, tmp roots), each found only by a multi-hour candidate run, and a reader that keeps an x86 fact can validate the wrong architecture.
- **Recommendation:** Make compat/x86_64/native_arch.py the sole owner of per-architecture facts (arch, triple, machine, loader/oracle paths, work root) and have drivers read them from it; migrate consumers family by family with the CRAB-8 harness work, leaving genuinely x86-only probe data local.
- **Fix with:** single-source-of-truth
- **Effort:** L
- **Design:** docs/rfc/CRAB-8-linux-aarch64-feature-completion.md

### CRAB-11 · P2 · pthread_getspecific takes a process-wide spin lock

- **Area:** Thread-specific data
- **Where:** libc/src/c_abi/x86_64/pthread_tsd.rs:182-195,397-414,431-456,357-384
- **Problem:** The original TSD and worker-registry spins could livelock under SCHED_FIFO; `3b7e26327` and `dc8b2094b` replaced them with futex-backed locks. Signal reentry previously deadlocked in both main and worker handlers (6/6 each on AArch64). Current-thread get/set now use the owned thread's atomic slots without either lock. On native AArch64, six trials each of `signal`, `signal-worker`, `delete`, and `registry` completed, including signal-handler get/set concurrent with key creation/deletion. The dynamic reproducer remains unrun. The separate `getset` setup stall is not specific to crabc: under the same pinned-image watchdog, SCHED_FIFO priorities and CPU affinity, the pinned-musl control also stayed in setup with zero waiter rounds until RLIMIT_RTTIME killed it; its owner had already executed billions of operations. A crabc trial showed the same state. Both implementations can also complete in this environment. The observation does not establish the underlying VM scheduling cause or rule out other crabc defects.
- **Recommendation:** D25 M4 owns the remaining progress question. Investigate the shared native arm64 VM scheduling stall or repeat the test on another native arm64 host; retain the control and limits. Run the dynamic reproducer. Contention cost alone stays deferred.
- **Fix with:** lifecycle-concurrency
- **Effort:** M

### CRAB-27 · P2 · Dynamic reproducibility build takes the first build's compiled libc from kache

- **Area:** Product reproducibility · qualification
- **Where:** scripts/native_build_tools.py `environment()` (`RUSTC_WRAPPER=/usr/local/bin/kache`, `KACHE_CACHE_DIR=.work/<arch>/kache`); scripts/build_x86_64_owned_dynamic_sysroot.py; libc/build.rs:82 and libc/src/c_abi/x86_64/static_archive_member.rs:40
- **Problem:** `dynamic-products` builds the installed product and then a second one to compare with it. In the `83e219ecb` run the second build's crabc-libc (`c`) was a kache `local_hit` in 18 s under the same key `2323d728…` as the first build's 289 s miss. Every dependency, build script, the builtins, the CRT objects and both attachment objects also hit; only `ldso` compiled, because its `--emit=dep-info` output is not cacheable. The comparison therefore shows that the cache returns what it stored, not that two compilations agree. The static reproduction does recompile libc, but by accident: it `include!`s `$OUT_DIR/musl_objects/<stem>.rs`, and `OUT_DIR` sits under a random stage tempdir, so its key changes on every build. Events are in Lisa's `.work/wt/f3-release-integrated/.work/x86_64/kache/events.jsonl`.
- **Recommendation:** Give the second build its own empty `KACHE_CACHE_DIR` (or no wrapper) so it compiles, and decide whether that cost (about 5 minutes of libc compile at Lisa's usual load) belongs in the `correctness` profile. Acceptance: the second build's kache events record misses for crabc-libc and the products still compare equal.
- **Fix with:** root-cause
- **Effort:** S

### CRAB-38 · P3 · Fixed subprocess and module timeouts fail the suite on a loaded host

- **Area:** Harness tests
- **Where:** compat/x86_64/tests/test_owned_static_consumer_matrix.py (5 s subprocess bounds in `test_timeout_kills_the_whole_owned_process_group` and `test_serial_comparison_is_an_explicit_four_worker_opt_in`); the 300 s per-module cap in scripts/test_python.py, hit by compat/x86_64/tests/test_owned_posix_native_observations.py (about 318 s alone with `--jobs=1`)
- **Problem:** On 2026-12-14, threadripper ran at a load average of 32–38 on 32 cores with other lanes. Full host and image runs of `scripts/test_python.py --all --jobs=8` then failed on these timeouts: one 5.013 s run against the 5.0 s bound, and up to six modules at the 300 s cap. Every one passed when rerun alone. The suite's exit code therefore depends on host load. The lanes reran modules by hand to tell load from regressions, which is exactly the base-comparison practice CRAB-31 removed.
- **Recommendation:** Give fixed wall-clock bounds headroom proportional to the work, or measure and report the host load and skip with a reason only when it is over budget (as CRAB-31 did for the kill tests). Split or speed up modules that sit near the module cap. Acceptance: both full suites exit 0 on threadripper while another `--jobs=8` suite runs beside them.
- **Fix with:** test-audit
- **Effort:** M

### CRAB-37 · P3 · A fresh threadripper worktree cannot be prepared: corpus inputs 404 and the mimalloc tarball is never fetched

- **Area:** Worktree preparation, harness inputs
- **Where:** scripts/lanes/prepare-worktree.sh; the owned package corpus `.apk` inputs; compat/allocator/.cache/mimalloc-3.5.0.tar.gz (pinned in compat/upstreams.toml)
- **Problem:** On 2026-12-14, `prepare-worktree.sh` aborted in a new threadripper worktree because upstream returns HTTP 404 for the pinned corpus `.apk` inputs. `test_x86_64_source_map.py` then reported UNVERIFIED, because no worktree had `compat/allocator/.cache/mimalloc-3.5.0.tar.gz`. Fetching it from the pinned URL gave the pinned sha256. Both problems surface only in a fresh checkout. They hide behind caches in the old ones, so a lane on a new host silently gets less verification.
- **Recommendation:** Serve pinned inputs from a project-owned mirror or cache rather than upstream mirrors that drop old packages, and make preparation fetch every pinned harness input it needs, the mimalloc tarball included. Acceptance: `prepare-worktree.sh` exits 0 in a new worktree on a host with an empty cache, and the image suite then reports no UNVERIFIED module.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-36 · P3 · The perf engine fixture sometimes reports zero thread CPU time, so the m9 gate module flakes

- **Area:** Harness tests, allocator perf engine
- **Where:** compat/allocator/perf-x86_64/engine-fixture.c (per-thread `CLOCK_THREAD_CPUTIME_ID` brackets); compat/allocator/perf_engine_x86_64.py `parse_timed_output`; compat/allocator/tests/test_perf_engine_x86_64.py `FixturePeakHookTests.test_every_timed_driver_pauses_once_at_its_peak_state`, run by compat/allocator/tests/test_x86_64_m9_gate.py
- **Problem:** At main `e8dbfba3f` in the pinned image on threadripper, the `realloc_grow` peak-hook case fails about one run in three with `fixture batch record must have positive time, CPU time, and operation count: 'batch ns=185143 cpu_ns=0 ops=36'`. The batch is too short for the participant's thread CPU clock to advance. The test checks peak-hook pausing, not timing, but it runs a real timed sample through the strict parser. So `scripts/lanes/rust-check.sh python3 -B scripts/test_python.py --all` is not deterministic. It passed twice and failed once in three consecutive runs of the module, once each with and without network.
- **Recommendation:** Give the peak-hook test batches long enough to register CPU time, or have it parse with the peak-hook grammar alone. Keep the strict positive-CPU check for real measurements. Acceptance: the module passes twenty consecutive runs in the image.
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
- **Where:** the `aio` dynamic case `dynamic-non-pie-direct` row `fresh-signal`; the package corpus `sqlite3` case and its 12 s case timeout; `resolver-cancellation` case `dynamic-non-pie-direct-query-reuse-cancel-udp` and its 10 s bound (compat/x86_64/owned_resolver_cancellation.py `CASE_TIMEOUT_SECONDS`)
- **Problem:** On Lisa at load 20–28 on 8 CPUs, `aio` failed once with `fresh-signal-handler-close-pending=observed attempt=126`, and `sqlite3` hit its 12 s timeout once while the disk was busy. On 2026-12-05 at load about 12, step `combined-sysroot` failed on the resolver case with exit 124 and empty output while about 30 sibling cases finished within the minute. The retained binary then passed 2,320 runs (idle, 16 and 32 busy loops on 8 CPUs, disk pressure) and the pinned-musl control 1,000. File times show the failing case took about 15 s against its 10 s bound and a second product's container stalled about 11 s in the same seconds, which points to a host stall; every resolver wait in the case has a one-second deadline, so a lost cancellation would fail with a message, not silently. A rare lifecycle deadlock is not excluded. Any one of these fails a multi-hour fresh run. `dfd34332a` records the blocked process tree before a timed-out resolver case is killed (`<name>.timeout-state.txt`), and Lisa's `~/qualification-evidence/crabc/host/stallmon.log` records host stalls by the second while a run is in progress.
- **Recommendation:** On recurrence read the timeout-state file and the stall monitor for that second: a thread parked on a futex with a quiet host is a runtime defect to fix in its owner; a host-wide delay is not. Do not widen a bound to hide a race. For `sqlite3`, decide whether 12 s is a correctness bound or a hang guard. Give the `aio` and corpus runners the same failure-only capture if they recur.
- **Fix with:** root-cause
- **Effort:** M

### CRAB-29 · P3 · Product builds pin CARGO_BUILD_JOBS=2 without a recorded reason

- **Area:** Product build
- **Where:** scripts/build_x86_64_owned_sysroot.py `build_runtime_inputs`; scripts/build_x86_64_owned_dynamic_sysroot.py `build_staged_payload` (two sites); parked branch `perf/product-builds` at `eb17e0272`
- **Problem:** `2170211dc` bounded the producers' Cargo concurrency and gave no reason. Two from-scratch static mallocng builds with empty kache directories, at 2 and at 8 jobs, produced byte-identical products (1,172 files, same `libc.a` and manifest) in 121.6 s and 82.3 s at load 11–15. `eb17e0272` switches the three sites to the process's CPU count. It was not merged: the dynamic sites have no identity build of their own, and the three dynamic product chains run in parallel beside timing-limited cases, so more build threads raise contention exactly there.
- **Recommendation:** State why the bound exists. If it is neither memory nor contention with the cases, run the 2-versus-N identity build for the dynamic product and merge `eb17e0272`.
- **Fix with:** none
- **Effort:** S

### CRAB-30 · P3 · Repeated qualification work that only a contract change can remove

- **Area:** Qualification harness
- **Where:** compat/x86_64/owned_text_math_locale_stdio_family.py; the text-locale-numeric and pthread family aggregates; the regex reader; compat/x86_64/crabc_cc_owned_dynamic.py and crabc_cc_static.py; `_write_json` in the collectors
- **Problem:** The wall-time lanes removed redundant work that left every check and message intact. They reported, and did not take, work that a step repeats by contract: the text family replays every reader a second time; the text-locale-numeric aggregate is collected three times and the pthread family validated three times; the regex reader re-runs its oracle; the musl oracle is traced once per product; every compiler-driver call compiles about 150 KB of product Python from source (about 110 ms, roughly 17,000 calls a run) because the product ships no bytecode; collectors `fsync` every JSON file; and the reproducibility builds run one after another.
- **Recommendation:** Decide each one as a contract question (what the step promises), not as a performance patch. Measure the step first; several are under a minute.
- **Fix with:** architect
- **Effort:** M
