# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

**F2 accepted 2026-12-01 (D25 dual-native correctness milestone).** The tested commit is `61f6b56faaa6843c4baab9c5b8eb4b9915141042` on `candidate/arm-cand4` (pushed). Both native candidates completed `complete: true`, `fresh: true` at that SHA with all 86 steps and all seven correctness gates; `performance.release` is deferred under D23. Product source digests are x86-64 `9a45af5c…7ab573a2` and AArch64 `0cbf0956…b79f1ef9`; evidence details and the core image IDs are in [plan.md Status](../plan.md#status-and-first-action). `capability.accounting` reports all 223 frozen capabilities implemented-foundation, and the ledger has 25 foundation-verified families with only `performance.release` planned (`promotion_ready=False`, `public_support=False`). CRAB-6, CRAB-11's `getset` proof, CRAB-24, the x86 allocator M2 receivers and CRAB-9/CRAB-10 debt remain open and are not claimed fixed.

**F3 active 2026-12-01.** The zlib 1.3.1 downstream smoke passed. A fresh native correctness candidate is running on Lisa at `929fa284a` with the original x86 OCI manifest pin. Static qualification passed and the three dynamic products are under test. Full qualification is pending.

**Resume the roadmap.** From the primary checkout run `codex-campaign-closeout.py cancel`. On native x86 `main`, follow the x86 setup sequence for the pinned image and corpus, then run `scripts/lanes/prepare-worktree.sh`. Run `./scripts/dev-x86_64.sh qualification-candidate --work .work/x86_64/feature-complete --profile correctness --inputs .work/x86_64/inputs.json --dry-run`. Once preflight passes, run the same command without `--dry-run`. [x86 setup sequence](../plan.md#status-and-first-action)

If Alpine has dropped another pinned APK, seed the cache from the verified x86 corpus on Threadripper and rerun `python3 -B compat/corpus/fetch_x86.py`. Lisa's preflight passed after restoring `python3-3.14.10-r1.apk` this way and checking all 59 archive hashes.

The stopped Threadripper run at `cc34be086` passed static products and built the installed, second and extracted dynamic products. It stopped during dynamic qualification. Lisa's run at `4e9a9935a` passed dynamic qualification and the POSIX differential, then stopped during POSIX os-test. Both wrote incomplete summaries. Rebuild the current candidate from `main`.

**Next slice.** Bind raw matched-LLVM instruction trials to the release collector's source, installed product and exact roster. On Threadripper, `perf-c counts` at `c961961fb` compared the installed product from Lisa against matched LLVM 23 musl. The three launcher-corrected startup trials averaged 135,411 candidate and 70,259 reference instructions, above the 1.10× cap. `allocator_64` made 23 whole-process syscalls against 11, and `memchr_guard63` made 22 against 14. Reproduce using the installed product with `perf-c counts --row startup --row allocator_64 --row memchr_guard63`. Keep the pinned allocator and release bounds while addressing those failures. Qualify the three C attempts and the native facade on quiet Lisa, then run the eight-gate full profile. Public x86 promotion remains a separate decision.

`lane/f3-opt` is integrated. The pre-existing `lane/conform` Cargo mirror experiment and `lane/docs` mdtool cleanup remain parked outside F3. The allocator source-map and parity ledger still reference [plan.md](../plan.md).
