# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

**F2 accepted 2026-12-01 (D25 dual-native correctness milestone).** The tested commit is `61f6b56faaa6843c4baab9c5b8eb4b9915141042` on `candidate/arm-cand4` (pushed). Both native candidates completed `complete: true`, `fresh: true` at that SHA with all 86 steps and all seven correctness gates; `performance.release` is deferred under D23. Product source digests are x86-64 `9a45af5c…7ab573a2` and AArch64 `0cbf0956…b79f1ef9`; evidence details and the core image IDs are in [plan.md Status](../plan.md#status-and-first-action). `capability.accounting` reports all 223 frozen capabilities implemented-foundation, and the ledger has 25 foundation-verified families with only `performance.release` planned (`promotion_ready=False`, `public_support=False`). CRAB-6, CRAB-11's `getset` proof, CRAB-24, the x86 allocator M2 receivers and CRAB-9/CRAB-10 debt remain open and are not claimed fixed.

**Paused 2026-12-01.** F3 stopped on `main` at implementation revision `85652067f`. The zlib 1.3.1 downstream smoke passed. Loader differential tests and the focused performance adapter tests passed on the F3 changes. Full qualification is pending.

**Resume the roadmap.** From the primary checkout run `codex-campaign-closeout.py cancel`. On native x86 `main`, follow the x86 setup sequence for the pinned image and corpus, then run `scripts/lanes/prepare-worktree.sh`. Run `./scripts/dev-x86_64.sh qualification-candidate --work .work/x86_64/feature-complete --profile correctness --inputs .work/x86_64/inputs.json --dry-run`. Once preflight passes, run the same command without `--dry-run`. [x86 setup sequence](../plan.md#status-and-first-action)

The stopped Threadripper run at `cc34be086` passed static products and built the installed, second and extracted dynamic products. It stopped during dynamic qualification. Lisa's run at `4e9a9935a` passed dynamic qualification and the POSIX differential, then stopped during POSIX os-test. Both wrote incomplete summaries. Rebuild the current candidate from `main`.

**Next slice.** Bind raw matched-LLVM instruction trials to the release collector's source, installed product and exact roster. The earlier startup measurement exceeded the 1.10× instruction cap, and first-use allocator calls exceeded the syscall cap. Keep the pinned allocator and release bounds while addressing those failures. Qualify the three C attempts and the native facade on quiet Lisa, then run the eight-gate full profile. Public x86 promotion remains a separate decision.

`lane/f3-opt` is integrated. The pre-existing `lane/conform` Cargo mirror experiment and `lane/docs` mdtool cleanup remain parked outside F3. The allocator source-map and parity ledger still reference [plan.md](../plan.md).
