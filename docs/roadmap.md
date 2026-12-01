# Roadmap

This is the single plan for this repository: all current and future work, and the handoff for resuming it. Campaigns are sections below, and their items interleave in **Sequence**. "Resume the roadmap" means continue from **Status**.

## Status

**F2 accepted 2026-12-01 (D25 dual-native correctness milestone).** The tested commit is `61f6b56faaa6843c4baab9c5b8eb4b9915141042` on `candidate/arm-cand4` (pushed). Both native candidates completed `complete: true`, `fresh: true` at that SHA with all 86 steps and all seven correctness gates; `performance.release` is deferred under D23. Product source digests are x86-64 `9a45af5c…7ab573a2` and AArch64 `0cbf0956…b79f1ef9`; evidence details and the core image IDs are in [plan.md Status](../plan.md#status-and-first-action). `capability.accounting` reports all 223 frozen capabilities implemented-foundation, and the ledger has 25 foundation-verified families with only `performance.release` planned (`promotion_ready=False`, `public_support=False`). CRAB-6, CRAB-11's `getset` proof, CRAB-24, the x86 allocator M2 receivers and CRAB-9/CRAB-10 debt remain open and are not claimed fixed. Performance qualification, public x86 promotion and F3 are not started. The next phase, proposed but not started, is one real downstream consumer through the installed sysroot, then measured performance and memory work with the existing harness.
The campaign plan remains in [plan.md](../plan.md) because the allocator source-map validator requires that file as evidence and the parity ledger asserts its ownership. Migrate it here after those dependencies are removed.
The accepted status and its evidence live in [plan.md Status](../plan.md#status-and-first-action). Do not resume M6 candidates or start F3 without a new owner decision.
