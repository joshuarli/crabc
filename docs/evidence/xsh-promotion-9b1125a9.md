# XSH promotion on native Linux, 2026-12-16

**NO-GO on both architectures.** Keep stock musl as the release default.
[Run 49791551215](https://github.com/joshuarli/crabc/actions/runs/49791551215)
used Crabc `ffcef1872`, XSH `9b1125a9153108f0655409599e9c30d9521d2579`
and [Forge 4aafc513](https://github.com/laputa-systems/forge/actions/runs/49644025625).
Both static pairs and 116 executable and receipt pairs verified with the
shipping allocator and target LLVM fallback disabled. Provider inventories
match and no case failed only on Crabc. The x86 musl control failed two
nested cases and neither native comparison passed. The separate
[joint guest gate](../roadmap.md#joint-guest-qualification) remains open for these bytes.

Counts are passed/failed/skipped. Rust counts ignored tests last, includes
the nested wrapper once and excludes the expected refusal control. Of the
48 ignores, 27 ran separately under privilege or in the reflink stage.
The last column gives wall seconds for
`lint_performance::repository_lint_is_clean_within_wall_budget` (limit 15).

| Native host | Provider | Native comparison | Rust | Nested native | Lint (s) |
| --- | --- | ---: | ---: | ---: | ---: |
| x86-64 | Crabc | 17213/0/348 | 4471/0/48 | 17215/0/346 | 13.407 |
| x86-64 | musl | 17213/0/348 | 4470/1/48 | 17213/2/346 | 13.756 |
| AArch64 | Crabc | 17212/0/349 | 4466/1/48 | 17214/0/347 | 8.965 |
| AArch64 | musl | 17212/0/349 | 4466/1/48 | 17214/0/347 | 12.604 |

Since [49725076608](https://github.com/joshuarli/crabc/actions/runs/49725076608),
lint went from four failures to four passes (XSH-509).
`core/tests/test-uu-sleep.xsh::test_uu_sleep_sleep_stops_after_sigsegv`
passed in shard 1 and nested on all four, including the former x86 Crabc
failure (XSH-512). Both hosted ARM jobs still lack `/dev/kvm`.
`cp::privileged::test_cp_reflink_always_override` refused to run without
the QEMU firmware interface. The [sentry HVF control](https://github.com/laputa-systems/xsh/blob/9b1125a9153108f0655409599e9c30d9521d2579/docs/roadmap.md#L274-L288)
closes XSH-505 with 3/3 fresh nonces per provider and refusals outside
the guest and for wrong or missing nonces. That evidence used rebuilt
tests at `57c2e10a0` with matching release hashes. It leaves the hosted
results above unchanged.

## Nested failure

The first x86 musl build could not open cached `hermit-abi-0.5.2.crate`
(EACCES). The [retry](https://github.com/joshuarli/crabc/actions/runs/49791551215/job/153438097949)
built successfully. In `runtime::coverage::xsh_native_tests`, only these
[dev/tests/test-lifecycle.xsh](https://github.com/laputa-systems/xsh/blob/9b1125a9153108f0655409599e9c30d9521d2579/dev/tests/test-lifecycle.xsh#L1028-L1186)
cases failed, both at `assert ready.exists()?` after 10 seconds.

- `test_a_cancelled_gate_gives_its_adapters_the_time_their_cleanup_needs`
- `test_a_cancelled_gate_removes_a_container_only_after_its_children_had_their_grace`

Lines 1054 and 1186 interpolate an unquoted path into `run {adapter}`.
The generated scripts failed before starting the adapter. In artifact
`17005883403`, `xsh-integration-nested.log` lines 17608–17615 show
`lex.invalid-octal` at 24:38 and 28:38 on the `0o` prefix in
`/workspace/.work/tmp/crabc-xsh.0otfdO/`. On threadripper both archived
x86 release pairs failed both cases with that directory name and passed
both with `crabc-xsh.aotfdO`. This is a reproducible XSH fixture defect
triggered by a random path. The Rust job retained hashes for its distinct
test binaries, so this replay isolates the cause using release binaries.

## Native comparisons

The [x86](https://github.com/joshuarli/crabc/actions/runs/49791551215/job/153438109500)
and [ARM](https://github.com/joshuarli/crabc/actions/runs/49791551215/job/153438110362)
jobs accounted for all 17,561 IDs per provider, up from 17,553. Each
nested inventory covers the same IDs. Both providers produced these
exact-set shard results.

| Host | Shard 0 | Shard 1 | Shard 2 | Shard 3 |
| --- | ---: | ---: | ---: | ---: |
| x86-64 | 4311/0/80 | 4305/0/85 | 4307/0/83 | 4290/0/100 |
| AArch64 | 4311/0/80 | 4305/0/85 | 4307/0/83 | 4289/0/101 |

Every shard skipped cases, so `xsht test --exact-ids-file` returned
2 (INCOMPLETE). Both comparisons reject nonzero exits and compare full
skip reasons. The two additional skips over nested are the chgrp basic
and verbosity cases needing a supplementary group. ARM also skips the
x86 CRC instruction check. The previous run had the same skip counts
and exit 2 except for x86 Crabc shard 1 (sleep failure, exit 1).

- Both runs on both architectures skipped
  `test_ls_capability_colors_precede_executables_and_suffixes` with
  EPERM setting a file capability. The reasons contain different temporary paths.
- On ARM `test_uu_dd_seek_past_dev` reported missing `/dev/sda1` on
  Crabc and a root requirement on musl. Previously the reasons differed
  on ARM `test_uu_dd_skip_past_dev` and x86 `test_uu_dd_seek_past_dev`.
  No x86 dd reason differed this time.

Shard 4 repeats shard 1 as diagnostic load outside the comparison. All
signal observations returned the expected signal. Both x86 jobs passed
100 btop trials per provider but the load exited 2. On ARM the load ended
early again (CRAB-41). Under Crabc load both providers passed 35 trials.
Under musl load Crabc passed 36 and musl passed 37. No observed trial failed.

Read the introducing commit for release digests and replay commands with
`git log --diff-filter=A -1 --format=%B -- docs/evidence/xsh-promotion-9b1125a9.md`.
