# XSH promotion on native Linux, 2026-12-16

**NO-GO on both architectures.** [Run 49843117112](https://github.com/joshuarli/crabc/actions/runs/49843117112)
used Crabc `2549a4cd9`, XSH `b19c652148cf3cbc3f6bd8eac457a85d36d03d92`
and [Forge 4aafc513](https://github.com/laputa-systems/forge/actions/runs/49644025625).
Both authenticated static pairs passed. Keep stock musl until the native
and [joint guest gates](../roadmap.md#joint-guest-qualification) pass.

## Exact native comparisons

Crabc and musl agreed on every outcome and skip reason within each
architecture. Each provider ran the same 17,579 IDs. Counts below are
passed, failed and skipped per provider.

| Linux host | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| x86-64 | 17,231 | 0 | 348 |
| AArch64 | 17,230 | 0 | 349 |

All 16 exact shards exited 2. The comparison requires a complete inventory,
so both comparisons failed. On each host 120 cases require private util-linux
IPC, mount and PID namespaces, 38 reported unavailable unprivileged user
namespaces and 27 lacked their fixture environment. The only cross-architecture
difference was the x86 CRC instruction selection test, which skipped on ARM.

## Rust and nested native tests

All four jobs supplied 29 pairs of receipts and executable hashes.
The two providers listed the same executables per architecture. Every
Crabc output hash matched its receipt. Every musl receipt named the
toolchain's self-contained libc archive.

Rust counts include the nested test wrapper once and exclude the expected
refusal control. The ignored column counts the ordinary harness ignores.
Some ignored cases ran separately with privileges. Lint has a 15 s budget.

| Host | Provider | Rust passed | Failed | Ignored | Nested passed | Failed | Skipped | Lint (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| x86-64 | Crabc | 4,458 | 0 | 48 | 17,233 | 0 | 346 | 13.219 |
| x86-64 | musl | 4,457 | 1 | 48 | 17,233 | 0 | 346 | 15.174 |
| AArch64 | Crabc | 4,453 | 1 | 48 | 17,232 | 0 | 347 | 12.140 |
| AArch64 | musl | 4,453 | 1 | 48 | 17,232 | 0 | 347 | 12.406 |

The x86-64 musl control terminated the repository lint at the deadline.
The elapsed time includes termination and cleanup. Both ARM jobs failed
`cp::privileged::test_cp_reflink_always_override` because the disposable
QEMU guest firmware interface was absent. The previous sentry HVF checks
used different test bytes. No test failed only on Crabc.

## Lifecycle replay

The [previous run](xsh-promotion-9b1125a9.md) failed two nested lifecycle cases
under a temporary directory whose final component included `0otfdO`.
With the authenticated x86-64 products, both lifecycle cases passed on each
provider under both `crabc-xsh.0otfdO` and `crabc-xsh.aotfdO`. That accounts for
eight successful executions with no skips.

## Diagnostic load

Shard 4 repeats shard 1 outside the comparison. All 128 signal observations
returned the expected signal. Both x86-64 jobs completed 100 btop trials per
provider. The ARM workload ended early again (CRAB-41). Under Crabc load,
Crabc completed 47 trials and musl 46. Under musl load, Crabc completed 48
and musl 47. All 588 observed trials passed.

The introducing commit records replay steps and release hashes. Retrieve
it with `git log --diff-filter=A -1 --format=%B -- docs/evidence/xsh-promotion-b19c6521.md`.
