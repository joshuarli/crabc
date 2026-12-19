# XSH promotion on native Linux, 2026-12-18

**NO-GO on both architectures** under the
[2026-12-18 owner ruling](https://github.com/joshuarli/crabc/pull/55) on skips.
[Run 50409147603](https://github.com/joshuarli/crabc/actions/runs/50409147603)
used Crabc `727c97e7d`, XSH `2941d0c81ab3b3f6c07fa4730bfa906d5f65bd8d`
and [Forge 4aafc513](https://github.com/laputa-systems/forge/actions/runs/49644025625).
Crabc `727c97e7d` is main `1110fd27e` plus the
[gate rule](https://github.com/joshuarli/crabc/pull/55) (`a9ea785fd`) and the XSH
pin, with no libc change. XSH `2941d0c8` contains the lint budget fix (#491,
XSH-509) and the sleep and core-dump harness fix (XSH-512). Both authenticated
static pairs passed. Keep stock musl until the native and
[joint guest gates](../roadmap.md#joint-guest-qualification) pass.

## Exact native comparisons

All 16 exact shards finished, exit 2 with a summary showing skips and nothing
else non-passing. Each provider ran the same 17,780 IDs on each host, and
Crabc and musl agreed on every outcome and skip reason within each
architecture. Counts below are per provider.

| Linux host | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| x86-64 | 17,433 | 0 | 347 |
| AArch64 | 17,432 | 0 | 348 |

The ruling accepts skips of four classes, identical across providers. The
gate (`.github/scripts/xsh_compare.py`) sorted every skip:

| Class | x86-64 | AArch64 |
| --- | ---: | ---: |
| Private util-linux IPC, mount and PID namespaces | 120 | 120 |
| Unavailable unprivileged user namespaces (9 reason texts) | 86 | 86 |
| Missing fixture environment (11 reason texts) | 45 | 45 |
| Architecture-specific instruction selection | 0 | 1 |
| **Unclassified** | **96** | **96** |

The 96 unclassified skips are the same cases with the same reasons on both
providers and both architectures, so each architecture is NO-GO on them alone.
There was no failure, no skip-set or reason difference between providers, no
Crabc-only outcome and no incomplete shard. The SIGBUS and SIGSEGV sleep cases
(`test_uu_sleep_sleep_stops_after_sigbus` and `_sigsegv`), which timed out on
Crabc in an earlier cycle, passed on both providers. The unclassified reasons, with per-provider
counts per host:

| Cases | Reason |
| ---: | --- |
| 11 | changing credentials requires root |
| 10 | cannot build a network namespace with dummy and veth devices |
| 6 | requires the host mold linker |
| 6 | the frozen checkpoint commit is not in this repository's history |
| 5 | chroot requires root |
| 5 | clonefile is macOS only |
| 4 | requires 2 supplementary groups |
| 4 | requires a root Linux test process |
| 4 | set BUN_CODEC_TEST_BINARY to the Bun executable |
| 3 | requires docker with the xsh-oracle image (dev/reference/oracle.sh) |
| 2 | changing numeric owners requires root |
| 2 | live collection runs on Linux |
| 2 | no supplementary group available for chgrp |
| 2 | requires 1 supplementary groups |
| 2 | requires root user |
| 2 | set XSH_LAPUTA_CORPUS to a Laputa checkout before running this test |
| 1 | /bin/xsh is not installed |
| 1 | /dev/kmsg is not readable by this user |
| 1 | /dev/shm supports xattrs on this system |
| 1 | chroot needs Linux root privileges |
| 1 | covered skip |
| 1 | covers non-Linux hosts |
| 1 | credential transitions require root inside a Linux namespace |
| 1 | F_BARRIERFSYNC and F_FULLFSYNC are macOS requests |
| 1 | file capability fixture unavailable |
| 1 | fixture project-ID update refused |
| 1 | foreground mdev daemon requires Linux root privileges |
| 1 | IPv4 source-route IP_OPTIONS requires CAP_NET_RAW |
| 1 | later |
| 1 | Linux mdev behavior has dedicated tests |
| 1 | needs a supplementary group |
| 1 | raw sockets need CAP_NET_RAW |
| 1 | recycling a pid needs an unprivileged user and pid namespace |
| 1 | requires macOS and hdiutil to attach an HFS+ volume |
| 1 | requires root to set arbitrary uid and gid |
| 1 | requires root to set unused uid and gid |
| 1 | running senders as other users needs real root |
| 1 | setfacl is not installed |
| 1 | setting supplementary groups requires root |
| 1 | syscall tracing is supported on Linux |
| 1 | TCP probes need a raw ICMP socket |
| 1 | this scenario needs real root, because its server drops group privileges |

These are root and credential requirements, supplementary groups, raw-socket
capabilities, host tools, non-Linux platforms and fixture variables outside the
four classes. The compare job exited 1 on both hosts with `x86_64: NO-GO`
and `aarch64: NO-GO`. The shard artifacts (retained to 2026-12-25) rejudge
offline under any later ruling:
`gh run download 50409147603 -p 'native-*-[0-3]'`, then
`python3 -B .github/scripts/xsh_compare.py ARCH DIR`. Classifying any of these
reasons needs an owner ruling, or XSH provides the environment.

## Re-judged under the 2026-12-19 classes

The [2026-12-19 ruling](../roadmap.md) added the runner-privileges,
other-platform and host-tool classes and folded fixture variables into missing
fixture environment. Re-judging this run's shard artifacts offline with the
updated `xsh_compare.py` sorts the skips, per provider, as:

| Class | x86-64 | AArch64 |
| --- | ---: | ---: |
| Private util-linux IPC, mount and PID namespaces | 120 | 120 |
| Unavailable unprivileged user namespaces | 86 | 86 |
| Runner privileges | 58 | 58 |
| Missing fixture environment | 57 | 57 |
| Other platform or host configuration | 13 | 13 |
| Host tool | 11 | 11 |
| Architecture-specific instruction selection | 0 | 1 |
| Skip self-tests | 2 | 2 |
| **Unclassified** | **0** | **0** |

The skip self-tests are the two cases that test XSH's `skip` builtin by
skipping: `tests/xsh/basic.xsh::test_skip` ("later") and
`tests/xsh/stdlib/test.xsh::test_skip_function_is_covered` ("covered skip").
The owner accepted them on 2026-12-19, by case ID and exact reason.

The **native gate is GO on both architectures**. Promotion still needs the
[joint guest gate](../roadmap.md#joint-guest-qualification): this run's x86-64
reflink guest was never provisioned (the Alpine 404 below), and the ARM reflink
case ran only outside a guest.

## Rust and nested native tests

All four jobs supplied 29 receipts and executable hashes. Rust counts include
the nested test wrapper once and exclude the expected refusal control. The
ignored column counts the ordinary harness ignores. Lint has a 15 s budget.
The x86-64 jobs include their rerun (below); the first x86-64 musl attempt
reported 4,464 passed, 1 failed and a lint time of 15.147 s.

| Host | Provider | Rust passed | Failed | Ignored | Nested passed | Failed | Skipped | Lint (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| x86-64 | Crabc | 4,465 | 0 | 48 | 17,435 | 0 | 345 | 13.271 |
| x86-64 | musl | 4,465 | 0 | 48 | 17,435 | 0 | 345 | 12.066 |
| AArch64 | Crabc | 4,461 | 1 | 48 | 17,434 | 0 | 346 | 12.375 |
| AArch64 | musl | 4,461 | 1 | 48 | 17,434 | 0 | 346 | 8.926 |

Crabc passed the lint budget on both hosts (13.571 s on the first x86-64
attempt). Stock musl missed it on its first x86-64 attempt (15.144 s elapsed,
killed), the same control failure as the
[previous cycle](xsh-promotion-b19c6521.md), then passed at 12.066 s on the
rerun, so the budget edge is host timing. The sharded run skips two more cases than the nested run on each host.

Both ARM providers failed `cp::privileged::test_cp_reflink_always_override`
outside a guest, because the runner has no `/dev/kvm` (the job reports
"Native ARM guest pending"). The HVF guest result is outside this run. No test
failed only on Crabc.

## Infrastructure

On x86-64 the receipt-bound reflink guest could not be provisioned in either
provider job: the Alpine v3.24 package download answered HTTP 404 partway
through the pinned list. Rerunning the two jobs once gave the same 404. From a workstation, every listed package
returned 200 after the rerun, and the one checked package matched its pinned
hash, so the pinned file did not move. The x86-64
reflink case therefore did not run in a guest this cycle, for either provider.
The lifecycle replay of earlier cycles was not repeated.

## Diagnostic load

Shard 4 repeats shard 1 outside the comparison. All 128 signal observations
returned the expected signal. Both x86-64 jobs completed 100 btop trials per
provider. The ARM workload ended early again (CRAB-41): under Crabc load, 37
trials per provider, and under musl load, 34. All 542 observed trials passed.
Post-signal waits on the x86-64 runners were up to 6.4 s for Crabc and 3.2 s for
musl, and up to 5.4 s for Crabc on ARM.

The introducing commit records replay steps and release hashes. Retrieve
it with `git log --diff-filter=A -1 --format=%B -- docs/evidence/xsh-promotion-2941d0c8.md`.
