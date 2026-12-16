# XSH promotion on native Linux, 2026-12-16

**NO-GO on both architectures.** Keep stock musl as the release default.
The [matched run](https://github.com/joshuarli/crabc/actions/runs/49694489489)
used Crabc `3ed24793d`, XSH `b102554bf9e1df4213b5ef9aefe6b2afdff1e946`
and [Forge 4aafc513](https://github.com/laputa-systems/forge/actions/runs/49644025625).
The static release pairs and all 116 Rust executable and receipt pairs
verified. The shipping allocator and no-fallback build checks passed.
Neither the suite failures nor the fixture skips were waived. The separate
Asterinas gate remains open for these bytes.

Counts give passes, failures and skips in that order. Rust counts ignored
tests in the last column of each triple and includes the nested wrapper once.

| Native host | Provider | Native | Rust | Nested native |
| --- | --- | ---: | ---: | ---: |
| x86-64 | Crabc | 17204/0/348 | 4448/17/48 | 16817/225/510 |
| x86-64 | musl | 17203/1/348 | 4449/16/48 | 16817/225/510 |
| AArch64 | Crabc | 17203/0/349 | 4446/15/48 | 16965/76/511 |
| AArch64 | musl | 17203/0/349 | 4446/15/48 | 16964/77/511 |

The [x86 native comparison](https://github.com/joshuarli/crabc/actions/runs/49694489489/job/153093171753)
differs on GNU head. The [limit control](https://github.com/joshuarli/crabc/actions/runs/49699476763)
shows that the musl launch fails even on the tiny input control at the
test's chosen ceiling. The x86 Crabc fuzz worker can exhaust its data
limit before the RSS sampler fires (CRAB-42). All x86 nested outcomes match.

The [ARM native comparison](https://github.com/joshuarli/crabc/actions/runs/49694489489/job/153093171612)
and Rust outcomes agree by case. The only nested difference is a musl
directory access denial. The [paired controls](https://github.com/joshuarli/crabc/actions/runs/49703635476)
reproduced that error with an inaccessible cache on both providers.
The original denied path remains unknown (CRAB-43). The extra ARM
diagnostic workload finished early (CRAB-41).

Read the introducing commit with
`git log --diff-filter=A -1 --format=%B -- docs/evidence/xsh-promotion-b102554b.md`
for all input and release XSH digests, the skip-message differences,
control counts, and replay instructions.
