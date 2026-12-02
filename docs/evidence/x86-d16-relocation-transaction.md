# R1: Exact startup attribution and the TLS-growth freeze boundary

## Method

Earlier R1 notes used `perf record` samples. On this host they misattribute:
a dense `instructions:u` profile placed 37% of startup in self-relocation,
which the code cannot retire. This note uses exact counts instead. A ptrace
single-stepper records every retired user RIP of `/app/bin/workload <row>` in
the R0 counts execution roots (pinned image, `CAP_SYS_PTRACE`), and `nm`
symbolizes the trace. Single-step counts each `rep movs/stos` iteration;
`perf stat` counts the instruction once. Excluding those iterations, the trace
matches the counts report: startup 131.7k vs 132.7k for crabc, 69.5k vs 70.1k
for musl. The counts rows remain the acceptance measure.

## Startup (gate: about 54k fewer instructions)

| Work | crabc | musl |
| --- | ---: | ---: |
| Symbol lookup (`lookup_result_at` / `find_sym`) | 46.5k, 90 calls | 47.7k, 112 calls |
| Relocation driver around lookup | 48.3k | 10.6k |
| Interpreter self-relocation | 14.9k | 1.4k |
| Everything else | about 22k | about 9k |

Lookup is at parity. Both sides hash every name with SysV for the SysV-only
main executable. Relinking the merged libc with `--hash-style=both` added
11.4k to lookup and 4.3k to GNU-table decoding, so hash style is not a lever.

The driver is straight-line work of about 450 instructions per symbolic
relocation: `word_resolution` 123 per call, `ordinary_address` 104,
`preflight_object_resolved` and `relocate_initial_graph_inner` about 61 each,
plus `admitted_target`, `direct_symbol` and name-length decoding. Preflight
already retains resolved values, so the earlier transaction-cache proposal is
implemented and is not the remaining cost.

Self-relocation is the mandatory RELR bitmap apply: 887 targets at about 13
instructions each, with the validation passes and the writable-load check
already cheap. A tighter apply loop that keeps the overflow check saves about
4.4k; musl relocates 67 `RELATIVE` words, so this phase cannot reach parity.

The remaining 21.9k is spread over about a hundred small functions; none
exceeds 2.6k. The driver's per-call cost is calling-convention and
`Option<Option<…>>` struct-passing overhead across the
`word_resolution` → `lookup_with_record` → `ordinary_address` chain, not a
loop. Restructuring it while keeping every hardening check plausibly removes
25–30k of its 37.7k excess.

Bringing every phase except lookup to musl parity would recover at most about
59k. With hardening kept, the realistic total is 38–43k: driver 25–30k,
self-relocation 4.4k, a tighter SysV hash loop about 4k, and about 5k from
the remainder. Startup would land near 1.2–1.3. No design supported by this
profile meets the startup gate, so no startup code is proposed.

`dlopen_graph` counts the whole process. Its dlopen portion is 51.4k vs 45.0k
(1.14); the row fails on startup and moves with it.

## F3 shipping loader

On Threadripper, a direct trace of the installed F3 loader from Lisa counted
132,809 user instructions for the startup client. The pinned musl client
counted 68,047. Each client ran once, printed `ok` and exited zero. Both
clients used the same benchmark object. The crabc loader SHA-256 was
`5e8263f699ea4dfe1642ac42ee54cc295b9c4300643dc7fc72b0adb3e38057c9`.
The traced command was `/app/bin/workload startup 1` in each execution root.
Disassembly identified 6,484 repeated REP instruction addresses on crabc and
614 on musl. The totals above count each REP instruction once.

| Selected symbol | Exclusive user instructions |
| --- | ---: |
| crabc `lookup_result_at` | 34,191 |
| crabc `word_resolution` | 12,967 |
| crabc `exported_record_with_hashes` closure | 12,868 |
| crabc `__crabc_x86_64_self_relocate` | 12,062 |
| crabc `relocate_initial_graph_inner` | 11,999 |
| crabc `ordinary_address` | 9,149 |
| crabc `memcmp` | 8,451 |
| musl `find_sym` | 47,704 |
| musl `do_relocs` | 9,825 |
| musl `_dlstart_c` | 1,354 |

Inlined work counts toward the containing symbol. The trace identifies where
the shipping loader executed instructions. Comparing it with the earlier
launcher-corrected PMU counts mixes source revisions and entry paths. The
release comparison still requires the paired PMU runs for the same product.

## TLS growth cannot pass under the allocator freeze

The row's `pthread_create` performs the first allocation, so the frozen C
backend initializes: option parsing through `_mi_prim_getenv`,
`_mi_strnicmp`, `_mi_strlcpy` and `_mi_toupper`, then clocks and `sysinfo`.
That retires 90.3k instructions; musl's allocator retires 5.5k in this row.
The 1.10 gate allows about 175k for the whole client process. Even at exact
musl parity for every non-allocator instruction (about 152k), crabc would
retire about 242k. No `ldso/`, `crt/` or libc-startup change can meet this
row while the allocator is frozen.
