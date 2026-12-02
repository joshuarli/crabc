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

Inlined work counts toward the containing symbol. A subsequent busy-host
PMU diagnostic used the same loader and workload binaries through the same
launcher. Three interleaved startup trials per side printed `ok` and exited
zero. All twelve startup and calibration observations reported 100% PMU
running time. Candidate counts were 149,042, 149,047 and 149,042; its
launcher calibrations were 15,574, 15,575 and 15,574. Reference counts were
84,702, 84,694 and 84,694; its calibrations were 15,551, 15,551 and 15,553.
Subtracting the integer mean calibration gives 133,469 and 69,145, a ratio
of 1.9303. The PMU totals exceed the direct trace by 660 and 1,098
respectively; the remaining difference is not established. These counts are
diagnostic and do not qualify the release.

The candidate workload contains 62 `JUMP_SLOT`, three `GLOB_DAT`, six
`RELATIVE` and one `COPY` relocation. The interpreter contains 25 `GLOB_DAT`,
ten `TPOFF64` and 42 packed RELR words. The reference workload contains 63
`JUMP_SLOT` and one `COPY`; its interpreter contains six `JUMP_SLOT`, 16
`GLOB_DAT` and 67 `RELATIVE` relocations. These are emitted records, not
per-record instruction costs. One packed RELR word can name multiple targets.

The interpreter's 42 RELR words name 1,084 targets: 720 in `.data.rel.ro`,
288 in `.got`, 72 in `.data`, three in `.tdata` and one in `.fini_array`.
Named read-only-after-relocation data includes 140 targets in mimalloc's
`_mi_theap_empty`, 69 in `SIGNAL_DESCRIPTIONS`, 50 in `TIME_STRINGS`, 29 in
`RUNTIME_V1` and 21 in wide-format `OPERATIONS`. Writable data includes 54
in mimalloc's `mi_options` and ten in `POSIX_LCONV`. Other targets include
GOT entries, TLS state, a finalizer and LLVM-anonymous objects; the anonymous
symbol labels do not establish source ownership. These targets serve the
merged runtime's allocator, ABI, locale and lifecycle contracts.

The direct trace's 1.10× reference bound is 74,851.7 instructions, leaving
57,957.3 candidate instructions above it. Removing all 11,999 instructions
attributed to `relocate_initial_graph_inner` would still leave 45,958.3 above
that bound. This is an upper bound on the benefit of removing that entire
symbol, including required work, not a predicted optimization. The lookup
symbols and `memcmp` execute 55,510 instructions together; the symbols may
also contain inlined work from other callers. Attributing all 12,062
self-relocation instructions to its 1,084 targets gives an upper bound of
about 11.1 instructions per target, since the total includes fixed setup and
validation. Even eliminating all self-relocation work would leave 45,895.3
instructions above the direct-trace bound. No isolated target group shown
here supports a change large enough to close the startup gap. The previous
RELR loop improvement is already in the measured loader. No further safe
removal has been demonstrated, so the trace supports no smaller numerical
savings estimate without an implementation and a matched measurement.

### SysV symbol lookup

The baseline trace at `b90714a07` processed 809 name bytes in 90 SysV hash
computations. Each byte used 12 instructions. The wrapping left shift already
discards the preceding high nibble. Moving the mask to the end of the name
was expected to save 800–2,400 instructions per process. The compiled loop
at `7ad66711b` used ten instructions per byte and one final mask per name.

Three interleaved native x86 trials used identical client binaries and the
same launcher, with a separate empty-launcher calibration for each execution
root. Corrected whole-startup instructions fell from 133,475 to 131,952, a
reduction of 1,523. All clients printed `ok`, exited successfully, and every
counter ran for the entire observation. This busy-host diagnostic leaves
startup above its release limit. The Mac retains the raw trials in
`~/qualification-evidence/crabc/f85ce9d6b54f4357821f0c6de3c5d18079a3a969/startup-pmu.tar`.

The freshly installed x86 interpreter matched the incrementally linked ELF used
in the measurement (SHA-256 `8a93127cd365ac77d0667ee7b1949e33616ea80b123926f9840d7cc291905f07`).
The symbol-scope fixture matched musl on fresh native x86 and AArch64 products.
It covers weak, protected and GNU-unique symbols, late program headers, and
both interpreter aliases. The loader suites passed 161 x86 and 171 AArch64
tests.

### Reconcile the startup trace with PMU counts

Run this diagnostic on Lisa after the current qualification and outside any
other performance attempt. The dispatcher uses the installed candidate and
pinned image without rebuilding the product. It compiles one workload object,
links it for both providers, stages separate roots, and subtracts the launcher
calibration for each side. It runs three trials per side and a separate
syscall diagnostic. The dispatcher pins the measurement to CPU 0 but does not
set a container memory limit. Apply the lane's 2 GiB container limit externally
before running it. The result is development evidence, not release evidence.

```sh
set -eu
cd "$HOME/repos/crabc/.work/wt/f3-final-qualified"
product=.work/x86_64/feature-complete/out/dynamic/installed
work=.work/x86_64/f3-startup-reconcile
printf '%s  %s\n' \
  5e8263f699ea4dfe1642ac42ee54cc295b9c4300643dc7fc72b0adb3e38057c9 \
  "$product/lib/ld-crabc-x86_64.so.1" | sha256sum -c -
printf '%s  %s\n' \
  b115d9db4299c9c729f9d3895047430557db62500e8ec0152448f1b12bf480f7 \
  compat/perf/fixtures/workload.c | sha256sum -c -
test ! -e "$work"
"$HOME/.local/bin/perf-gate-ready" || exit 1
if ./scripts/dev-x86_64.sh perf-c counts \
  --dynamic-product "$product" --work "$work" --row startup \
  --cpu 0 --timeout 20; then
  result=0
else
  result=$?
fi
"$HOME/.local/bin/perf-gate-ready" -1 || exit 1
exit "$result"
```

Use a fresh work path if the command is retried. The traced workload object
had SHA-256 `f9ddbd9d311cb2809c0ec724f7c9f8607305519a2ee133aa19f78dce252195a0`.
The traced candidate and reference executables had SHA-256
`8bf99df620a3f8f41c4d13acf83aa3214617fec3b3ea055620083514305be4f5` and
`066151302290544901481fb3158e15ac70f1a3dc53281877e72d67c9a58219b2`.
Compare those identities with the staged binaries before treating the PMU
run as a reconciliation. Check `counts.json`, the matched-musl identity,
both client outputs, and the three raw PMU trials. Discard the measurement
if either host-load check fails. The command assumes CPU 0 is available to
the container.

## TLS growth cannot pass under the allocator freeze

The row's `pthread_create` performs the first allocation, so the frozen C
backend initializes: option parsing through `_mi_prim_getenv`,
`_mi_strnicmp`, `_mi_strlcpy` and `_mi_toupper`, then clocks and `sysinfo`.
That retires 90.3k instructions; musl's allocator retires 5.5k in this row.
The 1.10 gate allows about 175k for the whole client process. Even at exact
musl parity for every non-allocator instruction (about 152k), crabc would
retire about 242k. No `ldso/`, `crt/` or libc-startup change can meet this
row while the allocator is frozen.
