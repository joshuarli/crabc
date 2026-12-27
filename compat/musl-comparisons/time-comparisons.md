# Tests in Crabc that compare times (2026-12-27)

Searched every C, Rust, Python and shell file of compat, scripts, tests and the crates (200 files use a clock).

Compares two measured costs, so the machine's processor can decide the result:

| Test | Limit | Measured, share of the limit used at worst | Can it fail like fgetc did |
| --- | --- | --- | --- |
| owned_stdio_probe.c, fgetc before and after the first thread | before <= 0.75 of after | 0.10 musl, 0.40 Crabc here; over 1 on GitHub, musl too | yes, it did. Now counts atomic instructions (PR 139, 4c21ea00) |
| owned_pthread_mutex_probe.c, many-threads | beside 512 threads <= 8 times alone + 100 ns | 0.10 (80 runs idle, 80 busy, musl and Crabc) | no: both sides are the same loop, so a faster or slower processor moves both. The fault took microseconds |
| owned_pthread_join_cancel_probe.c, many-threads | with 1,600 threads <= 4 times with 200 + 5 us | 0.26 (same runs) | no, for the same reason |

GitHub: in PR 139's job (e6a61914) fgetc failed 3 times, once in pinned musl; in PR 140's job (b925ec35) pinned musl failed it all 3 times it ran. The other two passed in both jobs. So it isn't chance or load alone: on that machine musl's fgetc costs nearly the same with and without the atomic lock. Not measured there.

Compares one elapsed time with a fixed upper limit, to catch a hang (only a machine that stands still that long can fail them): perf/tests/test_run_x86_64.py (0.5 s and 1 s around waits of 5 and 10 ms), perf/tests/test_x86_64_peers.py (1 s around 150 ms), three resolver tests (1 s around 45 ms), libc_pthread_condattr_clock_timed_oracle.c (1 s around an already passed deadline), libc_pthread_c11_once_probe.c (2 s), test_qualification_prefix.py (5 s), rust-std and lua runners (8 s), test_owned_static_consumer_matrix.py (50 s), scripts/tests/test_test_python.py (15 s). None has failed on GitHub or in the runs under load for CRAB-38. Left as they are.

compat/perf and compat/allocator/perf* measure speed on purpose; no job uses them as a check.
