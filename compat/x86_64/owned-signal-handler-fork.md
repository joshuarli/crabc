# Signal-handler fork differential

`run_owned_signal_handler_fork.sh` compares the installed runtime with pinned
musl using the existing early signal, mask inheritance, failed clone, concurrent
kill/fork, and unchanged libc-test `raise-race.c` workloads. Every execution
retains stdout, stderr, and status before the exact comparison; its timeout
remains 30 seconds per attempt. The ordinary static workload also retains the sealed
linker's existing receipt for independent input/output reconstruction.

With no arguments the runner builds current bitmap-allocator static and dynamic
products. A positional dynamic product runs dynamic PIE and non-PIE through
both kernel and direct interpreter entry. Supplying
`--static-sysroot STATIC_SYSROOT DYNAMIC_SYSROOT` additionally runs static and
static-PIE from that installed static product. Before compiling, the supplied
pair must have intact payloads, matching allocator selection, and the current
clean source digest. This selects the caller's products without changing the
backend defaults or platform support status.

The pinned raise-race workload checks its child flag once, before waiting for
100 fork signals. A signal-handler fork after that check can leave a child
waiting forever with an inherited partial counter; no sender exists in that
child. Controlled scheduling of the unchanged native and musl executables
reproduces this timeout: children are in the counter loop, the worker waits
for children, and the main thread waits for the worker. The existing
`native_signal_fork_reaping_probe.c` diagnoses the same window and tests child
identity checks inside the loop without modifying the pinned workload.

On a busy machine that window stops musl and the owned products alike.
`run_raise_race.py` therefore runs the unmodified test and sets two outcomes
aside: a hang in which every remaining process is a late child stopped inside
the counter loop, and a passing run whose late last child printed the parent's
100 wait errors. It then ends all remaining processes and starts again, up to 20
times, and writes each outcome to `*.attempts.json`. Only an attempt that
completes without either outcome passes. Any other hang, exit status or output
fails the case at once.
