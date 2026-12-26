# Owned legacy time and interval timers

The installed native x86-64 products provide `times`, `settimeofday`,
`getitimer`, `setitimer`, and `ualarm`. The owned runtime profile and the default archive
export the unconditional interval-timer and `ualarm` owners for the three
interval-timer spellings. It directly owns `times` and `settimeofday` in
`libc/src/c_abi/x86_64/owned_legacy_time.rs`; `getrusage`, `clock`, and
`nanosleep` retain their existing owners. `settimeofday` came back after the
N3 scope cut because Alpine's coreutils needs it (CRAB-47); it sets the clock
through `clock_settime`. The rest of clock administration (`adjtime`,
`adjtimex`, `clock_adjtime`, `stime`) stays removed.

The translation follows pinned musl 1.2.6 release commit
`9fa28ece75d8a2191de7c5bb53bed224c5947417`, under musl's MIT license in
`COPYRIGHT`. The source map is `src/time/times.c::times`,
`src/linux/settimeofday.c::settimeofday`,
`src/signal/getitimer.c::getitimer`, `src/signal/setitimer.c::setitimer`, and
`src/unistd/ualarm.c::ualarm`. `times` intentionally preserves Linux's raw
signed result: a negative `clock_t` can be elapsed-tick wrap rather than an
errno value.

Run `./scripts/dev-x86_64.sh owned-legacy-time`. The runner compiles one
installed-header C object and runs it with pinned musl, installed static and
static-PIE products, and dynamic PIE/non-PIE applications through both kernel
and direct-interpreter entry. It checks strong static and global-default shared
providers; accounting ticks without negative-result misclassification; and
process timer query, disarm, SIGALRM delivery, cancellation, and invalid-input
state preservation. For `settimeofday` it checks the null, out-of-range and
refused cases and the time handed to `clock_settime`, always under a filter
that stops both clock-setting system calls, so the test cannot set the clock.

This component slice does not select timer policy outside the process
fixture, general time/calendar behavior, runtime-family completion, or public
native-x86 support. It is a required dynamic product qualification case.
