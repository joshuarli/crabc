/* Static crabc-libc x86-64 selected nanosleep fixture.
 *
 * The same project-header C body first executes through pinned musl 1.2.6,
 * then through a freestanding executable linked solely with the selected
 * crabc libc.a. It proves POSIX nanosleep's ordinary zero-or--1/errno
 * result convention, invalid timespec behavior, and relative EINTR remainder.
 * Fixture-local raw setitimer calls and the already selected simple
 * sigaction/mask boundary
 * merely make interruption deterministic; they do not select C timer state,
 * general signal policy, pthread cancellation, CRT, loader, sysroot, or
 * public x86 support.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || \
    !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__) || \
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this fixture requires native Linux/x86-64 little-endian LP64"
#endif

#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <time.h>

_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8,
    "x86 LP64 scalar widths");
_Static_assert(sizeof(struct timespec) == 16 && _Alignof(struct timespec) == 8,
    "x86 timespec layout");
_Static_assert(offsetof(struct timespec, tv_sec) == 0 &&
    offsetof(struct timespec, tv_nsec) == 8, "x86 timespec field offsets");
_Static_assert(sizeof(sigset_t) == 128 && sizeof(struct sigaction) == 152,
    "x86 signal records");
_Static_assert(SYS_nanosleep == 35 && SYS_setitimer == 38,
    "x86 fixture syscall numbers");
_Static_assert(__builtin_types_compatible_p(__typeof__(&nanosleep),
    int (*)(const struct timespec *, struct timespec *)),
    "nanosleep declaration");

struct raw_timeval {
    long tv_sec;
    long tv_usec;
};

struct raw_itimerval {
    struct raw_timeval it_interval;
    struct raw_timeval it_value;
};

_Static_assert(sizeof(struct raw_timeval) == 16,
    "x86 fixture timeval layout");
_Static_assert(sizeof(struct raw_itimerval) == 32,
    "x86 fixture itimerval layout");

static volatile sig_atomic_t signal_delivered;

static void interrupt_handler(int signal_number)
{
    if (signal_number == SIGALRM)
        signal_delivered = 1;
}

static long raw_syscall3(long number, long argument1, long argument2,
    long argument3)
{
    long result;

    __asm__ volatile(
        "syscall"
        : "=a"(result)
        : "a"(number), "D"(argument1), "S"(argument2), "d"(argument3)
        : "rcx", "r11", "memory");
    return result;
}

/* Fixture-only timer delivery; this is not a selected C setitimer ABI. */
static int raw_arm_alarm(long microseconds)
{
    /* Repeats, so a signal that comes before the sleep begins isn't the only one. */
    struct raw_itimerval value = { { 0, microseconds }, { 0, microseconds } };

    return raw_syscall3(SYS_setitimer, 0, (long)(void *)&value, 0) == 0 ? 0 : -1;
}

static int positive_remainder(const struct timespec *value)
{
    return value->tv_sec >= 0 && value->tv_nsec >= 0 &&
           value->tv_nsec < 1000000000L &&
           (value->tv_sec != 0 || value->tv_nsec != 0);
}

static int same_timespec(const struct timespec *left,
    const struct timespec *right)
{
    return left->tv_sec == right->tv_sec &&
           left->tv_nsec == right->tv_nsec;
}

static int install_interrupt_handler(struct sigaction *saved_action,
    sigset_t *saved_mask)
{
    struct sigaction action = { 0 };
    sigset_t unblocked;

    if (sigaction(SIGALRM, 0, saved_action) != 0 ||
        sigprocmask(SIG_SETMASK, 0, saved_mask) != 0)
        return -1;
    action.sa_handler = interrupt_handler;
    if (sigemptyset(&action.sa_mask) != 0 ||
        sigaction(SIGALRM, &action, 0) != 0 ||
        sigemptyset(&unblocked) != 0 ||
        sigaddset(&unblocked, SIGALRM) != 0 ||
        sigprocmask(SIG_UNBLOCK, &unblocked, 0) != 0)
        return -1;
    signal_delivered = 0;
    return 0;
}

static int restore_interrupt_handler(const struct sigaction *saved_action,
    const sigset_t *saved_mask)
{
    int status = 0;

    if (raw_arm_alarm(0) != 0)
        status = -1;
    if (sigaction(SIGALRM, saved_action, 0) != 0)
        status = -1;
    if (sigprocmask(SIG_SETMASK, saved_mask, 0) != 0)
        status = -1;
    return status;
}

static int check_immediate_and_error_conventions(void)
{
    const struct timespec zero = { 0, 0 };
    const struct timespec short_interval = { 0, 1 };
    const struct timespec invalid[] = {
        { -1, 0 }, { 0, -1 }, { 0, 1000000000L },
        { -1, 1000000000L },
    };
    const struct timespec untouched = { -7, -11 };
    struct timespec remaining;
    const int preserved_errno = ERANGE;
    size_t index;

    errno = preserved_errno;
    remaining = untouched;
    if (nanosleep(&zero, &remaining) != 0 || errno != preserved_errno ||
        !same_timespec(&remaining, &untouched))
        return 1;

    errno = preserved_errno;
    remaining = untouched;
    if (nanosleep(&short_interval, &remaining) != 0 ||
        errno != preserved_errno || !same_timespec(&remaining, &untouched))
        return 2;

    for (index = 0; index < sizeof(invalid) / sizeof(invalid[0]); index++) {
        errno = preserved_errno;
        remaining = untouched;
        if (nanosleep(&invalid[index], &remaining) != -1 ||
            errno != EINVAL || !same_timespec(&remaining, &untouched))
            return 3 + (int)index;
    }

    errno = 0;
    remaining = untouched;
    if (nanosleep(0, &remaining) != -1 || errno != EFAULT ||
        !same_timespec(&remaining, &untouched))
        return 7;

    return 0;
}

static int check_relative_interruption(int with_remaining)
{
    const struct timespec expected_request = { 2, 0 };
    struct timespec requested = expected_request;
    struct timespec remaining = { -1, -1 };
    struct sigaction saved_action;
    sigset_t saved_mask;
    int result;
    int status = 0;

    if (install_interrupt_handler(&saved_action, &saved_mask) != 0)
        return 1;
    if (raw_arm_alarm(20000) != 0) {
        status = 2;
        goto cleanup;
    }
    errno = 0;
    result = nanosleep(&requested, with_remaining ? &remaining : 0);
    if (result != -1 || errno != EINTR || !signal_delivered ||
        (with_remaining && (!positive_remainder(&remaining) ||
            remaining.tv_sec >= requested.tv_sec)) ||
        !same_timespec(&requested, &expected_request))
        status = 3;

cleanup:
    return restore_interrupt_handler(&saved_action, &saved_mask) == 0 ? status : 4;
}

int crabc_x86_64_nanosleep_probe(void)
{
    int status;

    status = check_immediate_and_error_conventions();
    if (status != 0)
        return 10 + status;
    status = check_relative_interruption(1);
    if (status != 0)
        return 20 + status;
    status = check_relative_interruption(0);
    if (status != 0)
        return 30 + status;
    return 0;
}

#ifndef CRABC_NANOSLEEP_FREESTANDING
int main(void)
{
    return crabc_x86_64_nanosleep_probe();
}
#endif
