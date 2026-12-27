/* Static crabc-libc x86-64 selected C11 thrd_sleep fixture.
 *
 * The same project-header C body first executes through pinned musl 1.2.6,
 * then through a freestanding executable linked solely with the selected
 * crabc libc.a. It proves only C11 thrd_sleep's zero/-1/-2 convention over
 * the selected clock_nanosleep path: zero completes, -1 means interruption,
 * and -2 is every other error. Fixture-local raw setitimer calls and the
 * already selected simple sigaction/mask boundary merely make interruption
 * deterministic; this body always calls C11 thrd_sleep, never the candidate
 * clock_nanosleep entry directly. It does not select cancellation,
 * thrd_yield, synchronization, TSS, lifecycle, CRT, loader, sysroot, or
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
#include <threads.h>

_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8,
    "x86 LP64 scalar widths");
_Static_assert(sizeof(struct timespec) == 16 && _Alignof(struct timespec) == 8,
    "x86 timespec layout");
_Static_assert(offsetof(struct timespec, tv_sec) == 0 &&
    offsetof(struct timespec, tv_nsec) == 8, "x86 timespec field offsets");
_Static_assert(sizeof(sigset_t) == 128 && sizeof(struct sigaction) == 152,
    "x86 signal records");
_Static_assert(SYS_setitimer == 38, "x86 fixture timer syscall number");
_Static_assert(__builtin_types_compatible_p(__typeof__(&thrd_sleep),
    int (*)(const struct timespec *, struct timespec *)),
    "thrd_sleep declaration");

enum {
    thrd_sleep_interrupted = -1,
    thrd_sleep_error = -2,
};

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
    const struct timespec invalid = { 0, 1000000000L };
    const int preserved_errno = ERANGE;

    errno = preserved_errno;
    if (thrd_sleep(&zero, 0) != thrd_success || errno != preserved_errno)
        return 1;

    errno = preserved_errno;
    if (thrd_sleep(&invalid, 0) != thrd_sleep_error ||
        errno != preserved_errno)
        return 2;

    errno = preserved_errno;
    if (thrd_sleep(0, 0) != thrd_sleep_error || errno != preserved_errno)
        return 3;

    return 0;
}

static int check_relative_interruption(void)
{
    const struct timespec requested = { 2, 0 };
    const int preserved_errno = E2BIG;
    struct timespec remaining = { -1, -1 };
    struct sigaction saved_action;
    sigset_t saved_mask;
    int result;
    int status = 0;

    if (install_interrupt_handler(&saved_action, &saved_mask) != 0)
        return 1;
    errno = preserved_errno;
    if (raw_arm_alarm(20000) != 0) {
        status = 2;
        goto cleanup;
    }
    result = thrd_sleep(&requested, &remaining);
    if (result != thrd_sleep_interrupted || !signal_delivered ||
        !positive_remainder(&remaining) || errno != preserved_errno)
        status = 3;

cleanup:
    return restore_interrupt_handler(&saved_action, &saved_mask) == 0 ? status : 4;
}

int crabc_x86_64_thrd_sleep_probe(void)
{
    int status;

    status = check_immediate_and_error_conventions();
    if (status != 0)
        return 10 + status;
    status = check_relative_interruption();
    if (status != 0)
        return 20 + status;
    return 0;
}

#ifndef CRABC_THRD_SLEEP_FREESTANDING
int main(void)
{
    return crabc_x86_64_thrd_sleep_probe();
}
#endif
