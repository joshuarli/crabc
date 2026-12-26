/* Musl and owned-product legacy time, settimeofday and interval-timer body. */

#define _GNU_SOURCE 1

#if !defined(__linux__) || !(defined(__x86_64__) || defined(__aarch64__)) || !defined(__LP64__) || \
    !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this fixture requires native Linux x86-64 or AArch64 little-endian LP64"
#endif

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/times.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

_Static_assert(sizeof(long) == 8 && sizeof(clock_t) == 8,
    "x86 LP64 clock storage");
_Static_assert(sizeof(struct timeval) == 16 && _Alignof(struct timeval) == 8,
    "x86 timeval storage");
_Static_assert(sizeof(struct itimerval) == 32 &&
    _Alignof(struct itimerval) == 8, "x86 itimerval storage");
_Static_assert(sizeof(struct tms) == 32 && _Alignof(struct tms) == 8,
    "x86 tms storage");
#if defined(__aarch64__)
_Static_assert(SYS_times == 153 && SYS_getitimer == 102 && SYS_setitimer == 103,
    "arm64 timer/accounting syscall numbers");
#else
_Static_assert(SYS_times == 100 && SYS_getitimer == 36 && SYS_setitimer == 38,
    "x86 timer/accounting syscall numbers");
#endif

typedef clock_t (*times_signature)(struct tms *);
typedef int (*getitimer_signature)(int, struct itimerval *);
typedef int (*setitimer_signature)(int, const struct itimerval *,
    struct itimerval *);
typedef unsigned int (*ualarm_signature)(unsigned int, unsigned int);
typedef int (*settimeofday_signature)(const struct timeval *,
    const struct timezone *);

_Static_assert(__builtin_types_compatible_p(__typeof__(&times),
    times_signature), "times declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&getitimer),
    getitimer_signature), "getitimer declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&setitimer),
    setitimer_signature), "setitimer declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&ualarm),
    ualarm_signature), "ualarm declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&settimeofday),
    settimeofday_signature), "settimeofday declaration");

enum {
    TIMER_GUARD = 16,
    TIMER_GUARD_BYTE = 0xa5,
};

struct guarded_itimerval {
    struct itimerval value;
    unsigned char trailing[TIMER_GUARD];
};

static volatile sig_atomic_t delivered;

static void fail(void)
{
    _Exit(127);
}

#define CHECK(expression) do { if (!(expression)) fail(); } while (0)

static int text_equal(const char *left, const char *right)
{
    while (*left || *right) {
        if (*left != *right)
            return 0;
        left++;
        right++;
    }
    return 1;
}

static void fill_guard(unsigned char *bytes)
{
    for (size_t index = 0; index != TIMER_GUARD; ++index)
        bytes[index] = TIMER_GUARD_BYTE;
}

static int guard_is_intact(const unsigned char *bytes)
{
    for (size_t index = 0; index != TIMER_GUARD; ++index)
        if (bytes[index] != TIMER_GUARD_BYTE)
            return 0;
    return 1;
}

static int itimerval_is_disarmed(const struct itimerval *value)
{
    return value->it_interval.tv_sec == 0 && value->it_interval.tv_usec == 0 &&
        value->it_value.tv_sec == 0 && value->it_value.tv_usec == 0;
}

static void disarm_timer(int which)
{
    const struct itimerval zero = { { 0, 0 }, { 0, 0 } };

    CHECK(setitimer(which, &zero, NULL) == 0);
}

static void run_times(void)
{
    struct tms first = { 0 };
    struct tms second = { 0 };
    clock_t first_elapsed;

    errno = 79;
    first_elapsed = times(&first);
    CHECK(errno == 79);
    CHECK(first.tms_utime >= 0 && first.tms_stime >= 0 &&
        first.tms_cutime >= 0 && first.tms_cstime >= 0);
    /* A negative elapsed value can be a valid wrapped clock_t. The source
     * contract is raw, so this test deliberately does not classify it as an
     * errno result. */
    (void)first_elapsed;
    errno = 61;
    (void)times(NULL);
    CHECK(errno == 61);
    errno = 53;
    (void)times(&second);
    CHECK(errno == 53);
    CHECK(second.tms_utime >= first.tms_utime &&
        second.tms_stime >= first.tms_stime &&
        second.tms_cutime >= first.tms_cutime &&
        second.tms_cstime >= first.tms_cstime);
}

static void run_timer_query(void)
{
    const int selectors[] = { ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF };

    for (size_t index = 0; index != sizeof(selectors) / sizeof(selectors[0]);
            ++index) {
        struct guarded_itimerval observed = { { { 0, 0 }, { 0, 0 } }, { 0 } };

        fill_guard(observed.trailing);
        disarm_timer(selectors[index]);
        errno = 79;
        CHECK(getitimer(selectors[index], &observed.value) == 0);
        CHECK(errno == 79);
        CHECK(itimerval_is_disarmed(&observed.value));
        CHECK(guard_is_intact(observed.trailing));
    }
}

static void timer_signal_handler(int signal_number)
{
    if (signal_number == SIGALRM)
        delivered++;
}

static void run_timer_delivery(void)
{
    struct sigaction action = { 0 };
    struct sigaction old_action = { 0 };
    sigset_t block;
    sigset_t previous;
    struct itimerval request = { { 0, 0 }, { 0, 50000 } };
    struct itimerval observed = { 0 };

    action.sa_handler = timer_signal_handler;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaction(SIGALRM, &action, &old_action) == 0);
    CHECK(sigemptyset(&block) == 0);
    CHECK(sigaddset(&block, SIGALRM) == 0);
    CHECK(sigprocmask(SIG_BLOCK, &block, &previous) == 0);
    delivered = 0;
    CHECK(setitimer(ITIMER_REAL, &request, NULL) == 0);
    errno = 0;
    CHECK(sigsuspend(&previous) == -1 && errno == EINTR);
    CHECK(delivered == 1);
    CHECK(sigprocmask(SIG_SETMASK, &previous, NULL) == 0);
    CHECK(getitimer(ITIMER_REAL, &observed) == 0);
    CHECK(itimerval_is_disarmed(&observed));
    disarm_timer(ITIMER_REAL);
    CHECK(sigaction(SIGALRM, &old_action, NULL) == 0);
}

static void run_ualarm_cancel(void)
{
    const struct itimerval request = { { 0, 0 }, { 1, 0 } };
    struct itimerval observed = { 0 };
    unsigned int previous;

    CHECK(setitimer(ITIMER_REAL, &request, NULL) == 0);
    errno = 79;
    previous = ualarm(0, 0);
    CHECK(errno == 79);
    CHECK(previous > 0 && previous <= 1000000U);
    CHECK(getitimer(ITIMER_REAL, &observed) == 0);
    CHECK(itimerval_is_disarmed(&observed));
}

static void run_timer_errors(void)
{
    const struct itimerval request = { { 0, 0 }, { 1, 0 } };
    const struct itimerval invalid = { { 0, 0 }, { 0, 1000000 } };
    struct itimerval observed = { 0 };
    struct guarded_itimerval invalid_output = { { { 0, 0 }, { 0, 0 } }, { 0 } };

    CHECK(setitimer(ITIMER_REAL, &request, NULL) == 0);
    errno = 0;
    CHECK(setitimer(ITIMER_REAL, &invalid, NULL) == -1 && errno == EINVAL);
    CHECK(getitimer(ITIMER_REAL, &observed) == 0);
    CHECK(!itimerval_is_disarmed(&observed));

    fill_guard(invalid_output.trailing);
    errno = 0;
    CHECK(getitimer(-1, &invalid_output.value) == -1 && errno == EINVAL);
    CHECK(guard_is_intact(invalid_output.trailing));

    errno = 0;
    (void)ualarm(1000000U, 0);
    CHECK(errno == EINVAL);
    CHECK(getitimer(ITIMER_REAL, &observed) == 0);
    CHECK(!itimerval_is_disarmed(&observed));
    disarm_timer(ITIMER_REAL);
}

static volatile sig_atomic_t refusals;
static long refused_clock;
static struct timespec refused_time;

/* Record what a refused clock_settime call was given, and fail it as Linux
 * does for a caller without the privilege. */
static void refuse_clock_settime(int number, siginfo_t *info, void *context)
{
    ucontext_t *state = context;
    const struct timespec *request;

    (void)number;
    if (info->si_syscall != SYS_clock_settime)
        fail();
#if defined(__aarch64__)
    refused_clock = (int)state->uc_mcontext.regs[0];
    request = (const struct timespec *)(uintptr_t)state->uc_mcontext.regs[1];
    state->uc_mcontext.regs[0] = (unsigned long)-EPERM;
#else
    refused_clock = (int)state->uc_mcontext.gregs[REG_RDI];
    request = (const struct timespec *)(uintptr_t)
        state->uc_mcontext.gregs[REG_RSI];
    state->uc_mcontext.gregs[REG_RAX] = -EPERM;
#endif
    if (request)
        refused_time = *request;
    refusals++;
}

/* Every settimeofday call below runs under a filter that stops both
 * clock-setting syscalls, so no result of this test can set the clock. */
static void run_settimeofday(void)
{
    struct { uint16_t code; uint8_t if_true, if_false; uint32_t value; }
    filter[] = {
        { 0x20, 0, 0, 0 },                      /* load the syscall number */
        { 0x15, 1, 0, SYS_clock_settime },
        { 0x15, 0, 1, SYS_settimeofday },
        { 0x06, 0, 0, 0x00030000U },            /* SECCOMP_RET_TRAP */
        { 0x06, 0, 0, 0x7fff0000U },            /* SECCOMP_RET_ALLOW */
    };
    struct { uint16_t length; void *filter; } program = {
        sizeof(filter) / sizeof(filter[0]), filter,
    };
    const struct timezone ignored = { 17, 23 };
    const struct timeval valid = { 12, 345678 };
    const struct timeval latest = { 12, 999999 };
    const struct timeval negative = { 12, -1 };
    const struct timeval whole_second = { 12, 1000000 };
    struct sigaction action = { 0 };

    action.sa_sigaction = refuse_clock_settime;
    action.sa_flags = SA_SIGINFO;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaction(SIGSYS, &action, NULL) == 0);
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    CHECK(prctl(PR_SET_SECCOMP, 2, &program) == 0);
    /* The filter works: an invalid clock would otherwise give EINVAL. */
    errno = 0;
    CHECK(syscall(SYS_clock_settime, -1, NULL) == -1 && errno == EPERM);
    CHECK(refusals == 1 && refused_clock == -1);

    errno = 71;
    CHECK(settimeofday(NULL, &ignored) == 0 && errno == 71);
    CHECK(settimeofday(NULL, NULL) == 0 && errno == 71);
    errno = 0;
    CHECK(settimeofday(&negative, NULL) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(settimeofday(&whole_second, NULL) == -1 && errno == EINVAL);
    CHECK(refusals == 1);

    errno = 0;
    CHECK(settimeofday(&valid, &ignored) == -1 && errno == EPERM);
    CHECK(refusals == 2 && refused_clock == CLOCK_REALTIME);
    CHECK(refused_time.tv_sec == 12 && refused_time.tv_nsec == 345678000);
    errno = 0;
    CHECK(settimeofday(&latest, NULL) == -1 && errno == EPERM);
    CHECK(refusals == 3 && refused_time.tv_nsec == 999999000);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    if (text_equal(argv[1], "times"))
        run_times();
    else if (text_equal(argv[1], "timer-query"))
        run_timer_query();
    else if (text_equal(argv[1], "timer-delivery"))
        run_timer_delivery();
    else if (text_equal(argv[1], "ualarm-cancel"))
        run_ualarm_cancel();
    else if (text_equal(argv[1], "timer-errors"))
        run_timer_errors();
    else if (text_equal(argv[1], "settimeofday"))
        run_settimeofday();
    else
        fail();
    return 0;
}
