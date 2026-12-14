/* Musl and owned-product legacy time and interval-timer differential body. */

#define _GNU_SOURCE 1

#if !defined(__linux__) || !(defined(__x86_64__) || defined(__aarch64__)) || !defined(__LP64__) || \
    !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this fixture requires native Linux x86-64 or AArch64 little-endian LP64"
#endif

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/times.h>
#include <time.h>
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

_Static_assert(__builtin_types_compatible_p(__typeof__(&times),
    times_signature), "times declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&getitimer),
    getitimer_signature), "getitimer declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&setitimer),
    setitimer_signature), "setitimer declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&ualarm),
    ualarm_signature), "ualarm declaration");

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
    else
        fail();
    return 0;
}
