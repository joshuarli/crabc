#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <threads.h>
#include <sched.h>
#include <time.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "pthread_futex_wait_witness.h"

enum join_mode {
    JOIN_ORDINARY,
    JOIN_TIMED,
};

static pthread_t target;
static atomic_int ready, release_target, cleanup_ran;
static int pending_entry, saved_state, cleanup_rejoin;
static atomic_int target_reaped, joiner_tid;
static enum join_mode selected_join_mode;

/* One common fixture object runs against pinned musl and every owned entry.
 * Musl waits on its private detach-state futex while the selected owned join
 * waits on the kernel-cleared shared child-TID word. The runner supplies the
 * expected operation for that linked runtime without changing this object. */
static unsigned long selected_join_futex_operation(void)
{
    const char *operation = getenv("CRABC_TEST_PTHREAD_JOIN_FUTEX_OPERATION");
    if (!operation) _Exit(61);
    if (!strcmp(operation, "0")) return 0;
    if (!strcmp(operation, "128")) return 128;
    _Exit(62);
}

static struct timespec realtime_after(long milliseconds)
{
    struct timespec result;
    if (clock_gettime(CLOCK_REALTIME, &result)) _Exit(60);
    result.tv_sec += milliseconds / 1000;
    result.tv_nsec += (milliseconds % 1000) * 1000000L;
    if (result.tv_nsec >= 1000000000L) {
        result.tv_sec++;
        result.tv_nsec -= 1000000000L;
    }
    return result;
}

static void *target_body(void *unused)
{
    (void)unused;
    while (!atomic_load(&release_target)) sched_yield();
    return (void *)(uintptr_t)37;
}

static int selected_join(void **result)
{
    if (selected_join_mode == JOIN_TIMED) {
        struct timespec deadline = realtime_after(10000);
        return pthread_timedjoin_np(target, result, &deadline);
    }
    return pthread_join(target, result);
}

static void cleanup(void *unused)
{
    (void)unused;
    if (cleanup_rejoin) {
        void *result = 0;
        atomic_store(&release_target, 1);
        if (pthread_join(target, &result) || result != (void *)(uintptr_t)37) _Exit(16);
        atomic_store(&target_reaped, 1);
    }
    atomic_store(&cleanup_ran, 1);
}

static void *joiner_body(void *unused)
{
    (void)unused;
    pthread_cleanup_push(cleanup, 0);
    if (saved_state && pthread_setcancelstate(saved_state, 0)) _Exit(12);
    if ((pending_entry || saved_state) && pthread_cancel(pthread_self())) _Exit(10);
    atomic_store(&joiner_tid, (int)syscall(SYS_gettid));
    atomic_store(&ready, 1);
    void *result = 0;
    if (selected_join(&result)) _Exit(11);
    if (saved_state) {
        int observed = -1;
        if (result != (void *)(uintptr_t)37 ||
            pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &observed) || observed != saved_state) _Exit(13);
        atomic_store(&target_reaped, 1);
        if (pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, 0)) _Exit(14);
        pthread_testcancel();
        _Exit(15);
    }
    pthread_cleanup_pop(0);
    return (void *)(uintptr_t)99;
}

/* A pending request does not make tryjoin a cancellation point while the
 * target remains joinable. The following explicit testcancel must deliver it. */
static void *tryjoin_pending_busy_body(void *unused)
{
    (void)unused;
    void *result = (void *)(uintptr_t)0x1234;
    pthread_cleanup_push(cleanup, 0);
    if (pthread_cancel(pthread_self())) _Exit(30);
    atomic_store(&joiner_tid, (int)syscall(SYS_gettid));
    atomic_store(&ready, 1);
    errno = E2BIG;
    if (pthread_tryjoin_np(target, &result) != EBUSY ||
        result != (void *)(uintptr_t)0x1234 || errno != E2BIG) _Exit(31);
    pthread_testcancel();
    _Exit(32);
    pthread_cleanup_pop(0);
}

/* Once the target exits, tryjoin delegates to pthread_join and must become a
 * cancellation point. Busy retries above remain non-canceling. */
static void *tryjoin_pending_exited_body(void *unused)
{
    (void)unused;
    void *result = (void *)(uintptr_t)0x1234;
    pthread_cleanup_push(cleanup, 0);
    if (pthread_cancel(pthread_self())) _Exit(33);
    atomic_store(&joiner_tid, (int)syscall(SYS_gettid));
    atomic_store(&ready, 1);
    errno = E2BIG;
    for (;;) {
        int status = pthread_tryjoin_np(target, &result);
        if (status == EBUSY) {
            if (result != (void *)(uintptr_t)0x1234 || errno != E2BIG) _Exit(34);
            sched_yield();
            continue;
        }
        _Exit(35);
    }
    pthread_cleanup_pop(0);
}

static int tryjoin_status_case(void)
{
    void *result = (void *)(uintptr_t)0x1234;
    atomic_store(&release_target, 0);
    if (pthread_create(&target, 0, target_body, 0)) return 40;
    errno = E2BIG;
    if (pthread_tryjoin_np(target, &result) != EBUSY ||
        result != (void *)(uintptr_t)0x1234 || errno != E2BIG) return 41;
    atomic_store(&release_target, 1);
    for (int attempt = 0; attempt != 1000000; ++attempt) {
        int status = pthread_tryjoin_np(target, &result);
        if (!status) {
            if (result != (void *)(uintptr_t)37 || errno != E2BIG) return 42;
            puts("pthread tryjoin busy/result preservation: PASS");
            return 0;
        }
        if (status != EBUSY) return 43;
        sched_yield();
    }
    return 44;
}

static int timed_status_case(void)
{
    void *result = (void *)(uintptr_t)0x1234;
    struct timespec past = { .tv_sec = 0, .tv_nsec = 0 };
    struct timespec invalid = { .tv_sec = 0, .tv_nsec = 1000000000L };
    atomic_store(&release_target, 0);
    if (pthread_create(&target, 0, target_body, 0)) return 45;
    errno = E2BIG;
    if (pthread_timedjoin_np(target, &result, &past) != ETIMEDOUT ||
        result != (void *)(uintptr_t)0x1234 || errno != E2BIG) return 46;
    if (pthread_timedjoin_np(target, &result, &invalid) != EINVAL ||
        result != (void *)(uintptr_t)0x1234 || errno != E2BIG) return 47;
    struct timespec future = realtime_after(20);
    if (pthread_timedjoin_np(target, &result, &future) != ETIMEDOUT ||
        result != (void *)(uintptr_t)0x1234 || errno != E2BIG) return 48;
    atomic_store(&release_target, 1);
    if (pthread_join(target, &result) || result != (void *)(uintptr_t)37 || errno != E2BIG) return 49;
    puts("pthread timedjoin timeout/deadline/result preservation: PASS");
    return 0;
}

/* Musl reads abstime only from its wait loop. Once the target has exited, an
 * invalid deadline must therefore not prevent the final result/reclamation. */
static int timed_exited_invalid_deadline_case(void)
{
    void *result = (void *)(uintptr_t)0x1234;
    struct timespec invalid = { .tv_sec = 0, .tv_nsec = 1000000000L };
    atomic_store(&release_target, 1);
    if (pthread_create(&target, 0, target_body, 0)) return 50;
    errno = E2BIG;
    for (int attempt = 0; attempt != 1000000; ++attempt) {
        int status = pthread_timedjoin_np(target, &result, &invalid);
        if (!status) {
            if (result != (void *)(uintptr_t)37 || errno != E2BIG) return 51;
            puts("pthread timedjoin exited-target deadline ordering: PASS");
            return 0;
        }
        if (status != EINVAL || result != (void *)(uintptr_t)0x1234 || errno != E2BIG) return 52;
        sched_yield();
    }
    return 53;
}

/* A timeout and a cancelled blocked join each relinquish ownership. A later
 * joiner must still be able to wait for and reap the same live target. */
static void *transfer_blocked_joiner(void *unused)
{
    (void)unused;
    pthread_cleanup_push(cleanup, 0);
    atomic_store(&joiner_tid, (int)syscall(SYS_gettid));
    atomic_store(&ready, 1);
    void *result = (void *)(uintptr_t)0x1234;
    if (pthread_join(target, &result)) _Exit(54);
    _Exit(55);
    pthread_cleanup_pop(0);
}

static void *transfer_timed_joiner(void *unused)
{
    (void)unused;
    void *result = (void *)(uintptr_t)0x1234;
    struct timespec future = realtime_after(10000);
    atomic_store(&joiner_tid, (int)syscall(SYS_gettid));
    atomic_store(&ready, 1);
    errno = E2BIG;
    if (pthread_timedjoin_np(target, &result, &future) ||
        result != (void *)(uintptr_t)37 || errno != E2BIG) _Exit(56);
    return (void *)(uintptr_t)99;
}

static int ownership_transfer_case(void)
{
    void *result = (void *)(uintptr_t)0x1234;
    struct timespec past = { .tv_sec = 0, .tv_nsec = 0 };
    if (pthread_create(&target, 0, target_body, 0)) return 57;
    errno = E2BIG;
    if (pthread_timedjoin_np(target, &result, &past) != ETIMEDOUT ||
        result != (void *)(uintptr_t)0x1234 || errno != E2BIG) return 58;
    if (pthread_tryjoin_np(target, &result) != EBUSY ||
        result != (void *)(uintptr_t)0x1234 || errno != E2BIG) return 59;

    pthread_t first;
    if (pthread_create(&first, 0, transfer_blocked_joiner, 0)) return 63;
    while (!atomic_load(&ready)) sched_yield();
    witness_pthread_futex_wait(atomic_load(&joiner_tid), selected_join_futex_operation());
    if (pthread_cancel(first) || pthread_join(first, &result) ||
        result != PTHREAD_CANCELED || !atomic_load(&cleanup_ran)) return 64;
    result = (void *)(uintptr_t)0x1234;
    errno = E2BIG;
    if (pthread_tryjoin_np(target, &result) != EBUSY ||
        result != (void *)(uintptr_t)0x1234 || errno != E2BIG) return 65;

    atomic_store(&ready, 0);
    pthread_t second;
    if (pthread_create(&second, 0, transfer_timed_joiner, 0)) return 66;
    while (!atomic_load(&ready)) sched_yield();
    witness_pthread_futex_wait(atomic_load(&joiner_tid), selected_join_futex_operation());
    atomic_store(&release_target, 1);
    if (pthread_join(second, &result) || result != (void *)(uintptr_t)99) return 67;
    puts("pthread timed timeout, try busy, cancelled join, and timed successor ownership: PASS");
    return 0;
}

static int join_cancellation_case(const char *scenario)
{
    pending_entry = !strcmp(scenario, "entry") || !strcmp(scenario, "timed-entry");
    cleanup_rejoin = !strcmp(scenario, "cleanup-rejoin") ||
        !strcmp(scenario, "try-pending-busy") || !strcmp(scenario, "try-pending-exited");
    selected_join_mode = !strncmp(scenario, "timed-", 6) ? JOIN_TIMED : JOIN_ORDINARY;
    saved_state = !strcmp(scenario, "disabled") || !strcmp(scenario, "timed-disabled")
        ? PTHREAD_CANCEL_DISABLE
        : !strcmp(scenario, "masked") || !strcmp(scenario, "timed-masked")
        ? PTHREAD_CANCEL_MASKED
        : 0;
    if (pending_entry) atomic_store(&release_target, 1);
    if (pthread_create(&target, 0, target_body, 0)) return 2;
    pthread_t joiner;
    void *(*joiner_body_fn)(void *) = !strcmp(scenario, "try-pending-busy")
        ? tryjoin_pending_busy_body : !strcmp(scenario, "try-pending-exited")
        ? tryjoin_pending_exited_body : joiner_body;
    if (pthread_create(&joiner, 0, joiner_body_fn, 0)) return 3;
    while (!atomic_load(&ready)) sched_yield();
    if (saved_state) atomic_store(&release_target, 1);
    else if (!strcmp(scenario, "try-pending-exited")) atomic_store(&release_target, 1);
    else if (!pending_entry && strcmp(scenario, "try-pending-busy")) {
        /* The target remains live until cancellation or user cleanup. */
        witness_pthread_futex_wait(
            atomic_load(&joiner_tid), selected_join_futex_operation());
        if (pthread_cancel(joiner)) return 4;
    }
    void *result = 0;
    if (pthread_join(joiner, &result) || result != PTHREAD_CANCELED ||
        !atomic_load(&cleanup_ran)) return 5;
    atomic_store(&release_target, 1);
    if (!atomic_load(&target_reaped) &&
        (pthread_join(target, &result) || result != (void *)(uintptr_t)37)) return 6;
    puts("pthread join cancellation and target reclamation: PASS");
    return 0;
}

/*
 * Thread exit ordering: cleanup handlers run newest first before any TSD
 * destructor; a destructor that rearms its value runs exactly
 * PTHREAD_DESTRUCTOR_ITERATIONS times; a deleted key's destructor never
 * runs; C11 tss keys behave the same. Key creation fails with EAGAIN only
 * after PTHREAD_KEYS_MAX live keys.
 */
static char exit_trace[64];
static atomic_int exit_trace_length;
static pthread_key_t rearming_key, deleted_key;
static tss_t c11_key;
static void trace(char marker) { exit_trace[atomic_fetch_add(&exit_trace_length, 1)] = marker; }
static void exit_cleanup(void *marker) { trace(*(char *)marker); }
static void rearming_destructor(void *value)
{
    trace('d');
    if ((uintptr_t)value < 10) pthread_setspecific(rearming_key, (void *)((uintptr_t)value + 1));
    if ((uintptr_t)value == PTHREAD_DESTRUCTOR_ITERATIONS &&
        tss_set(c11_key, value) != thrd_success) abort();
}
static void deleted_destructor(void *value) { (void)value; trace('X'); }
static void c11_destructor(void *value) { (void)value; trace('t'); }
static void *tsd_exit_body(void *unused)
{
    static char first = '1', second = '2';
    (void)unused;
    if (pthread_getspecific(rearming_key) || tss_get(c11_key)) return (void *)1;
    if (pthread_setspecific(rearming_key, (void *)1) || pthread_setspecific(deleted_key, (void *)1) ||
        tss_set(c11_key, (void *)1) != thrd_success) return (void *)2;
    pthread_cleanup_push(exit_cleanup, &first);
    pthread_cleanup_push(exit_cleanup, &second);
    if (pthread_key_delete(deleted_key)) return (void *)3;
    pthread_exit((void *)(uintptr_t)41);
    pthread_cleanup_pop(0);
    pthread_cleanup_pop(0);
    return 0;
}
static int tsd_exit_case(void)
{
    void *result = 0;
    if (pthread_key_create(&rearming_key, rearming_destructor) ||
        pthread_key_create(&deleted_key, deleted_destructor) ||
        tss_create(&c11_key, c11_destructor) != thrd_success) return 20;
    if (pthread_create(&target, 0, tsd_exit_body, 0) || pthread_join(target, &result) ||
        result != (void *)(uintptr_t)41) return 21;
    /* Key iteration order is unspecified; report cleanup order, then counts. */
    int length = atomic_load(&exit_trace_length), rearmed = 0, c11 = 0, deleted = 0;
    for (int index = 2; index < length; index++) {
        rearmed += exit_trace[index] == 'd';
        c11 += exit_trace[index] == 't';
        deleted += exit_trace[index] == 'X';
    }
    printf("thread exit cleanup %c%c then destructors %d rearming, %d c11, %d deleted of %d\n",
           exit_trace[0], exit_trace[1], rearmed, c11, deleted, length - 2);
    tss_delete(c11_key);
    if (pthread_key_delete(rearming_key)) return 22;
    pthread_key_t keys[PTHREAD_KEYS_MAX + 1];
    int created = 0, result_code = 0;
    errno = E2BIG;
    while (created <= PTHREAD_KEYS_MAX && !(result_code = pthread_key_create(&keys[created], 0))) created++;
    printf("keys created %d then %d errno-kept %d\n", created, result_code, errno == E2BIG);
    while (created) if (pthread_key_delete(keys[--created])) return 23;
    /* Musl resumes its search at the last created key, so an immediately
     * deleted key is reused before any later vacancy. */
    if (pthread_key_create(&keys[0], 0) || pthread_key_create(&keys[1], 0) ||
        pthread_key_delete(keys[1]) || pthread_key_create(&keys[2], 0)) return 24;
    printf("key reuse after delete %d\n", keys[2] == keys[1]);
    if (pthread_key_delete(keys[0]) || pthread_key_delete(keys[2])) return 25;
    puts("pthread cleanup-before-TSD exit order, destructor iterations, deleted keys, and key limit: PASS");
    return 0;
}

/* The kernel UAPI records behind PR_SET_SECCOMP, spelled out because the
 * installed product's headers do not carry linux/seccomp.h. */
struct seccomp_step { uint16_t code; uint8_t if_true, if_false; uint32_t operand; };
struct seccomp_program { unsigned short length; const struct seccomp_step *steps; };

/* Linux refuses an unmap that would split a mapping when the process is at
 * its mapping limit. The thread has ended all the same, so a join must give
 * its result. Refuse every unmap the joining thread makes. */
static int unmap_refused_case(void)
{
    static const struct seccomp_step steps[] = {
        {0x20, 0, 0, 0},                      /* load the system call number */
        {0x15, 0, 1, SYS_munmap},
        {0x06, 0, 0, 0x00050000 | ENOMEM},    /* SECCOMP_RET_ERRNO */
        {0x06, 0, 0, 0x7fff0000},             /* SECCOMP_RET_ALLOW */
    };
    const struct seccomp_program program = {sizeof steps / sizeof *steps, steps};
    pthread_t timed;
    void *result = 0;

    if (pthread_create(&target, 0, target_body, 0) ||
        pthread_create(&timed, 0, target_body, 0)) return 80;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, 2 /* SECCOMP_MODE_FILTER */, &program)) return 81;
    if (syscall(SYS_munmap, 4096, 4096) != -1 || errno != ENOMEM) return 82;
    atomic_store(&release_target, 1);
    if (pthread_join(target, &result) || result != (void *)(uintptr_t)37) return 83;
    struct timespec deadline = realtime_after(10000);
    result = 0;
    if (pthread_timedjoin_np(timed, &result, &deadline) ||
        result != (void *)(uintptr_t)37) return 84;
    puts("pthread join result when the kernel refuses the unmap: PASS");
    return 0;
}

/* Joining a thread must cost the same whether or not many others are still
 * waiting to be joined. The oldest thread is joined first. */
enum { FEW_THREADS = 200, MANY_THREADS = 1600 };

static void *short_body(void *argument) { return argument; }

static double join_nanoseconds(int count)
{
    static pthread_t threads[MANY_THREADS];
    double best = 0;
    for (int attempt = 0; attempt != 3; ++attempt) {
        struct timespec before, after;
        for (int index = 0; index != count; ++index)
            if (pthread_create(&threads[index], 0, short_body, &threads[index])) return -1;
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &before);
        for (int index = 0; index != count; ++index) {
            void *result = 0;
            if (pthread_join(threads[index], &result) || result != &threads[index]) return -1;
        }
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &after);
        double cost = ((after.tv_sec - before.tv_sec) * 1e9 + after.tv_nsec - before.tv_nsec) / count;
        if (!attempt || cost < best) best = cost;
    }
    return best;
}

static int many_threads_case(void)
{
    double few = join_nanoseconds(FEW_THREADS), many = join_nanoseconds(MANY_THREADS);
    if (few < 0 || many < 0) return 90;
    fprintf(stderr, "join: %.0f ns with %d threads, %.0f ns with %d\n", few, FEW_THREADS, many, MANY_THREADS);
    if (many > 4 * few + 5000) return 91;
    puts("pthread join cost with many threads: PASS");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 1;
    if (!strcmp(argv[1], "try-status")) return tryjoin_status_case();
    if (!strcmp(argv[1], "timed-status")) return timed_status_case();
    if (!strcmp(argv[1], "timed-exited-invalid")) return timed_exited_invalid_deadline_case();
    if (!strcmp(argv[1], "ownership-transfer")) return ownership_transfer_case();
    if (!strcmp(argv[1], "tsd-exit")) return tsd_exit_case();
    if (!strcmp(argv[1], "unmap-refused")) return unmap_refused_case();
    if (!strcmp(argv[1], "many-threads")) return many_threads_case();
    if (strcmp(argv[1], "entry") && strcmp(argv[1], "blocked") &&
        strcmp(argv[1], "disabled") && strcmp(argv[1], "masked") &&
        strcmp(argv[1], "cleanup-rejoin") && strcmp(argv[1], "timed-entry") &&
        strcmp(argv[1], "timed-blocked") && strcmp(argv[1], "timed-disabled") &&
        strcmp(argv[1], "timed-masked") && strcmp(argv[1], "try-pending-busy") &&
        strcmp(argv[1], "try-pending-exited")) return 7;
    return join_cancellation_case(argv[1]);
}
