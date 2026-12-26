#define _GNU_SOURCE
#include <errno.h>
#include <dlfcn.h>
#include <sys/resource.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/syscall.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s errno=%d\n", __LINE__, #x, errno); _Exit(1); } } while (0)
static _Thread_local int initialized = 73;
static _Thread_local int zeroed;
static _Thread_local unsigned char *allocation;
static pthread_key_t key;
static atomic_int callbacks, destructors, cleaned, cancel_ready, timer_tid;
static unsigned char *retained_client;
static atomic_int retained_clients_checked;
static const size_t retained_client_size = 8193;
static int cancel_pipe[2];
static pthread_t worker;
static timer_t callback_timer;
static int callback_mode;
static int dynamic_tls;
static const char *plugin_path = "/libtimer-tls.so";
static atomic_int plugin_visits;
static void *plugin_initialized_address, *plugin_zeroed_address, *plugin_dtv;
static void *current_dtv(void)
{
    void *dtv;
#if defined(__aarch64__)
    void *tp;
    __asm__("mrs %0, tpidr_el0" : "=r"(tp));
    dtv = *(void **)((char *)tp - 8);
#else
    __asm__("movq %%fs:8, %0" : "=r"(dtv));
#endif
    return dtv;
}
static void destructor(void *value)
{
    int pass = (int)(intptr_t)value;
    if (pass == 1) {
        CHECK(allocation != NULL && allocation[0] == 0x5a && allocation[4096] == 0x5a);
        free(allocation);
        allocation = NULL;
    }
    atomic_fetch_add(&destructors, 1);
    if (pass < 3) CHECK(pthread_setspecific(key, (void *)(intptr_t)(pass + 1)) == 0);
}
static void cleanup(void *value) { CHECK(value == &worker); atomic_fetch_add(&cleaned, 1); }
static void notify(union sigval value)
{
    if (atomic_load(&callbacks)) CHECK(errno == 67);
    CHECK(value.sival_int == 91);
    CHECK(initialized == 73 && zeroed == 0 && allocation == NULL);
    CHECK(pthread_getspecific(key) == NULL);
    int state, type;
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state) == 0 && state == PTHREAD_CANCEL_ENABLE);
    CHECK(pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &type) == 0 && type == PTHREAD_CANCEL_DEFERRED);
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL) == 0);
    int n = atomic_fetch_add(&callbacks, 1);
    if (!n) { worker = pthread_self(); atomic_store(&timer_tid, gettid()); }
    else CHECK(pthread_equal(worker, pthread_self()));
    if (dynamic_tls) {
        void *plugin = dlopen(plugin_path, RTLD_NOW | RTLD_LOCAL);
        CHECK(plugin != NULL);
        int (*plugin_touch)(void **, void **, int *);
        *(void **)(&plugin_touch) = dlsym(plugin, "timer_tls_touch");
        CHECK(plugin_touch != NULL);
        void *initialized_address, *zeroed_address;
        int visit;
        CHECK(plugin_touch(&initialized_address, &zeroed_address, &visit) == 1);
        CHECK(initialized_address != NULL && zeroed_address != NULL && current_dtv() != NULL);
        CHECK(visit == atomic_fetch_add(&plugin_visits, 1) + 1);
        if (!n) {
            plugin_initialized_address = initialized_address;
            plugin_zeroed_address = zeroed_address;
            plugin_dtv = current_dtv();
        } else {
            CHECK(initialized_address == plugin_initialized_address);
            CHECK(zeroed_address == plugin_zeroed_address);
            CHECK(current_dtv() == plugin_dtv);
        }
        CHECK(dlclose(plugin) == 0 && current_dtv() == plugin_dtv);
    }
    initialized = 99; zeroed = 99;
    allocation = malloc(4097);
    CHECK(allocation != NULL);
    memset(allocation, 0x5a, 4097);
    /* A malloc client can outlive a logical notification's TLS reset. Keep
       its pointer in process storage and consume it on the same worker's
       next notification after return, exit, or cancellation cleanup. */
    if (callback_mode != 3) {
        if (!(n & 1)) {
            CHECK(retained_client == NULL);
            retained_client = malloc(retained_client_size);
            CHECK(retained_client != NULL && retained_client != allocation);
            memset(retained_client, 0xa7, retained_client_size);
        } else {
            CHECK(retained_client != NULL && retained_client != allocation);
            for (size_t i = 0; i < retained_client_size; ++i) CHECK(retained_client[i] == 0xa7);
            free(retained_client);
            retained_client = NULL;
            atomic_fetch_add(&retained_clients_checked, 1);
        }
    }
    CHECK(pthread_setspecific(key, (void *)1) == 0);
    errno = 67;
    pthread_cleanup_push(cleanup, &worker);
    if (n == 0 && callback_mode >= 4) {
        if (callback_mode == 5) CHECK(pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL) == 0);
        atomic_store(&cancel_ready, 1);
        if (callback_mode == 4) { char byte; read(cancel_pipe[0], &byte, 1); CHECK(0); }
        for (;;) atomic_signal_fence(memory_order_seq_cst);
    }
    if (callback_mode == 1) pthread_exit(NULL);
    if (callback_mode == 3) CHECK(timer_delete(callback_timer) == 0);
    if (callback_mode == 2) { CHECK(pthread_cancel(pthread_self()) == 0); pthread_testcancel(); CHECK(0); }
    pthread_cleanup_pop(1);
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL) == 0);
    CHECK(pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL) == 0);
}
static void wait_count_at(atomic_int *word, int wanted, const char *counter,
                          const char *caller, int line)
{
    for (int i = 0; atomic_load(word) < wanted && i < 2000; ++i) {
        struct timespec delay = {0, 1000000}; nanosleep(&delay, NULL);
    }
    int observed = atomic_load(word);
    if (observed < wanted) {
        int saved_errno = errno;
        fprintf(stderr, "wait_count: counter=%s caller=%s line=%d observed=%d wanted=%d pid=%ld ppid=%ld\n",
                counter, caller, line, observed, wanted, (long)getpid(), (long)getppid());
        errno = saved_errno;
    }
    CHECK(observed >= wanted);
}
#define wait_count(word, wanted) wait_count_at((word), (wanted), #word, __func__, __LINE__)
static void *initialize_cancellation_handler(void *unused)
{
    (void)unused;
    CHECK(pthread_cancel(pthread_self()) == 0);
    pthread_testcancel();
    return NULL;
}
static void thread_timer(void)
{
    pthread_t initializer;
    void *result;
    CHECK(pthread_create(&initializer, NULL, initialize_cancellation_handler, NULL) == 0);
    CHECK(pthread_join(initializer, &result) == 0 && result == PTHREAD_CANCELED);
    CHECK(pipe(cancel_pipe) == 0);
    CHECK(pthread_key_create(&key, destructor) == 0);
    int starting_plugin_visits = atomic_load(&plugin_visits);
    for (callback_mode = 0; callback_mode < 6; ++callback_mode) {
        plugin_initialized_address = plugin_zeroed_address = plugin_dtv = NULL;
        atomic_store(&cancel_ready, 0);
        CHECK(retained_client == NULL);
        atomic_store(&retained_clients_checked, 0);
        atomic_store(&callbacks, 0); atomic_store(&destructors, 0); atomic_store(&cleaned, 0);
        struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_value.sival_int = 91, .sigev_notify_function = notify};
        pthread_attr_t attr;
        CHECK(pthread_attr_init(&attr) == 0);
        CHECK(pthread_attr_setstacksize(&attr, 262144) == 0);
        event.sigev_notify_attributes = &attr;
        timer_t timer;
        CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
        callback_timer = timer;
        CHECK(pthread_attr_destroy(&attr) == 0);
        struct itimerspec arm = {.it_value = {0, 1000000}}, old;
        for (int n = 1; n <= (callback_mode == 3 ? 1 : 4); ++n) {
            CHECK(timer_settime(timer, 0, &arm, &old) == 0);
            if (callback_mode >= 4 && n == 1) {
                wait_count(&cancel_ready, 1);
                CHECK(pthread_cancel(worker) == 0);
            }
            wait_count(&destructors, n * 3);
            CHECK(atomic_load(&callbacks) == n && atomic_load(&cleaned) == n);
            if (callback_mode == 0 && n == 1) {
                /* A reserved cancellation signal with no pending request
                   interrupts the wait, but musl retries it before errno translation. */
                struct timespec delay = {0, 10000000}; nanosleep(&delay, NULL);
                CHECK(syscall(SYS_tgkill, getpid(), atomic_load(&timer_tid), 33) == 0);
                nanosleep(&delay, NULL);
            }
        }
        CHECK(retained_client == NULL);
        CHECK(atomic_load(&retained_clients_checked) == (callback_mode == 3 ? 0 : 2));
        if (callback_mode != 3) {
            CHECK(timer_gettime(timer, &old) == 0);
            CHECK(timer_getoverrun(timer) >= 0);
            CHECK(timer_delete(timer) == 0);
        }
    }
    CHECK(pthread_key_delete(key) == 0);
    CHECK(close(cancel_pipe[0]) == 0 && close(cancel_pipe[1]) == 0);
    if (dynamic_tls) {
        CHECK(atomic_load(&plugin_visits) - starting_plugin_visits == 21);
        puts("callback TLS DSO: 21 close/reopen visits, retained state and DTV");
    }
    puts("thread normal/exit/cancel/self-delete: identity, errno, TLS, allocation, cleanup, TSD reset");
}

/* Two timer workers overlap while one retires and resets its TLS. The other
   worker's live application and DSO TLS must survive that reset. */
static atomic_int overlap_calls[2], overlap_completed[2], overlap_a_entered, overlap_b_first, overlap_b_second, overlap_a_released;
static pthread_t overlap_workers[2];
static void *overlap_app_address[2], *overlap_dso_address[2], *overlap_dtv[2];
static void overlap_notify(union sigval value)
{
    int slot = value.sival_int;
    CHECK(slot == 0 || slot == 1);
    int ordinal = atomic_fetch_add(&overlap_calls[slot], 1);
    CHECK(ordinal < 2 && initialized == 73 && zeroed == 0);
    if (ordinal == 0) {
        overlap_workers[slot] = pthread_self();
        overlap_app_address[slot] = &initialized;
    } else {
        CHECK(pthread_equal(overlap_workers[slot], pthread_self()));
        CHECK(overlap_app_address[slot] == &initialized);
    }
    void *plugin = NULL;
    void (*exchange)(void **, void **, int *, int *, int) = NULL;
    if (dynamic_tls) {
        plugin = dlopen(plugin_path, RTLD_NOW | RTLD_LOCAL);
        CHECK(plugin != NULL);
        *(void **)(&exchange) = dlsym(plugin, "timer_tls_exchange");
        CHECK(exchange != NULL);
        void *address, *zero_address;
        int first, second;
        exchange(&address, &zero_address, &first, &second, 200 + slot * 10 + ordinal);
        CHECK(first == 137 && second == 0 && address != NULL && zero_address != NULL);
        if (ordinal == 0) {
            overlap_dso_address[slot] = address;
            overlap_dtv[slot] = current_dtv();
        } else {
            CHECK(overlap_dso_address[slot] == address);
            CHECK(overlap_dtv[slot] == current_dtv());
        }
    }
    initialized = 100 + slot * 10 + ordinal;
    zeroed = initialized;
    if (slot == 0 && ordinal == 0) {
        atomic_store(&overlap_a_entered, 1);
        wait_count(&overlap_b_second, 1);
        CHECK(initialized == 100 && zeroed == 100);
        if (dynamic_tls) {
            void *address, *zero_address;
            int first, second;
            exchange(&address, &zero_address, &first, &second, 201);
            CHECK(first == 200 && second == 200);
            CHECK(address == overlap_dso_address[0] && zero_address != NULL);
            CHECK(current_dtv() == overlap_dtv[0]);
        }
        atomic_store(&overlap_a_released, 1);
    } else if (slot == 1 && ordinal == 0) {
        atomic_store(&overlap_b_first, 1);
    } else if (slot == 1) {
        atomic_store(&overlap_b_second, 1);
    }
    if (dynamic_tls) CHECK(dlclose(plugin) == 0 && current_dtv() == overlap_dtv[slot]);
    atomic_fetch_add(&overlap_completed[slot], 1);
}
static void overlapping_timer_workers(void)
{
    timer_t timers[2];
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = overlap_notify};
    for (int slot = 0; slot < 2; ++slot) {
        event.sigev_value.sival_int = slot;
        CHECK(timer_create(CLOCK_MONOTONIC, &event, &timers[slot]) == 0);
    }
    struct itimerspec arm = {.it_value = {0, 1000000}};
    CHECK(timer_settime(timers[0], 0, &arm, NULL) == 0);
    wait_count(&overlap_a_entered, 1);
    CHECK(timer_settime(timers[1], 0, &arm, NULL) == 0);
    wait_count(&overlap_b_first, 1);
    CHECK(overlap_app_address[0] != overlap_app_address[1]);
    if (dynamic_tls) {
        CHECK(overlap_dso_address[0] != overlap_dso_address[1]);
        CHECK(overlap_dtv[0] != overlap_dtv[1]);
    }
    CHECK(timer_settime(timers[1], 0, &arm, NULL) == 0);
    wait_count(&overlap_b_second, 1);
    wait_count(&overlap_a_released, 1);
    CHECK(timer_settime(timers[0], 0, &arm, NULL) == 0);
    wait_count(&overlap_completed[0], 2);
    wait_count(&overlap_completed[1], 2);
    CHECK(atomic_load(&overlap_calls[1]) == 2);
    CHECK(timer_delete(timers[0]) == 0 && timer_delete(timers[1]) == 0);
    puts("overlapping timer workers: live TLS isolation and next-callback reset");
}
/*
 * SIGEV_THREAD notification-thread contract: the callback thread is detached
 * even when the caller's attributes ask for a joinable thread, it honors the
 * requested stack size, and it runs with application signals blocked. A
 * periodic timer keeps notifying the same thread and reports overruns while
 * one callback outlasts several periods; deleting the timer from another
 * thread while its callback runs ends notification and the thread.
 */
static atomic_int periodic_calls, periodic_overrun, periodic_release, periodic_tid;
static atomic_int periodic_detached, periodic_stack, periodic_masked;
static timer_t periodic_timer;
static pthread_t periodic_worker;
static void periodic_notify(union sigval value)
{
    CHECK(value.sival_int == 57);
    int call = atomic_fetch_add(&periodic_calls, 1);
    if (call == 0) {
        periodic_worker = pthread_self();
        atomic_store(&periodic_tid, gettid());
        pthread_attr_t attr; int detached; size_t stack;
        CHECK(pthread_getattr_np(pthread_self(), &attr) == 0);
        CHECK(pthread_attr_getdetachstate(&attr, &detached) == 0);
        CHECK(pthread_attr_getstacksize(&attr, &stack) == 0);
        CHECK(pthread_attr_destroy(&attr) == 0);
        atomic_store(&periodic_detached, detached == PTHREAD_CREATE_DETACHED);
        atomic_store(&periodic_stack, stack >= 393216);
        sigset_t mask;
        CHECK(pthread_sigmask(SIG_SETMASK, NULL, &mask) == 0);
        atomic_store(&periodic_masked, sigismember(&mask, SIGUSR1) && sigismember(&mask, SIGINT)
                                       && sigismember(&mask, SIGTERM));
        /* Outlast many 1 ms periods, so the kernel coalesces expirations. */
        struct timespec delay = {0, 50000000}; nanosleep(&delay, NULL);
    } else {
        CHECK(pthread_equal(periodic_worker, pthread_self()));
        if (call == 1) atomic_store(&periodic_overrun, timer_getoverrun(periodic_timer));
        if (call == 3) while (!atomic_load(&periodic_release)) sched_yield();
    }
}
static void thread_timer_contract(void)
{
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE) == 0);
    CHECK(pthread_attr_setstacksize(&attr, 393216) == 0);
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_value.sival_int = 57,
                             .sigev_notify_function = periodic_notify, .sigev_notify_attributes = &attr};
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &periodic_timer) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    struct itimerspec arm = {.it_value = {0, 1000000}, .it_interval = {0, 1000000}};
    CHECK(timer_settime(periodic_timer, 0, &arm, NULL) == 0);
    wait_count(&periodic_calls, 4);
    /* The fourth callback is still running: delete from this thread. */
    errno = 45;
    CHECK(timer_delete(periodic_timer) == 0 && errno == 45);
    atomic_store(&periodic_release, 1);
    pid_t tid = atomic_load(&periodic_tid);
    for (int i = 0; i < 2000 && syscall(SYS_tgkill, getpid(), tid, 0) == 0; ++i) {
        struct timespec delay = {0, 1000000}; nanosleep(&delay, NULL);
    }
    CHECK(syscall(SYS_tgkill, getpid(), tid, 0) == -1 && errno == ESRCH);
    int calls = atomic_load(&periodic_calls);
    struct timespec delay = {0, 20000000}; nanosleep(&delay, NULL);
    CHECK(atomic_load(&periodic_calls) == calls);
    printf("thread notification detached=%d stack=%d masked=%d overrun=%d stopped=%d\n",
           atomic_load(&periodic_detached), atomic_load(&periodic_stack), atomic_load(&periodic_masked),
           atomic_load(&periodic_overrun) > 0, calls == 4);
}
/* Deletion lets an active callback finish before the worker consumes its
 * wakeup. Expirations accumulated behind that callback
 * must not cause another notification after deletion. */
static atomic_int pending_delete_entered, pending_delete_release;
static atomic_int pending_delete_returned, pending_delete_calls;
static atomic_int pending_delete_tid;
static void pending_delete_notify(union sigval value)
{
    CHECK(value.sival_int == 62);
    int ordinal = atomic_fetch_add(&pending_delete_calls, 1);
    CHECK(ordinal == 0);
    atomic_store(&pending_delete_tid, gettid());
    atomic_store(&pending_delete_entered, 1);
    while (!atomic_load(&pending_delete_release)) sched_yield();
    CHECK(atomic_load(&pending_delete_returned) == 1);
    atomic_store(&pending_delete_returned, 2);
}
static void pending_delete_contract(void)
{
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_value.sival_int = 62,
                             .sigev_notify_function = pending_delete_notify};
    timer_t timer;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    struct itimerspec arm = {.it_value = {0, 10000000}, .it_interval = {0, 10000000}};
    CHECK(timer_settime(timer, 0, &arm, NULL) == 0);
    wait_count(&pending_delete_entered, 1);
    struct timespec delay = {0, 120000000};
    CHECK(nanosleep(&delay, NULL) == 0);
    CHECK(atomic_load(&pending_delete_calls) == 1);
    errno = 46;
    CHECK(timer_delete(timer) == 0 && errno == 46);
    atomic_store(&pending_delete_returned, 1);
    atomic_store(&pending_delete_release, 1);
    wait_count(&pending_delete_returned, 2);
    pid_t tid = atomic_load(&pending_delete_tid);
    for (int i = 0; i < 2000 && syscall(SYS_tgkill, getpid(), tid, 0) == 0; ++i) {
        struct timespec pause = {0, 1000000}; nanosleep(&pause, NULL);
    }
    CHECK(syscall(SYS_tgkill, getpid(), tid, 0) == -1 && errno == ESRCH);
    delay = (struct timespec){0, 30000000};
    CHECK(nanosleep(&delay, NULL) == 0);
    CHECK(atomic_load(&pending_delete_calls) == 1);
    puts("pending periodic deletion: active callback finishes, queued notifications stop");
}
static void kernel_timer(int ordinary_only)
{
    struct sigevent event = {.sigev_notify = SIGEV_NONE};
    timer_t timer;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    struct itimerspec arm = {.it_value = {30, 0}, .it_interval = {2, 0}}, old;
    CHECK(timer_settime(timer, 0, &arm, &old) == 0);
    CHECK(old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0);
    CHECK(timer_gettime(timer, &old) == 0 && old.it_value.tv_sec >= 29 && old.it_interval.tv_sec == 2);
    CHECK(timer_getoverrun(timer) == 0);
    arm = (struct itimerspec){0};
    CHECK(timer_settime(timer, 0, &arm, &old) == 0);
    CHECK(old.it_value.tv_sec >= 29);
    CHECK(timer_gettime(timer, &old) == 0);
    /* Compare the pinned oracle's observed SIGEV_NONE disarm query class;
       the signal-notification branches below separately require zero. */
    printf("none disarmed query zero: %d\n", old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0);
    CHECK(timer_delete(timer) == 0);
    if (ordinary_only) return;
    errno = 123; CHECK(timer_delete(timer) == -EINVAL && errno == 123);
    errno = 0; CHECK(timer_gettime(timer, &old) == -1 && errno == EINVAL);
    sigset_t set, previous;
    sigemptyset(&set); sigaddset(&set, SIGUSR1);
    CHECK(pthread_sigmask(SIG_BLOCK, &set, &previous) == 0);
    for (int mode = 0; mode < 2; ++mode) {
        event.sigev_notify = mode ? SIGEV_THREAD_ID : SIGEV_SIGNAL;
        event.sigev_signo = SIGUSR1; event.sigev_value.sival_int = 47;
        event.sigev_notify_thread_id = gettid();
        CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
        arm = (struct itimerspec){.it_value = {30, 0}};
        CHECK(timer_settime(timer, 0, &arm, NULL) == 0);
        arm = (struct itimerspec){0};
        CHECK(timer_settime(timer, 0, &arm, &old) == 0 && old.it_value.tv_sec >= 29);
        CHECK(timer_gettime(timer, &old) == 0 && old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0);
        arm = (struct itimerspec){.it_value = {0, 1000000}};
        CHECK(timer_settime(timer, 0, &arm, NULL) == 0);
        siginfo_t info; struct timespec limit = {2, 0};
        CHECK(sigtimedwait(&set, &info, &limit) == SIGUSR1);
        CHECK(info.si_code == SI_TIMER && info.si_value.sival_int == 47);
        CHECK(timer_delete(timer) == 0);
    }
    event.sigev_notify = SIGEV_SIGNAL;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    struct timespec now;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    arm = (struct itimerspec){.it_value = now, .it_interval = {0, 1000000}};
    CHECK(timer_settime(timer, TIMER_ABSTIME, &arm, NULL) == 0);
    struct timespec delay = {0, 20000000}; nanosleep(&delay, NULL);
    siginfo_t info; struct timespec limit = {2, 0};
    CHECK(sigtimedwait(&set, &info, &limit) == SIGUSR1 && info.si_overrun > 0);
    CHECK(timer_getoverrun(timer) == info.si_overrun);
    CHECK(timer_delete(timer) == 0);
    /* Drain any signal queued between the overrun observation and deletion. */
    limit = (struct timespec){0, 0};
    while (sigtimedwait(&set, &info, &limit) == SIGUSR1) {}
    CHECK(pthread_sigmask(SIG_SETMASK, &previous, NULL) == 0);
    sigemptyset(&set); sigaddset(&set, SIGALRM);
    CHECK(pthread_sigmask(SIG_BLOCK, &set, &previous) == 0);
    CHECK(timer_create(CLOCK_MONOTONIC, NULL, &timer) == 0);
    arm = (struct itimerspec){.it_value = {0, 1000000}};
    CHECK(timer_settime(timer, 0, &arm, NULL) == 0);
    limit = (struct timespec){2, 0};
    CHECK(sigtimedwait(&set, &info, &limit) == SIGALRM);
    CHECK(info.si_code == SI_TIMER && info.si_value.sival_int == (int)(intptr_t)timer);
    CHECK(timer_delete(timer) == 0);
    CHECK(pthread_sigmask(SIG_SETMASK, &previous, NULL) == 0);
    event.sigev_notify = 99;
    errno = 0; CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == -1 && errno == EINVAL);
    puts("kernel none/signal/thread-id: lifecycle, delivery, raw-delete errno");
}

/*
 * A cancellation request ends one notification. The timer keeps its thread,
 * so the request must not reach the next notification. On one CPU the woken
 * notification thread usually finishes its cleanup before pthread_cancel
 * returns, which exposes a runtime that marks the request again afterwards.
 */
static atomic_int canceled_calls, canceled_cleanups, canceled_returns;
static pthread_t canceled_worker;
static int canceled_pipe[2];
static void canceled_cleanup(void *unused) { (void)unused; atomic_fetch_add(&canceled_cleanups, 1); }
static void canceled_notify(union sigval value)
{
    (void)value;
    pthread_cleanup_push(canceled_cleanup, NULL);
    if (atomic_load(&canceled_calls) == 0) {
        canceled_worker = pthread_self();
        atomic_store(&canceled_calls, 1);
        char byte; read(canceled_pipe[0], &byte, 1); CHECK(0);
    }
    pthread_testcancel();
    atomic_fetch_add(&canceled_returns, 1);
    pthread_cleanup_pop(1);
}
static void *cancel_notification(void *unused)
{
    CHECK(pthread_cancel(canceled_worker) == 0);
    return unused;
}
static void canceled_notification_contract(void)
{
    cpu_set_t previous, one;
    CHECK(sched_getaffinity(0, sizeof previous, &previous) == 0);
    CPU_ZERO(&one); CPU_SET(sched_getcpu(), &one);
    CHECK(sched_setaffinity(0, sizeof one, &one) == 0);
    CHECK(pipe(canceled_pipe) == 0);
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = canceled_notify};
    struct itimerspec arm = {.it_value = {0, 100000}};
    for (int round = 0; round < 20; ++round) {
        atomic_store(&canceled_calls, 0); atomic_store(&canceled_cleanups, 0); atomic_store(&canceled_returns, 0);
        timer_t timer; pthread_t canceler;
        CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
        CHECK(timer_settime(timer, 0, &arm, NULL) == 0);
        wait_count(&canceled_calls, 1);
        CHECK(pthread_create(&canceler, NULL, cancel_notification, NULL) == 0);
        CHECK(pthread_join(canceler, NULL) == 0);
        wait_count(&canceled_cleanups, 1);
        CHECK(timer_settime(timer, 0, &arm, NULL) == 0);
        wait_count(&canceled_cleanups, 2);
        CHECK(atomic_load(&canceled_returns) == 1);
        CHECK(timer_delete(timer) == 0);
    }
    CHECK(close(canceled_pipe[0]) == 0 && close(canceled_pipe[1]) == 0);
    CHECK(sched_setaffinity(0, sizeof previous, &previous) == 0);
    puts("canceled notification: the next one on the same thread is not canceled");
}

/* A thread-directed timer must stay pending on its selected task while that
 * task blocks the signal. A second timer reuses that live task and accumulates
 * periodic overruns before the task accepts its notification. */
static atomic_int directed_phase, directed_tid, directed_overrun;
static void directed_wait_pending(void)
{
    for (int attempt = 0; attempt < 2000; ++attempt) {
        sigset_t pending;
        CHECK(sigpending(&pending) == 0);
        if (sigismember(&pending, SIGUSR2) == 1) return;
        struct timespec delay = {0, 1000000};
        CHECK(nanosleep(&delay, NULL) == 0);
    }
    CHECK(0);
}
static void *directed_timer_worker(void *unused)
{
    (void)unused;
    sigset_t set;
    CHECK(sigemptyset(&set) == 0 && sigaddset(&set, SIGUSR2) == 0);
    CHECK(pthread_sigmask(SIG_BLOCK, &set, NULL) == 0);
    atomic_store(&directed_tid, gettid());
    atomic_store(&directed_phase, 1);
    for (int pass = 0; pass < 2; ++pass) {
        wait_count(&directed_phase, pass ? 6 : 2);
        directed_wait_pending();
        atomic_store(&directed_phase, pass ? 7 : 3);
        wait_count(&directed_phase, pass ? 8 : 4);
        siginfo_t info;
        struct timespec limit = {2, 0};
        CHECK(sigtimedwait(&set, &info, &limit) == SIGUSR2);
        CHECK(info.si_code == SI_TIMER && info.si_value.sival_int == (pass ? 71 : 70));
        CHECK(info.si_overrun >= 0);
        if (pass) atomic_store(&directed_overrun, info.si_overrun);
        else {
            CHECK(info.si_overrun == 0);
            sigset_t pending;
            CHECK(sigpending(&pending) == 0 && sigismember(&pending, SIGUSR2) == 0);
        }
        atomic_store(&directed_phase, pass ? 9 : 5);
    }
    wait_count(&directed_phase, 10);
    siginfo_t info;
    struct timespec now = {0};
    while (sigtimedwait(&set, &info, &now) == SIGUSR2) {}
    return NULL;
}
static void directed_timer_delivery(void)
{
    pthread_t task;
    CHECK(pthread_create(&task, NULL, directed_timer_worker, NULL) == 0);
    wait_count(&directed_phase, 1);
    struct sigevent event = {.sigev_notify = SIGEV_THREAD_ID, .sigev_signo = SIGUSR2};
    event.sigev_notify_thread_id = atomic_load(&directed_tid);
    timer_t timer;
    event.sigev_value.sival_int = 70;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    struct itimerspec arm = {.it_value = {0, 1000000}};
    CHECK(timer_settime(timer, 0, &arm, NULL) == 0);
    atomic_store(&directed_phase, 2);
    wait_count(&directed_phase, 3);
    atomic_store(&directed_phase, 4);
    wait_count(&directed_phase, 5);
    CHECK(timer_delete(timer) == 0);
    errno = 0;
    CHECK(timer_gettime(timer, &arm) == -1 && errno == EINVAL);

    event.sigev_value.sival_int = 71;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    arm = (struct itimerspec){.it_value = {0, 1000000}, .it_interval = {0, 1000000}};
    CHECK(timer_settime(timer, 0, &arm, NULL) == 0);
    atomic_store(&directed_phase, 6);
    wait_count(&directed_phase, 7);
    struct timespec delay = {0, 30000000};
    CHECK(nanosleep(&delay, NULL) == 0);
    atomic_store(&directed_phase, 8);
    wait_count(&directed_phase, 9);
    CHECK(atomic_load(&directed_overrun) > 0);
    CHECK(timer_delete(timer) == 0);
    atomic_store(&directed_phase, 10);
    CHECK(pthread_join(task, NULL) == 0);
    puts("worker-directed timer: blocked pending overrun, one-shot delivery, live task reuse");
}
static void failure_reclamation(void)
{
    struct rlimit previous, bounded;
    CHECK(getrlimit(RLIMIT_AS, &previous) == 0);
    bounded = previous;
    bounded.rlim_cur = 64 * 1024 * 1024;
    CHECK(setrlimit(RLIMIT_AS, &bounded) == 0);
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = notify};
    for (int i = 0; i < 32768; ++i) {
        timer_t timer;
        errno = 0;
        CHECK(timer_create(0x3fffffff, &event, &timer) == -1 && errno == EINVAL);
        struct timespec delay = {0, 100000}; nanosleep(&delay, NULL);
    }
    CHECK(setrlimit(RLIMIT_AS, &previous) == 0);
    puts("creation failure reclaims detached workers under bounded address space");
}
static atomic_int creator_returned, creator_cleaned, creator_errno;
static timer_t creator_timer;
static void unused_notification(union sigval value) { (void)value; }
static void creator_cleanup(void *unused)
{
    (void)unused;
    atomic_store(&creator_errno, errno);
    atomic_store(&creator_cleaned, 1);
}
static void *cancelled_creator(void *argument)
{
    int mode = (int)(intptr_t)argument;
    struct sigevent event = {.sigev_notify = mode == 2 ? SIGEV_NONE : SIGEV_THREAD,
                            .sigev_notify_function = unused_notification};
    pthread_cleanup_push(creator_cleanup, NULL);
    if (mode == 1) CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL) == 0);
    errno = 79;
    CHECK(pthread_cancel(pthread_self()) == 0);
    if (mode == 3) {
        CHECK(timer_create(0x3fffffff, &event, &creator_timer) == -1 && errno == EINVAL);
        CHECK(creator_timer == (timer_t)(uintptr_t)0x1234);
    } else {
        CHECK(timer_create(CLOCK_MONOTONIC, &event, &creator_timer) == 0);
        struct itimerspec remaining;
        CHECK(timer_gettime(creator_timer, &remaining) == 0);
        CHECK(timer_delete(creator_timer) == 0);
    }
    atomic_store(&creator_returned, 1);
    if (mode == 1) CHECK(pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL) == 0);
    pthread_testcancel();
    pthread_cleanup_pop(1);
    return NULL;
}
static void creator_cancellation(void)
{
    for (int mode = 0; mode < 4; ++mode) {
        pid_t child = fork(); CHECK(child >= 0);
        if (!child) {
            creator_timer = (timer_t)(uintptr_t)0x1234;
            pthread_t caller;
            void *result = NULL;
            CHECK(pthread_create(&caller, NULL, cancelled_creator, (void *)(intptr_t)mode) == 0);
            CHECK(pthread_join(caller, &result) == 0);
            CHECK(result == PTHREAD_CANCELED && atomic_load(&creator_cleaned) == 1);
            CHECK(atomic_load(&creator_returned) == 1);
            if (mode == 3) CHECK(atomic_load(&creator_errno) == EINVAL);
            _Exit(0);
        }
        int status;
        CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    puts("timer creator: pending cancellation, disabled state, non-thread path");
}

/* Keep the first request in each thread free of diagnostic I/O or smaller
 * allocations. The later sizes distinguish a general thread refusal from a
 * size-class refusal after the original 4097-byte observation is retained. */
static int allocation_isolation_requests(const char *role, int ordinal)
{
    static const size_t sizes[] = {4097, 16, 4096, 8192};
    int failures = 0;
    int initial = initialized, tail = zeroed;
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; ++i) {
        errno = 0;
        void *block = malloc(sizes[i]);
        int result_errno = errno;
        fprintf(stderr, "timer allocator isolation: %s %d tls=%d/%d size=%zu allocated=%d errno=%d\n",
                role, ordinal, initial, tail, sizes[i], block != NULL, result_errno);
        if (block) free(block);
        else ++failures;
    }
    return failures;
}

static void *allocation_isolation_pthread(void *unused)
{
    (void)unused;
    return (void *)(intptr_t)allocation_isolation_requests("pthread", 0);
}

static atomic_int isolation_callbacks, isolation_completed;
static void allocation_isolation_notify(union sigval value)
{
    CHECK(value.sival_int == 91);
    int ordinal = atomic_fetch_add(&isolation_callbacks, 1);
    int failures = allocation_isolation_requests("timer", ordinal);
    if (failures) _Exit(1);
    initialized = 99;
    zeroed = 99;
    atomic_fetch_add(&isolation_completed, 1);
}

static int allocation_isolation(void)
{
    CHECK(allocation_isolation_requests("main", 0) == 0);
    pthread_t thread;
    void *result;
    CHECK(pthread_create(&thread, NULL, allocation_isolation_pthread, NULL) == 0);
    CHECK(pthread_join(thread, &result) == 0 && result == NULL);
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_value.sival_int = 91,
                             .sigev_notify_function = allocation_isolation_notify};
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setstacksize(&attr, 262144) == 0);
    event.sigev_notify_attributes = &attr;
    timer_t timer;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    struct itimerspec arm = {.it_value = {0, 1000000}}, old;
    for (int ordinal = 0; ordinal < 2; ++ordinal) {
        CHECK(timer_settime(timer, 0, &arm, &old) == 0);
        wait_count(&isolation_completed, ordinal + 1);
    }
    CHECK(timer_delete(timer) == 0);
    return 0;
}

static int failure_once(void)
{
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = notify};
    timer_t timer;
    /* Fresh process: no keys, previous timer, allocation or callback state. */
    CHECK(timer_create(0x3fffffff, &event, &timer) == -1 && errno == EINVAL);
    return 0;
}
int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "allocation-isolation")) return allocation_isolation();
    if (argc > 1 && !strcmp(argv[1], "failure-once")) return failure_once();
    dynamic_tls = argc > 1 && (!strcmp(argv[1], "dynamic") ||
                              !strcmp(argv[1], "ordinary-dynamic"));
    /* Reclamation paces 32768 detached-worker creations with sleeps, so its
     * duration follows host scheduling; its hang bound matches the runner's. */
    if (argc > 1 && !strcmp(argv[1], "failure")) { alarm(120); failure_reclamation(); return 0; }
    alarm(20);
    if (argc > 1 && !strcmp(argv[1], "creator-cancellation")) { creator_cancellation(); return 0; }
    if (argc > 2) plugin_path = argv[2];
    if (argc > 1 && (!strcmp(argv[1], "ordinary-lifecycle") ||
                    !strcmp(argv[1], "ordinary-dynamic"))) {
        kernel_timer(1);
        thread_timer();
        overlapping_timer_workers();
        thread_timer_contract();
        pending_delete_contract();
        canceled_notification_contract();
        puts("owned-posix-timers-ordinary-ok");
        return 0;
    }
    creator_cancellation();
    kernel_timer(0); directed_timer_delivery(); thread_timer(); overlapping_timer_workers(); thread_timer_contract(); pending_delete_contract();
    canceled_notification_contract();
    pid_t child = fork(); CHECK(child >= 0);
    if (!child) { kernel_timer(0); thread_timer(); _Exit(0); }
    int status; CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("fork child creates fresh timers");
    return 0;
}
