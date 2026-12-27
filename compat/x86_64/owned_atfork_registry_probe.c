#define _GNU_SOURCE
#include <errno.h>
#include <libintl.h>
#include <locale.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { dprintf(2, "atfork registry line %d errno %d\n", __LINE__, errno); _exit(1); } } while (0)
#define CALLBACK_COUNT 70
#define RESOURCE_REGISTRATIONS 4096

/* Distinct functions make order observable across the former 32-slot limit. */
#define CALLBACK_IDS(X) \
    X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) X(8) X(9) \
    X(10) X(11) X(12) X(13) X(14) X(15) X(16) X(17) X(18) X(19) \
    X(20) X(21) X(22) X(23) X(24) X(25) X(26) X(27) X(28) X(29) \
    X(30) X(31) X(32) X(33) X(34) X(35) X(36) X(37) X(38) X(39) \
    X(40) X(41) X(42) X(43) X(44) X(45) X(46) X(47) X(48) X(49) \
    X(50) X(51) X(52) X(53) X(54) X(55) X(56) X(57) X(58) X(59) \
    X(60) X(61) X(62) X(63) X(64) X(65) X(66) X(67) X(68) X(69)

static int registered, next_prepare, next_post, parents, children;
/* Each block of 70 is a different permutation, so distant link swaps remain visible. */
static int callback_id(int index) { return (index * 37 + index / CALLBACK_COUNT) % CALLBACK_COUNT; }
static void prepare_record(int id) { CHECK(callback_id(next_prepare--) == id); }
static void parent_record(int id) { CHECK(callback_id(next_post++) == id); parents++; }
static void child_record(int id) { CHECK(callback_id(next_post++) == id); children++; }
#define DEFINE_CALLBACKS(id) \
    static void prepare_##id(void) { prepare_record(id); } \
    static void parent_##id(void) { parent_record(id); } \
    static void child_##id(void) { child_record(id); }
CALLBACK_IDS(DEFINE_CALLBACKS)
struct callbacks { void (*prepare)(void), (*parent)(void), (*child)(void); };
#define CALLBACK_ENTRY(id) {prepare_##id, parent_##id, child_##id},
static const struct callbacks callbacks[] = { CALLBACK_IDS(CALLBACK_ENTRY) };
_Static_assert(sizeof callbacks / sizeof *callbacks == CALLBACK_COUNT, "callback table size");

static void register_next(void) {
    CHECK(registered < RESOURCE_REGISTRATIONS + 16);
    const struct callbacks *entry = &callbacks[callback_id(registered)];
    int result = pthread_atfork(entry->prepare, entry->parent, entry->child);
    if (result) dprintf(2, "registration %d returned %d\n", registered, result);
    CHECK(result == 0);
    registered++;
}
static void reset_round(void) {
    next_prepare = registered - 1;
    next_post = parents = children = 0;
}
static void check_completion(int child) {
    CHECK(next_prepare == -1 && next_post == registered);
    CHECK(parents == (child ? 0 : registered));
    CHECK(children == (child ? registered : 0));
}
static void wait_child(pid_t child) {
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
static void ordinary_round(void) {
    reset_round();
    pid_t child = fork();
    CHECK(child >= 0);
    check_completion(child == 0);
    if (child == 0) _exit(0);
    wait_child(child);
}
static void *register_from_worker(void *unused) {
    (void)unused;
    register_next();
    return 0;
}
/* Each generation inherits the full registry, then extends only its copy. */
static void inherited_rounds(int generations) {
    reset_round();
    pid_t child = fork();
    CHECK(child >= 0);
    check_completion(child == 0);
    if (child == 0) {
        register_next();
        if (generations > 1) inherited_rounds(generations - 1);
        ordinary_round();
        _exit(0);
    }
    wait_child(child);
    ordinary_round();
}
static void deny_fork(void) {
    /* Linux 5.10 sock_filter/sock_fprog layouts, scoped to this process. */
    struct instruction { unsigned short code; unsigned char yes, no; unsigned value; };
    struct program { unsigned short count; struct instruction *instructions; };
    struct instruction instructions[] = {
        {0x20, 0, 0, 0},
#ifdef SYS_fork
        {0x15, 0, 1, SYS_fork},
#else
        {0x15, 0, 1, SYS_clone},
#endif
        {0x06, 0, 0, 0x00050000 | EAGAIN},
        {0x06, 0, 0, 0x7fff0000},
    };
    struct program program = {sizeof instructions / sizeof *instructions, instructions};
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    CHECK(syscall(SYS_seccomp, 1, 0, &program) == 0);
}
static void failed_round(void) {
    reset_round();
    errno = 0;
    CHECK(fork() == -1 && errno == EAGAIN);
    check_completion(0);
}
/*
 * Ordinary-exit hooks: atexit and __cxa_atexit handlers run newest first,
 * including one registered by a running handler; a fork child inherits the
 * registry and runs it at its own exit; exit from a worker runs every handler
 * once while main is blocked in join. The worker's stdout line precedes the
 * handlers because musl's first stdout write is still line buffered.
 */
int __cxa_atexit(void (*)(void *), void *, void *);
static char exit_tag = 'p';
static void say(int n) {
    char text[3] = {exit_tag, (char)('0' + n), ' '};
    CHECK(write(1, text, sizeof text) == (ssize_t)sizeof text);
}
static void exit_1(void) { say(1); }
static void exit_3(void) { say(3); }
static void exit_4(void) { say(4); }
static void exit_late(void) { say(9); }
static void exit_registering(void) { say(5); CHECK(atexit(exit_late) == 0); }
static void exit_argument(void *argument) { say((int)(intptr_t)argument); }
static void *exiting_worker(void *unused) {
    (void)unused;
    CHECK(printf("buffered until exit\n") > 0);
    exit(0);
}
static int exit_hooks(void) {
    CHECK(atexit(exit_1) == 0);
    CHECK(__cxa_atexit(exit_argument, (void *)2, 0) == 0);
    CHECK(atexit(exit_3) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        exit_tag = 'c';
        CHECK(atexit(exit_4) == 0);
        exit(0);
    }
    wait_child(child);
    CHECK(write(1, "| ", 2) == 2);
    CHECK(atexit(exit_registering) == 0);
    CHECK(__cxa_atexit(exit_argument, (void *)6, 0) == 0);
    pthread_t worker;
    CHECK(pthread_create(&worker, 0, exiting_worker, 0) == 0);
    pthread_join(worker, 0);
    CHECK(0);
    return 1;
}
/*
 * A child may allocate although the parent's other threads were allocating
 * when it was copied. Each round is a new process whose threads make its first
 * allocations, because that is when they take the allocator's own locks; the
 * round then forks at once and a few times more. A child that inherited such a
 * lock held never returns from malloc, and its alarm ends it.
 */
#define ALLOCATING_ROUNDS 40
#define ALLOCATING_THREADS 4
static pthread_barrier_t allocating_start;
static int allocating_stop;
static void allocate_some(unsigned seed, int count) {
    void *live[32] = {0};
    for (int i = 0; i < count; i++) {
        seed = seed * 1103515245u + 12345u;
        void **slot = &live[seed >> 16 & 31];
        free(*slot);
        size_t size = seed >> 8 & (i & 1 ? 511 : 65535);
        *slot = malloc(size + 1);
        CHECK(*slot != 0);
        memset(*slot, 0x5a, size + 1);
    }
    for (int i = 0; i < 32; i++) free(live[i]);
}
static void *allocating_worker(void *argument) {
    unsigned seed = (unsigned)(uintptr_t)argument;
    pthread_barrier_wait(&allocating_start);
    while (!__atomic_load_n(&allocating_stop, __ATOMIC_RELAXED)) allocate_some(seed++, 64);
    return 0;
}
static void *allocate_once(void *argument) {
    allocate_some(7, 64);
    return argument;
}
static void allocating_round(void) {
    pthread_t workers[ALLOCATING_THREADS];
    CHECK(pthread_barrier_init(&allocating_start, 0, ALLOCATING_THREADS + 1) == 0);
    for (int i = 0; i < ALLOCATING_THREADS; i++)
        CHECK(pthread_create(&workers[i], 0, allocating_worker, (void *)(uintptr_t)(i + 1)) == 0);
    pthread_barrier_wait(&allocating_start);
    for (int i = 0; i < 4; i++) {
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            pthread_t worker;
            alarm(10);
            allocate_some(99, 256);
            CHECK(pthread_create(&worker, 0, allocate_once, 0) == 0);
            CHECK(pthread_join(worker, 0) == 0);
            pid_t grandchild = fork();
            CHECK(grandchild >= 0);
            if (grandchild == 0) {
                alarm(10);
                allocate_some(3, 64);
                exit(0);
            }
            wait_child(grandchild);
            exit(0);
        }
        wait_child(child);
    }
    __atomic_store_n(&allocating_stop, 1, __ATOMIC_RELAXED);
    for (int i = 0; i < ALLOCATING_THREADS; i++) CHECK(pthread_join(workers[i], 0) == 0);
}
static int allocating_threads(void) {
    for (int i = 0; i < ALLOCATING_ROUNDS; i++) {
        pid_t round = fork();
        CHECK(round >= 0);
        if (round == 0) {
            allocating_round();
            _exit(0);
        }
        wait_child(round);
    }
    puts("allocating-threads-ok");
    return 0;
}
/*
 * The same for the locks of the locale and of the gettext domains: a child
 * that inherited one held never returns from its first call. Each kind has
 * rounds of its own, so its threads hold only the lock that is asked for.
 */
#define LOCALE_ROUNDS 200
static int locale_stop;
static void use_locale(void) { CHECK(setlocale(LC_ALL, "C.UTF-8") != 0); }
static void use_domain(void) { CHECK(bindtextdomain("probe", "/probe") != 0); }
static void *locale_worker(void *argument) {
    void (*use)(void) = *(void (**)(void))argument;
    while (!__atomic_load_n(&locale_stop, __ATOMIC_RELAXED)) use();
    return 0;
}
static int locale_threads(void) {
    static void (*uses[])(void) = {use_locale, use_domain};
    for (int kind = 0; kind < 2; kind++) {
        pthread_t workers[ALLOCATING_THREADS];
        locale_stop = 0;
        for (int i = 0; i < ALLOCATING_THREADS; i++)
            CHECK(pthread_create(&workers[i], 0, locale_worker, &uses[kind]) == 0);
        for (int i = 0; i < LOCALE_ROUNDS; i++) {
            pid_t child = fork();
            CHECK(child >= 0);
            if (child == 0) {
                alarm(5);
                uses[kind]();
                _exit(0);
            }
            wait_child(child);
        }
        __atomic_store_n(&locale_stop, 1, __ATOMIC_RELAXED);
        for (int i = 0; i < ALLOCATING_THREADS; i++) CHECK(pthread_join(workers[i], 0) == 0);
    }
    CHECK(!strcmp(setlocale(LC_CTYPE, 0), "C.UTF-8"));
    CHECK(!strcmp(bindtextdomain("probe", 0), "/probe"));
    puts("locale-threads-ok");
    return 0;
}
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "locale-threads")) return locale_threads();
    if (argc == 2 && !strcmp(argv[1], "exit-hooks")) return exit_hooks();
    if (argc == 2 && !strcmp(argv[1], "allocating-threads")) return allocating_threads();
    ordinary_round(); /* Empty-registry prepare/completion must stay paired. */
    /* This is deliberately the application's first allocation client. */
    for (int i = 0; i < 67; i++) register_next();
    CHECK(pthread_atfork(0, 0, 0) == 0);
    reset_round();
    pid_t child = fork();
    CHECK(child >= 0);
    check_completion(child == 0);
    if (child == 0) {
        /* The copied registry must return to its newest-first orientation
         * and release its copied lock before subsequent child registration. */
        register_next();
        ordinary_round();
        _exit(0);
    }
    wait_child(child);
    pthread_t worker;
    CHECK(pthread_create(&worker, 0, register_from_worker, 0) == 0);
    CHECK(pthread_join(worker, 0) == 0);
    register_next();
    ordinary_round();
    ordinary_round();
    while (registered < RESOURCE_REGISTRATIONS) register_next();
    inherited_rounds(3);
    CHECK(registered == RESOURCE_REGISTRATIONS);
    deny_fork();
    failed_round();
    register_next();
    failed_round();
    puts("owned-atfork-registry-ok");
    return 0;
}
