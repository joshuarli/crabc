/*
 * Installed fork/allocator composition against pinned musl 1.2.6.
 *
 * A multithreaded parent holds live small, medium, large and mmap-sized
 * allocations on its initial thread and on a worker while a third thread
 * churns malloc/free. `fork` is called from the initial thread, from the
 * worker, or after the worker has exited and been joined. The child must see
 * every inherited block intact, reallocate and free them, run the ordinary
 * allocation set, create a thread, fork again and exit normally. Registered
 * pthread_atfork handlers allocate in every phase; their order is recorded.
 * A repeated scenario forks 64 times while three threads allocate every
 * class and free each other's blocks. A single-threaded `_Fork` child runs
 * no handler and still allocates.
 *
 * The synccall-create scenario composes the allocator's per-thread attach
 * with musl's all-thread credential rendezvous: while threads churn and a
 * thread repeatedly sets its unchanged IDs (each call signals every thread),
 * two creators start short-lived C11 threads and explicitly scheduled
 * pthreads that allocate before exit, and the initial thread keeps probing a
 * thread handle. A new thread must be able to take part in a rendezvous at
 * every point where it can wait (here, behind a probe the rendezvous has
 * already caught), or the process stalls.
 *
 * Output is written with dprintf after each child has been reaped, so the
 * transcript is deterministic and identical for every conforming libc.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <malloc.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <threads.h>
#include <sys/wait.h>
#include <unistd.h>

pid_t _Fork(void);

#define CHECK(c) do { if (!(c)) { dprintf(2, "native allocator fork line %d errno %d\n", __LINE__, errno); _exit(1); } } while (0)

static const size_t sizes[] = { 48, 3000, 40000, 300000, 3u << 20 };
#define CLASSES (sizeof sizes / sizeof *sizes)

struct block { unsigned char *pointer; size_t size; unsigned char byte; };

static void fill(struct block *blocks, unsigned char byte) {
    for (size_t i = 0; i < CLASSES; i++) {
        blocks[i] = (struct block){ malloc(sizes[i]), sizes[i], byte };
        CHECK(blocks[i].pointer);
        memset(blocks[i].pointer, byte, sizes[i]);
    }
}

static int intact(const struct block *block) {
    for (size_t i = 0; i < block->size; i++)
        if (block->pointer[i] != block->byte) return 0;
    return 1;
}

/* Every other inherited block is moved through realloc before release. */
static void release(struct block *blocks) {
    for (size_t i = 0; i < CLASSES; i++) {
        CHECK(intact(&blocks[i]));
        if (i % 2 == 0) {
            unsigned char *moved = realloc(blocks[i].pointer, blocks[i].size + 17);
            CHECK(moved);
            for (size_t j = 0; j < blocks[i].size; j++) CHECK(moved[j] == blocks[i].byte);
            free(moved);
        } else {
            free(blocks[i].pointer);
        }
        blocks[i].pointer = 0;
    }
}

/* The ordinary allocation set expected of a child and of its handlers. */
static void allocation_set(void) {
    unsigned char *small = malloc(64);
    CHECK(small);
    memset(small, 0x5a, 64);
    unsigned char *zeroed = calloc(1000, 4);
    CHECK(zeroed);
    for (size_t i = 0; i < 4000; i++) CHECK(zeroed[i] == 0);
    void *aligned = aligned_alloc(4096, 8192);
    CHECK(aligned && ((size_t)aligned & 4095) == 0);
    void *memaligned = 0;
    CHECK(posix_memalign(&memaligned, 256, 100) == 0 && ((size_t)memaligned & 255) == 0);
    unsigned char *grown = realloc(small, 90000);
    CHECK(grown);
    for (size_t i = 0; i < 64; i++) CHECK(grown[i] == 0x5a);
    CHECK(malloc_usable_size(grown) >= 90000);
    free(grown);
    free(zeroed);
    free(aligned);
    free(memaligned);
}

static void churn_once(void) {
    void *block = malloc(64);
    CHECK(block);
    free(block);
}

/* Handler transcript: prepare/parent/child identity in call order. */
static char events[64];
static int event_count;
static void record(char event) {
    CHECK(event_count < (int)sizeof events - 1);
    events[event_count++] = event;
    churn_once();
}
static void *child_handler_block;
static void prepare_a(void) { record('A'); }
static void prepare_b(void) { record('B'); }
static void prepare_c(void) { record('C'); }
static void parent_a(void) { record('a'); }
static void parent_b(void) { record('b'); }
static void parent_c(void) { record('c'); }
static void child_a(void) { record('1'); }
static void child_b(void) { record('2'); }
static void child_c(void) {
    record('3');
    /* A child handler may run the whole set and keep a block for main. */
    allocation_set();
    child_handler_block = malloc(333);
    CHECK(child_handler_block);
}

static void print_events(const char *who) {
    events[event_count] = 0;
    dprintf(1, "%s handlers %s\n", who, events);
    event_count = 0;
}

static void wait_success(pid_t child) {
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        dprintf(2, "child status %#x\n", status);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void *round_trip_worker(void *unused) {
    (void)unused;
    allocation_set();
    return 0;
}

static struct block initial_blocks[CLASSES];
static struct block worker_blocks[CLASSES];

static void check_retained_blocks(void) {
    for (size_t i = 0; i < CLASSES; i++) {
        CHECK(intact(&initial_blocks[i]));
        CHECK(intact(&worker_blocks[i]));
    }
}

static void prepare_retained(void) { check_retained_blocks(); record('D'); }
static void parent_retained(void) { check_retained_blocks(); record('d'); }
static void child_retained(void) { check_retained_blocks(); record('4'); }

static void *register_retained_worker(void *unused) {
    (void)unused;
    fill(worker_blocks, 0x63);
    CHECK(pthread_atfork(prepare_retained, 0, 0) == 0);
    /* Null callbacks still have process-lifetime registration records. Keep
     * enough to cross either fixed-table capacity while traversing every
     * reverse link between the three independently optional callback slots. */
    for (int i = 0; i < 70; i++) CHECK(pthread_atfork(0, 0, 0) == 0);
    CHECK(pthread_atfork(0, parent_retained, 0) == 0);
    CHECK(pthread_atfork(0, 0, child_retained) == 0);
    return 0;
}

static void registration_retained_scenario(void) {
    pthread_t worker;
    CHECK(pthread_create(&worker, 0, register_retained_worker, 0) == 0);
    CHECK(pthread_join(worker, 0) == 0);
    /* The constructing worker is gone, but both its registration records and
     * caller-retained allocations remain live in each prepared child image.
     * Each completion must restore the list cursor for the next fork. */
    for (int generation = 0; generation < 2; generation++) {
        event_count = 0;
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            CHECK(event_count == 8 && !memcmp(events, "DCBA1234", 8));
            print_events("registration-retained child");
            CHECK(child_handler_block);
            free(child_handler_block);
            release(initial_blocks);
            release(worker_blocks);
            allocation_set();
            _exit(0);
        }
        wait_success(child);
        CHECK(event_count == 8 && !memcmp(events, "DCBAabcd", 8));
        print_events("registration-retained parent");
        /* Reallocating and freeing a child's copy must not consume the
         * parent's original ownership or change its retained bytes. */
        check_retained_blocks();
        allocation_set();
    }
    release(worker_blocks);
}

/* Churner ring: each slot holds zero or one live block whose first 16
 * bytes are 0x77; the smallest churned request is 48 bytes. */
#define RING 8
static unsigned char *ring[RING];
static int stop_churn;

static void *churner(void *unused) {
    (void)unused;
    for (unsigned round = 0; !__atomic_load_n(&stop_churn, __ATOMIC_ACQUIRE); round++) {
        unsigned char *old = __atomic_exchange_n(&ring[round % RING], 0, __ATOMIC_ACQ_REL);
        free(old);
        unsigned char *block = malloc(sizes[round % 3] + round % 64);
        CHECK(block);
        memset(block, 0x77, 16);
        __atomic_store_n(&ring[round % RING], block, __ATOMIC_RELEASE);
    }
    for (int i = 0; i < RING; i++) free(__atomic_exchange_n(&ring[i], 0, __ATOMIC_ACQ_REL));
    return 0;
}

static void release_ring(void) {
    for (int i = 0; i < RING; i++) {
        unsigned char *block = __atomic_exchange_n(&ring[i], 0, __ATOMIC_ACQ_REL);
        if (!block) continue;
        for (int j = 0; j < 16; j++) CHECK(block[j] == 0x77);
        free(block);
    }
}

/* Everything a repaired child must support; exits the child normally. */
static void child_body(const char *scenario, int with_worker_blocks) {
    print_events("child");
    CHECK(child_handler_block);
    free(child_handler_block);
    child_handler_block = 0;
    release(initial_blocks);
    if (with_worker_blocks) release(worker_blocks);
    release_ring();
    allocation_set();
    pthread_t thread;
    CHECK(pthread_create(&thread, 0, round_trip_worker, 0) == 0);
    CHECK(pthread_join(thread, 0) == 0);
    pid_t grandchild = fork();
    CHECK(grandchild >= 0);
    if (grandchild == 0) {
        print_events("grandchild");
        free(child_handler_block);
        allocation_set();
        exit(0);
    }
    wait_success(grandchild);
    print_events("child-after-grandchild");
    dprintf(1, "%s child ok\n", scenario);
    exit(0);
}

static void fork_and_check(const char *scenario, int with_worker_blocks) {
    event_count = 0;
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) child_body(scenario, with_worker_blocks);
    wait_success(child);
    print_events("parent");
}

static int worker_ready, worker_release;

static void *live_worker(void *argument) {
    int origin = *(const int *)argument;
    fill(worker_blocks, 0x63);
    __atomic_store_n(&worker_ready, 1, __ATOMIC_RELEASE);
    if (origin) {
        fork_and_check("worker", 1);
    } else {
        while (!__atomic_load_n(&worker_release, __ATOMIC_ACQUIRE)) sched_yield();
    }
    release(worker_blocks);
    return 0;
}

static void live_scenario(int worker_origin) {
    pthread_t churn, worker;
    CHECK(pthread_create(&churn, 0, churner, 0) == 0);
    CHECK(pthread_create(&worker, 0, live_worker, &worker_origin) == 0);
    while (!__atomic_load_n(&worker_ready, __ATOMIC_ACQUIRE)) sched_yield();
    if (!worker_origin) {
        fork_and_check("initial", 1);
        __atomic_store_n(&worker_release, 1, __ATOMIC_RELEASE);
    }
    CHECK(pthread_join(worker, 0) == 0);
    __atomic_store_n(&stop_churn, 1, __ATOMIC_RELEASE);
    CHECK(pthread_join(churn, 0) == 0);
}

/* Repeated prepared copies while three threads allocate every class and
 * free each other's blocks through one shared ring. Each child inherits
 * whatever was live, frees it, allocates and exits normally. */
#define SHARED_RING 24
#define REPEATS 64
static unsigned char *shared_ring[SHARED_RING];

static void *shared_churner(void *argument) {
    unsigned seed = (unsigned)(size_t)argument;
    for (unsigned round = 0; !__atomic_load_n(&stop_churn, __ATOMIC_ACQUIRE); round++) {
        seed = seed * 1103515245u + 12345u;
        unsigned slot = (seed >> 8) % SHARED_RING;
        free(__atomic_exchange_n(&shared_ring[slot], 0, __ATOMIC_ACQ_REL));
        unsigned char *block = malloc(sizes[(seed >> 20) % CLASSES]);
        CHECK(block);
        memset(block, 0x77, 16);
        free(__atomic_exchange_n(&shared_ring[slot], block, __ATOMIC_ACQ_REL));
    }
    return 0;
}

static void repeat_scenario(void) {
    pthread_t churners[3];
    for (size_t i = 0; i < 3; i++)
        CHECK(pthread_create(&churners[i], 0, shared_churner, (void *)(i + 1)) == 0);
    for (int repeat = 0; repeat < REPEATS; repeat++) {
        event_count = 0;
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            for (int i = 0; i < SHARED_RING; i++) {
                unsigned char *block = shared_ring[i];
                if (!block) continue;
                for (int j = 0; j < 16; j++) CHECK(block[j] == 0x77);
                free(block);
            }
            free(child_handler_block);
            allocation_set();
            exit(0);
        }
        wait_success(child);
    }
    __atomic_store_n(&stop_churn, 1, __ATOMIC_RELEASE);
    for (size_t i = 0; i < 3; i++) CHECK(pthread_join(churners[i], 0) == 0);
    for (int i = 0; i < SHARED_RING; i++) free(shared_ring[i]);
    dprintf(1, "repeat children %d\n", REPEATS);
}

#ifndef CREATIONS
#define CREATIONS 300
#endif
static int stop_credentials;
static int creators_done;

static int c11_allocating_thread(void *argument) {
    size_t size = sizes[(size_t)argument % 3] + (size_t)argument % 64;
    unsigned char *block = malloc(size);
    CHECK(block);
    memset(block, 0x5a, size);
    free(block);
    return 7;
}

static void *explicit_allocating_thread(void *argument) {
    return c11_allocating_thread(argument) == 7 ? argument : 0;
}

static void *c11_creator(void *unused) {
    (void)unused;
    for (size_t i = 0; i < CREATIONS; i++) {
        thrd_t thread;
        int result = 0;
        CHECK(thrd_create(&thread, c11_allocating_thread, (void *)i) == thrd_success);
        CHECK(thrd_join(thread, &result) == thrd_success && result == 7);
    }
    __atomic_fetch_add(&creators_done, 1, __ATOMIC_ACQ_REL);
    return 0;
}

static void *explicit_creator(void *unused) {
    (void)unused;
    pthread_attr_t attributes;
    struct sched_param parameter = { .sched_priority = 0 };
    CHECK(pthread_attr_init(&attributes) == 0);
    CHECK(pthread_attr_setinheritsched(&attributes, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attributes, SCHED_OTHER) == 0);
    CHECK(pthread_attr_setschedparam(&attributes, &parameter) == 0);
    for (size_t i = 1; i <= CREATIONS; i++) {
        pthread_t thread;
        void *result = 0;
        CHECK(pthread_create(&thread, &attributes, explicit_allocating_thread, (void *)i) == 0);
        CHECK(pthread_join(thread, &result) == 0 && result == (void *)i);
    }
    CHECK(pthread_attr_destroy(&attributes) == 0);
    __atomic_fetch_add(&creators_done, 1, __ATOMIC_ACQ_REL);
    return 0;
}

static void *credential_rendezvous(void *counter) {
    uid_t user = getuid();
    gid_t group = getgid();
    unsigned long calls = 0;
    while (!__atomic_load_n(&stop_credentials, __ATOMIC_ACQUIRE)) {
        CHECK(setgid(group) == 0);
        CHECK(setuid(user) == 0);
        calls++;
        /* Let queued creators run between complete all-thread rendezvous. */
        CHECK(sched_yield() == 0);
    }
    *(unsigned long *)counter = calls;
    return 0;
}

static void synccall_create_scenario(void) {
    pthread_t churn, credentials, c11, explicit;
    unsigned long calls = 0;
    CHECK(pthread_create(&churn, 0, churner, 0) == 0);
    CHECK(pthread_create(&credentials, 0, credential_rendezvous, &calls) == 0);
    CHECK(pthread_create(&c11, 0, c11_creator, 0) == 0);
    CHECK(pthread_create(&explicit, 0, explicit_creator, 0) == 0);
    while (__atomic_load_n(&creators_done, __ATOMIC_ACQUIRE) < 2)
        CHECK(pthread_kill(churn, 0) == 0);
    CHECK(pthread_join(c11, 0) == 0);
    CHECK(pthread_join(explicit, 0) == 0);
    __atomic_store_n(&stop_credentials, 1, __ATOMIC_RELEASE);
    CHECK(pthread_join(credentials, 0) == 0);
    CHECK(calls > 0);
    __atomic_store_n(&stop_churn, 1, __ATOMIC_RELEASE);
    CHECK(pthread_join(churn, 0) == 0);
    dprintf(1, "synccall-create threads %d\n", 2 * CREATIONS);
}

static void *exiting_worker(void *unused) {
    (void)unused;
    fill(worker_blocks, 0x63);
    return 0;
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    fill(initial_blocks, 0x35);
    CHECK(pthread_atfork(prepare_a, parent_a, child_a) == 0);
    CHECK(pthread_atfork(prepare_b, parent_b, child_b) == 0);
    CHECK(pthread_atfork(prepare_c, parent_c, child_c) == 0);
    if (!strcmp(argv[1], "registration-retained")) {
        registration_retained_scenario();
    } else if (!strcmp(argv[1], "initial")) {
        live_scenario(0);
    } else if (!strcmp(argv[1], "worker")) {
        live_scenario(1);
    } else if (!strcmp(argv[1], "joined")) {
        pthread_t worker;
        CHECK(pthread_create(&worker, 0, exiting_worker, 0) == 0);
        CHECK(pthread_join(worker, 0) == 0);
        fork_and_check("joined", 1);
        release(worker_blocks);
    } else if (!strcmp(argv[1], "synccall-create")) {
        synccall_create_scenario();
    } else if (!strcmp(argv[1], "repeat")) {
        repeat_scenario();
    } else if (!strcmp(argv[1], "underscore")) {
        /* Unprepared single-owner image: no handler runs on either side. */
        event_count = 0;
        pid_t child = _Fork();
        CHECK(child >= 0);
        if (child == 0) {
            print_events("child");
            release(initial_blocks);
            allocation_set();
            _exit(0);
        }
        wait_success(child);
        print_events("parent");
    } else {
        CHECK(0);
    }
    release(initial_blocks);
    allocation_set();
    dprintf(1, "%s parent ok\n", argv[1]);
    return 0;
}
