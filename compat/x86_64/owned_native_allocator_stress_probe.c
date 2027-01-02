/* Deterministic multithreaded allocator stress, compared against pinned musl.
 * Usage: stress THREADS SCALE ITER. Blocks may outlive their allocating
 * thread; workers and the initial thread check and free transferred blocks.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "stress: check failed at %d: %s\n", __LINE__, #x); abort(); } } while (0)
#define SLOTS 2048
#define MAX_THREADS 64

struct block { size_t size; uint64_t tag; unsigned char data[]; };
struct worker { pthread_t thread; unsigned index, scale, iterations; };
static _Atomic(struct block *) transfer[SLOTS];

static uint64_t next(uint64_t *state) {
    uint64_t value = (*state += UINT64_C(0x9e3779b97f4a7c15));
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}
static unsigned char byte(uint64_t tag, size_t offset) {
    return (unsigned char)(tag ^ (tag >> 21) ^ offset ^ (offset >> 9));
}
static void fill(struct block *block, size_t from) {
    for (size_t i = from; i < block->size; i++) block->data[i] = byte(block->tag, i);
}
static void check(struct block *block) {
    CHECK(block != NULL);
    for (size_t i = 0; i < block->size; i++) CHECK(block->data[i] == byte(block->tag, i));
}
static void release(struct block *block) { if (block) { check(block); free(block); } }

static void *worker_main(void *argument) {
    struct worker *worker = argument;
    uint64_t state = UINT64_C(0x19ac3708bba740d5) ^ worker->index;
    unsigned count = 64 + 2 * worker->scale;
    for (unsigned iteration = 0; iteration < worker->iterations; iteration++) {
        for (unsigned i = 0; i < count; i++) {
            uint64_t value = next(&state);
            size_t size = 1 + (value % 8192);
            if (worker->scale > 100 && (value & 127) == 0) size = 1024 * 1024 + (value % 4096);
            struct block *block;
            if ((value & 3) == 0) {
                block = calloc(1, sizeof *block + size);
                CHECK(block != NULL);
                for (size_t j = 0; j < size; j++) CHECK(block->data[j] == 0);
            } else {
                block = malloc(sizeof *block + size);
                CHECK(block != NULL);
            }
            block->size = size;
            block->tag = next(&state);
            fill(block, 0);
            if ((value & 7) == 0) {
                check(block);
                size_t old_size = size;
                size += 1 + next(&state) % 4096;
                block = realloc(block, sizeof *block + size);
                CHECK(block != NULL);
                block->size = old_size;
                check(block);
                block->size = size;
                fill(block, old_size);
            }
            if (value & 1) {
                size_t slot = next(&state) % SLOTS;
                release(atomic_exchange(&transfer[slot], block));
            } else {
                release(block);
            }
        }
    }
    return NULL;
}
int main(int argc, char **argv) {
    CHECK(argc == 4);
    unsigned threads = (unsigned)strtoul(argv[1], NULL, 10);
    unsigned scale = (unsigned)strtoul(argv[2], NULL, 10);
    unsigned iterations = (unsigned)strtoul(argv[3], NULL, 10);
    CHECK(threads > 0 && threads <= MAX_THREADS && scale > 0 && scale <= 1000 && iterations > 0);
    struct worker workers[MAX_THREADS];
    for (unsigned i = 0; i < threads; i++) {
        workers[i] = (struct worker){ .index = i, .scale = scale, .iterations = iterations };
        CHECK(pthread_create(&workers[i].thread, NULL, worker_main, &workers[i]) == 0);
    }
    for (unsigned i = 0; i < threads; i++) CHECK(pthread_join(workers[i].thread, NULL) == 0);
    for (size_t i = 0; i < SLOTS; i++) release(atomic_exchange(&transfer[i], NULL));
    printf("stress threads=%u scale=%u iter=%u ok\n", threads, scale, iterations);
    return 0;
}
