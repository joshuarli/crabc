/* What realloc does with one large block that grows and shrinks.
 *
 * usage: realloc_growth RESERVES
 *
 * RESERVES is 1 for Crabc, whose realloc reserves room when it grows a block
 * of 1 MiB or more, and 0 for musl, which moves the pages instead and always
 * gives the exact size.  Every other fact holds for both.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <malloc.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define KIB ((size_t)1 << 10)
#define MIB ((size_t)1 << 20)
#define CHECK(condition) \
    ((condition) ? (void)0 : (printf("line %d: %s\n", __LINE__, #condition), exit(1)))

static size_t page;

/* One word a page tells which page of which block it is. */
static void fill(char *block, size_t from, size_t to, uintptr_t tag) {
    for (size_t at = (from + page - 1) / page * page; at + sizeof tag <= to; at += page)
        *(volatile uintptr_t *)(block + at) = tag + at;
}

static int holds(const char *block, size_t size, uintptr_t tag) {
    for (size_t at = 0; at + sizeof tag <= size; at += page)
        if (*(const volatile uintptr_t *)(block + at) != tag + at) return 0;
    return 1;
}

static size_t status_kib(const char *name) {
    char line[256];
    size_t value = 0;
    FILE *file = fopen("/proc/self/status", "r");
    CHECK(file);
    while (fgets(line, sizeof line, file))
        if (!strncmp(line, name, strlen(name))) value = strtoul(line + strlen(name), NULL, 10);
    fclose(file);
    CHECK(value);
    return value;
}

/* A block that no growth made keeps its size, up to the allocator's rounding. */
static void exact_sizes(void) {
    size_t size = 3 * MIB + 5, most = size + size / 8;
    void *blocks[5] = {malloc(size), calloc(size, 1), aligned_alloc(64, size), realloc(NULL, size)};
    char *small = malloc(MIB / 2);
    CHECK(!posix_memalign(&blocks[4], 4096, size));
    for (int i = 0; i < 5; i++) {
        CHECK(blocks[i] && malloc_usable_size(blocks[i]) >= size);
        CHECK(malloc_usable_size(blocks[i]) <= most);
        free(blocks[i]);
    }
    /* Neither does a growing block that was smaller than 1 MiB. */
    fill(small, 0, MIB / 2, 7);
    CHECK((small = realloc(small, size)));
    CHECK(malloc_usable_size(small) <= most && holds(small, MIB / 2, 7));
    free(small);
}

/* The reserve is there, holds no memory, and saves the copies. */
static void reserve(int reserves) {
    size_t size = 32 * MIB, moves = 0;
    char *block = malloc(size), *grown;
    CHECK(block);
    /* Past what the allocator rounded the first size up to. */
    size = malloc_usable_size(block);
    fill(block, 0, size, 11);
    CHECK((block = realloc(block, size + 64 * KIB)));
    CHECK(holds(block, size, 11));
    size += 64 * KIB;
    size_t usable = malloc_usable_size(block);
    CHECK(reserves ? usable >= size + size / 4 && usable <= size + size / 2 : usable < size + size / 8);
    char *start = block + (size + page - 1) / page * page, *end = block + usable / page * page;
    size_t pages = (size_t)(end - start) / page, resident = 0;
    if (reserves) {
        unsigned char *map = calloc(pages, 1);
        CHECK(map && !mincore(start, pages * page, map));
        for (size_t i = 0; i < pages; i++) resident += map[i] & 1;
        free(map);
        CHECK(resident == 0);
    }
    fill(block, size - 64 * KIB, size, 11);
    for (; size < 128 * MIB; size += 64 * KIB, block = grown) {
        CHECK((grown = realloc(block, size + 64 * KIB)));
        moves += grown != block;
        fill(grown, size, size + 64 * KIB, 11);
    }
    CHECK(holds(block, size, 11));
    /* 32 MiB takes seven steps of a quarter to pass 128. */
    CHECK(!reserves || moves <= 7);
    free(block);
}

/* A block that shrinks far gives its memory back, however often it has grown. */
static void shrink(void) {
    size_t size = 4 * MIB, early = 0;
    char *block = malloc(size);
    CHECK(block);
    fill(block, 0, size, 13);
    for (int round = 1; round <= 40; round++) {
        for (; size < 64 * MIB; size += 4 * MIB) {
            CHECK((block = realloc(block, size + 4 * MIB)));
            fill(block, size, size + 4 * MIB, 13);
        }
        CHECK(holds(block, size, 13));
        size = 4 * MIB;
        CHECK((block = realloc(block, size)));
        CHECK(holds(block, size, 13) && malloc_usable_size(block) <= size + size / 8);
        if (round == 10) early = status_kib("VmHWM:");
    }
    size_t peak = status_kib("VmHWM:");
    printf("shrink: peak %zu MiB after 10 rounds, %zu after 40\n", early >> 10, peak >> 10);
    CHECK(peak <= early + early / 4);
    free(block);
}

/* One move under an address limit: 0 when realloc fails, 1 when it gives the
 * size asked for, 2 when it reserves room. A failure leaves the block whole. */
static int one_move(size_t larger) {
    size_t size = 64 * MIB;
    char *block = malloc(size), *grown;
    if (!block) return 0;
    fill(block, 0, size, 17);
    errno = 0;
    grown = realloc(block, larger);
    CHECK(errno == (grown ? 0 : ENOMEM));
    CHECK(holds(grown ? grown : block, size, 17));
    if (grown) {
        fill(grown, size, larger, 17);
        CHECK(holds(grown, larger, 17));
    }
    int kind = !grown ? 0 : malloc_usable_size(grown) < larger + larger / 8 ? 1 : 2;
    free(grown ? grown : block);
    return kind;
}

static int run(char **argv, size_t limit_mib, char *larger_mib) {
    int status;
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        /* The limit stands before the program starts, so that the allocator
         * has no room mapped already. */
        struct rlimit limit = {limit_mib * MIB, limit_mib * MIB};
        CHECK(!setrlimit(RLIMIT_AS, &limit));
        execl("/proc/self/exe", argv[0], "0", larger_mib, (char *)NULL);
        _exit(9);
    }
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) >= 10 && WEXITSTATUS(status) <= 12);
    return WEXITSTATUS(status) - 10;
}

/* Where the address limit has no room for the reserve, realloc still gives the
 * size asked for, and it fails only where that does not fit either. */
static void address_limit(int reserves, char **argv) {
    /* Crabc first grows a block where it is, in an arena of 128 MiB. The first
     * size fits there with its reserve, and the second only without. */
    char *larger_mib[] = {"96", "104"};
    int count[3] = {0};
    for (int i = 0; i < 2; i++) {
        int before = 0;
        for (size_t limit = 80; limit <= 440; limit += 8) {
            int kind = run(argv, limit, larger_mib[i]);
            CHECK(kind >= before);
            before = kind;
            count[kind]++;
        }
    }
    printf("address limit from 80 to 440 MiB: %d fail, %d exact, %d with a reserve\n",
        count[0], count[1], count[2]);
    CHECK(count[0] && count[1] && !count[2] == !reserves);
}

/* Sizes that no object can have, with and without room for a reserve. */
static void too_large(void) {
    size_t size = 4 * MIB;
    size_t sizes[] = {(size_t)PTRDIFF_MAX / 5 * 4 + MIB, PTRDIFF_MAX - 4096,
        (size_t)PTRDIFF_MAX + 1, SIZE_MAX - 4096, SIZE_MAX};
    char *block = malloc(size);
    CHECK(block);
    fill(block, 0, size, 19);
    for (int i = 0; i < 5; i++) {
        errno = 0;
        CHECK(!realloc(block, sizes[i]) && errno == ENOMEM);
    }
    errno = 0;
    CHECK(!reallocarray(block, SIZE_MAX / 2, 3) && errno == ENOMEM);
    CHECK(holds(block, size, 19));
    free(block);
}

static void *grow_one(void *argument) {
    uintptr_t tag = (uintptr_t)argument << 32;
    size_t size = 512 * KIB;
    char *block = malloc(size);
    CHECK(block);
    fill(block, 0, size, tag);
    for (int round = 0; round < 4; round++) {
        for (; size < 12 * MIB; size += 48 * KIB) {
            CHECK((block = realloc(block, size + 48 * KIB)));
            fill(block, size, size + 48 * KIB, tag);
        }
        CHECK(holds(block, size, tag));
        size = 768 * KIB;
        CHECK((block = realloc(block, size)) && holds(block, size, tag));
    }
    free(block);
    return NULL;
}

static void threads(void) {
    pthread_t thread[16];
    for (uintptr_t i = 0; i < 16; i++) CHECK(!pthread_create(&thread[i], NULL, grow_one, (void *)(i + 1)));
    for (int i = 0; i < 16; i++) CHECK(!pthread_join(thread[i], NULL));
}

int main(int argc, char **argv) {
    int reserves = argc > 1 && atoi(argv[1]);
    page = (size_t)sysconf(_SC_PAGESIZE);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2) return 10 + one_move((size_t)atoi(argv[2]) * MIB);
    /* A huge page would hold part of the reserve. */
    prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
    for (int i = 0; i < 6; i++) {
        int status;
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) {
            switch (i) {
            case 0: exact_sizes(); break;
            case 1: reserve(reserves); break;
            case 2: shrink(); break;
            case 3: address_limit(reserves, argv); break;
            case 4: too_large(); break;
            default: threads();
            }
            exit(0);
        }
        CHECK(waitpid(child, &status, 0) == child);
        CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
    }
    puts("PASS");
}
