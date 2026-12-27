/* Where the allocator puts its memory.
 *
 * The address and thread checkers of GCC 14 and Clang 18 onwards map their
 * shadow between 2 GiB and 56 TiB on x86-64 and end the program when they find
 * memory there. "range" allocates in every size class and from threads and
 * then looks for memory from 64 GiB up to 56 TiB in /proc/self/maps. "beyond"
 * holds more memory at once than the range that the allocator asks for, 4 TiB,
 * so later requests find it taken. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SHADOW_START (UINT64_C(1) << 36)
#define SHADOW_END (UINT64_C(56) << 40)

static void *allocate(void *unused)
{
    static const size_t sizes[] = {1, 100, 5000, 70000, 600000, 3 << 20, 40 << 20, (size_t)3 << 30};
    void *held[sizeof sizes / sizeof *sizes];
    (void)unused;
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        held[i] = malloc(sizes[i]);
        if (!held[i])
            return (void *)1;
        *(volatile char *)held[i] = 1;
    }
    for (size_t shift = 5; shift < 28; shift++) {
        void *aligned = aligned_alloc((size_t)1 << shift, (size_t)1 << shift);
        if (!aligned || (uintptr_t)aligned & (((size_t)1 << shift) - 1))
            return (void *)1;
        *(volatile char *)aligned = 1;
    }
    return 0;
}

static int range(void)
{
    pthread_t threads[4];
    if (allocate(0))
        return 10;
    for (int i = 0; i < 4; i++)
        if (pthread_create(threads + i, 0, allocate, 0))
            return 11;
    for (int i = 0; i < 4; i++) {
        void *failed;
        if (pthread_join(threads[i], &failed) || failed)
            return 12;
    }
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[512];
    unsigned long start, end;
    int lines = 0;
    if (!maps)
        return 13;
    while (fgets(line, sizeof line, maps)) {
        if (sscanf(line, "%lx-%lx", &start, &end) != 2)
            return 14;
        lines++;
        if (start < SHADOW_END && end > SHADOW_START) {
            fputs(line, stderr);
            return 15;
        }
    }
    return lines ? 0 : 16;
}

static int beyond(void)
{
    enum { COUNT = 576 };
    static char *held[COUNT];
    const size_t size = (size_t)8 << 30;
    for (int i = 0; i < COUNT; i++) {
        held[i] = malloc(size);
        if (!held[i])
            return 20;
        *(int *)(held[i] + size - sizeof(int)) = i;
    }
    for (int i = 0; i < COUNT; i++)
        if (*(int *)(held[i] + size - sizeof(int)) != i)
            return 21;
    for (int i = 0; i < COUNT; i++)
        free(held[i]);
    return 0;
}

int main(int argc, char **argv)
{
    int status = argc == 2 && !strcmp(argv[1], "beyond") ? beyond() : range();
    printf("%s %d\n", argc == 2 ? argv[1] : "range", status);
    return status;
}
