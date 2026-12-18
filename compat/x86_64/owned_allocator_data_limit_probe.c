/* RLIMIT_DATA budget consumed by the allocator's startup reservation.
 *
 * XSH's fuzz worker starts, lets the allocator initialize, and then sets
 * RLIMIT_DATA to a budget measured from the process's own data size.  Linux
 * charges a writable private mapping against that limit when it is mapped or
 * made writable, touched or not, so an allocator that maps a large writable
 * arena at startup spends the budget before the worker allocates anything.
 *
 * usage: probe LIMIT_MIB
 *
 * The probe starts the allocator, sets RLIMIT_DATA to LIMIT_MIB (XSH uses
 * 1 GiB), and then allocates: one 64 MiB block (the size that aborted in the
 * XSH control), then 1 MiB blocks until the allocator fails.  It touches every
 * page, so the budget is usable memory and not only address space.  The budget
 * is the limit less the data size before the allocator started.  The probe
 * passes when the allocator fails with ENOMEM, never a signal, only once the
 * process data size is within SLACK of the limit.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#define MIB ((size_t)1 << 20)
#define PAGE ((size_t)4096)
/* Unused budget at which a failing request is still the limit's doing. */
#define SLACK (8 * MIB)

/* Read without stdio: the first reading precedes the first allocation. */
static long vm_data_kib(void) {
    char text[4096];
    int fd = open("/proc/self/status", O_RDONLY);
    ssize_t length;
    char *line;
    if (fd < 0) return -1;
    length = read(fd, text, sizeof text - 1);
    close(fd);
    if (length <= 0) return -1;
    text[length] = 0;
    line = strstr(text, "VmData:");
    return line == NULL ? -1 : strtol(line + 7, NULL, 10);
}

static void touch(void *block, size_t size) {
    for (size_t offset = 0; offset < size; offset += PAGE) ((volatile char *)block)[offset] = 1;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    size_t limit_bytes = (size_t)strtoul(argv[1], NULL, 10) * MIB;
    setvbuf(stdout, NULL, _IONBF, 0);
    long start_kib = vm_data_kib();
    if (start_kib < 0) { puts("VmData unreadable"); return 1; }
    size_t start = (size_t)start_kib * 1024;
    void *first = malloc(64);
    if (first == NULL) { puts("startup allocation failed"); return 1; }
    if (start >= limit_bytes) { puts("data size before the allocator already exceeds the limit"); return 1; }
    size_t budget = limit_bytes - start;
    struct rlimit limit = { .rlim_cur = limit_bytes, .rlim_max = limit_bytes };
    if (setrlimit(RLIMIT_DATA, &limit) != 0) { puts("setrlimit failed"); return 1; }
    printf("vmdata-before-allocator=%zu KiB vmdata-after-first-malloc=%ld KiB limit=%zu KiB budget=%zu KiB\n",
           start / 1024, vm_data_kib(), limit_bytes / 1024, budget / 1024);

    size_t total = 0;
    size_t capacity = budget / MIB + 1;
    void **blocks = calloc(capacity, sizeof *blocks);
    if (blocks == NULL) { puts("bookkeeping allocation failed"); return 1; }
    size_t count = 0;
    void *big = malloc(64 * MIB);
    if (big == NULL) {
        printf("the 64 MiB allocation failed, errno=%d\n", errno);
        return 1;
    }
    touch(big, 64 * MIB);
    total += 64 * MIB;
    for (;;) {
        void *block = malloc(MIB);
        if (block == NULL) break;
        if (count == capacity) { puts("allocated beyond the budget"); return 1; }
        touch(block, MIB);
        blocks[count++] = block;
        total += MIB;
    }
    int failure = errno;
    long end_kib = vm_data_kib();
    printf("allocated=%zu MiB of %zu MiB, vmdata-at-failure=%ld KiB, failure errno=%d\n",
           total / MIB, budget / MIB, end_kib, failure);
    if (failure != ENOMEM) { puts("allocation did not fail with ENOMEM"); return 1; }
    if (end_kib < 0 || (size_t)end_kib * 1024 > limit_bytes) {
        puts("the data size exceeds the limit, so the startup reservation spent it");
        return 1;
    }
    if (limit_bytes - (size_t)end_kib * 1024 > SLACK) {
        puts("the allocator failed with data limit left unused");
        return 1;
    }
    puts("ok");
    return 0;
}
