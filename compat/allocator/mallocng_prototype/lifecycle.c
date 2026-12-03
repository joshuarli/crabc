#define _GNU_SOURCE
#include <errno.h>
#include <malloc.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern unsigned char *constructor_allocation(void);

static unsigned char *early;
static atomic_int running;
static atomic_int stop;
static volatile size_t excessive = SIZE_MAX;

__attribute__((constructor)) static void initialize(void)
{
    early = calloc(19, 3);
}

static int all_bytes(const unsigned char *p, size_t n, unsigned char expected)
{
    if (!p) return 0;
    for (size_t i = 0; i < n; i++) if (p[i] != expected) return 0;
    return 1;
}

static void *worker(void *argument)
{
    free(argument);
    unsigned char *transfer = malloc(503);
    if (!transfer) _exit(20);
    memset(transfer, 0x4d, 503);
    do {
        if (posix_memalign(&argument, 64, 1024) != 0) _exit(21);
        memset(argument, 0x7e, 1024);
        free(argument);
        atomic_store_explicit(&running, 1, memory_order_release);
    } while (!atomic_load_explicit(&stop, memory_order_acquire));
    return transfer;
}

int main(void)
{
    unsigned char *dependency = constructor_allocation();
    if (!all_bytes(dependency, 67, 0x3a) || !all_bytes(early, 57, 0)) return 1;
    free(dependency);
    int (*volatile align_call)(void **, size_t, size_t) = posix_memalign;
    errno = EDOM;
    if (align_call(NULL, 16, 19) != EINVAL || errno != EDOM) return 12;
    void *aligned = early;
    if (align_call(&aligned, 1, 19) != EINVAL || errno != EDOM || aligned != early) return 13;
    if (align_call(&aligned, 24, 19) != EINVAL || errno != EINVAL || aligned != early) return 14;
    errno = EDOM;
    if (posix_memalign(&aligned, 4096, 32768) || ((uintptr_t)aligned % 4096)) return 2;
    if (malloc_usable_size(aligned) < 32768) return 3;
    memset(aligned, 0x2a, 32768);
    unsigned char *large = realloc(aligned, 3 * 1024 * 1024);
    if (!all_bytes(large, 32768, 0x2a)) return 4;
    memset(large, 0x37, 3 * 1024 * 1024);
    if (calloc(excessive, 2) != NULL || errno != ENOMEM) return 5;
    pthread_t thread;
    if (pthread_create(&thread, NULL, worker, early)) return 6;
    while (!atomic_load_explicit(&running, memory_order_acquire)) {}
    for (int i = 0; i < 4; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            if (large[3 * 1024 * 1024 - 1] != 0x37) _exit(10);
            free(large);
            unsigned char *child = calloc(257, 8);
            int ok = all_bytes(child, 257 * 8, 0);
            free(child);
            _exit(ok ? 0 : 11);
        }
        int status;
        if (pid < 0 || waitpid(pid, &status, 0) != pid ||
            !WIFEXITED(status) || WEXITSTATUS(status)) return 7;
    }
    atomic_store_explicit(&stop, 1, memory_order_release);
    void *transfer = NULL;
    if (pthread_join(thread, &transfer) || !all_bytes(transfer, 503, 0x4d)) return 8;
    free(transfer);
    const size_t ordinary_sizes[] = { 64, 4096 };
    for (size_t i = 0; i < sizeof ordinary_sizes / sizeof ordinary_sizes[0]; i++) {
        errno = EDOM;
        void *allocation = malloc(ordinary_sizes[i]);
        if (!allocation || errno != EDOM) return 15;
        errno = ERANGE;
        free(allocation);
        if (errno != ERANGE) return 16;
    }
    errno = EDOM;
    free(large);
    return errno == EDOM ? 0 : 9;
}
