/* Memory of ended workers goes back to the system when the last thread goes idle.
 *
 * Workers fill and release 64 MiB in small blocks and end.  The process then
 * releases nothing more, so nothing but __crabc_malloc_idle can purge.  The
 * probe passes when that call returns at least half of the peak, keeps a live
 * block and errno intact, and leaves the allocator usable.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define WORKERS 4
#define BLOCKS 16384
#define SIZE 1024

extern void __crabc_malloc_idle(void) __attribute__((weak));

static long resident_pages(void) {
    char text[128];
    long total, resident;
    int fd = open("/proc/self/statm", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t length = read(fd, text, sizeof text - 1);
    close(fd);
    if (length <= 0) return -1;
    text[length] = 0;
    return sscanf(text, "%ld %ld", &total, &resident) == 2 ? resident : -1;
}

static pthread_barrier_t filled, measured;

static void *work(void *unused) {
    static _Thread_local void *blocks[BLOCKS];
    (void)unused;
    for (int i = 0; i < BLOCKS; i++) {
        if ((blocks[i] = malloc(SIZE)) == NULL) abort();
        memset(blocks[i], 1, SIZE);
    }
    pthread_barrier_wait(&filled);
    pthread_barrier_wait(&measured);
    for (int i = 0; i < BLOCKS; i++) free(blocks[i]);
    return NULL;
}

int main(void) {
    pthread_t threads[WORKERS];
    if (__crabc_malloc_idle == NULL) { puts("no idle entry point"); return 1; }
    char *live = malloc(SIZE);
    if (live == NULL) return 1;
    memset(live, 7, SIZE);
    if (pthread_barrier_init(&filled, NULL, WORKERS + 1) != 0) return 1;
    if (pthread_barrier_init(&measured, NULL, WORKERS + 1) != 0) return 1;
    for (int i = 0; i < WORKERS; i++)
        if (pthread_create(&threads[i], NULL, work, NULL) != 0) return 1;
    pthread_barrier_wait(&filled);
    long peak = resident_pages();
    pthread_barrier_wait(&measured);
    for (int i = 0; i < WORKERS; i++)
        if (pthread_join(threads[i], NULL) != 0) return 1;
    long before = resident_pages();
    /* The first call can find the thread busy.  The second is past the interval. */
    errno = EDOM;
    __crabc_malloc_idle();
    usleep(300000);
    __crabc_malloc_idle();
    int kept = errno;
    long after = resident_pages();
    printf("resident pages: peak %ld, joined %ld, idle %ld\n", peak, before, after);
    if (peak < 0 || after < 0 || after > peak / 2) { puts("idle memory was not returned"); return 1; }
    if (kept != EDOM) { puts("errno changed"); return 1; }
    for (int i = 0; i < SIZE; i++) if (live[i] != 7) { puts("live block changed"); return 1; }
    char *again = calloc(BLOCKS, SIZE);
    if (again == NULL) return 1;
    for (size_t i = 0; i < (size_t)BLOCKS * SIZE; i++) if (again[i] != 0) { puts("dirty calloc"); return 1; }
    free(again);
    free(live);
    puts("idle memory returned");
    return 0;
}
