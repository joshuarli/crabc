#include <pthread.h>
#include <stdlib.h>

/* Force the initial TLS image past the small static startup buffer. */
static _Thread_local volatile unsigned char image[4096] = { 7 };
static unsigned char *block;

static void preinit(void)
{
    if (image[0] != 7 || image[4095] != 0)
        _Exit(1);
    image[4095] = 11;
    block = malloc(17);
    if (!block)
        _Exit(2);
    block[16] = 13;
}

__attribute__((used, section(".preinit_array")))
static void (*const entry)(void) = preinit;

__attribute__((constructor))
static void grow(void)
{
    if (!block || image[4095] != 11 || block[16] != 13)
        _Exit(3);
    block = realloc(block, 65536);
    if (!block || block[16] != 13)
        _Exit(4);
    block[65535] = 17;
    image[4095] = 12;
}

static void *worker(void *arg)
{
    unsigned char *data = arg;
    if (image[0] != 7 || image[4095] != 0 || data[16] != 13 || data[65535] != 17)
        _Exit(5);
    image[4095] = 19;
    data[16] = 23;
    return NULL;
}

int main(void)
{
    pthread_t thread;
    if (!block || block[16] != 13 || image[4095] != 12)
        return 6;
    if (pthread_create(&thread, NULL, worker, block) || pthread_join(thread, NULL))
        return 7;
    if (block[16] != 23 || image[4095] != 12)
        return 8;
    free(block);
    return 0;
}
