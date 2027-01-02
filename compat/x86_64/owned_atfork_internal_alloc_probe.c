/* pthread_atfork must allocate its registry without calling public malloc. */
#include <pthread.h>
#include <stddef.h>

static unsigned int public_malloc_calls;

void *malloc(size_t size)
{
    (void)size;
    ++public_malloc_calls;
    return NULL;
}

int main(void)
{
    public_malloc_calls = 0;
    if (pthread_atfork(NULL, NULL, NULL) != 0)
        return 1;
    return public_malloc_calls != 0 ? 2 : 0;
}
