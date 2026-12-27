/* A program that has its own entry point and still uses libc. Go's linker
 * makes every program that uses C this way: nothing ever calls
 * __libc_start_main, so the loader alone has made libc ready. */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static __thread int local = 5;
static pthread_key_t key;
static int destroyed;

/* The library's constructor and destructor call this. Neither may run. */
void lifecycle_emit(char tag)
{
    write(1, &tag, 1);
}

void lifecycle_reenter(void)
{
}

static void destroy(void *value)
{
    destroyed += *(int *)value;
}

static void *work(void *argument)
{
    int *cell = malloc(sizeof *cell);
    if (!cell || local != 5 || errno != 0)
        return NULL;
    *cell = *(int *)argument;
    local = *cell;
    errno = local;
    return pthread_setspecific(key, cell) ? NULL : argument;
}

static void last(void)
{
    puts("exit handler");
}

/* The loader may drop its own arguments from the stack when it is run by name,
 * so the entry aligns the stack itself, as musl's crt1 does. */
#if defined(__aarch64__)
__asm__(".global _start\n.type _start,%function\n_start:\n"
        "mov x29, xzr\nmov x0, sp\nand sp, x0, #-16\nb own_entry");
#else
__asm__(".global _start\n.type _start,@function\n_start:\n"
        "xor %ebp, %ebp\nmov %rsp, %rdi\nand $-16, %rsp\ncall own_entry");
#endif

static int check(int argc, char **argv)
{
    pthread_t threads[4];
    pthread_attr_t attributes;
    int numbers[4] = { 1, 2, 3, 4 };
    size_t stack;
    void *result;

    if (argc != 2 || strcmp(argv[1], "x"))
        return 10;
    if (!getenv("OWN_ENTRY") || strcmp(getenv("OWN_ENTRY"), "yes"))
        return 11;
    if (sysconf(_SC_PAGESIZE) < 4096)
        return 12;
    if (pthread_attr_init(&attributes) || pthread_attr_getstacksize(&attributes, &stack) || !stack)
        return 13;
    if (pthread_key_create(&key, destroy))
        return 14;
    for (int i = 0; i < 4; i++)
        if (pthread_create(&threads[i], &attributes, work, &numbers[i]))
            return 15;
    for (int i = 0; i < 4; i++)
        if (pthread_join(threads[i], &result) || result != &numbers[i])
            return 16;
    if (destroyed != 10 || local != 5 || errno != 0)
        return 17;
    if (atexit(last))
        return 18;
    puts("own entry");
    return 0;
}

__attribute__((used, visibility("hidden"))) void own_entry(long *stack)
{
    exit(check((int)stack[0], (char **)(stack + 1)));
}
