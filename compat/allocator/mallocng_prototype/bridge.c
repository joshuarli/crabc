#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <elf.h>

#define HIDDEN __attribute__((visibility("hidden")))
HIDDEN int *___errno_location(void);
#undef errno
#define errno (*___errno_location())
HIDDEN uint64_t __crabc_mallocng_secret;
HIDDEN int __crabc_mallocng_secret_ready;
HIDDEN void *__crabc_mallocng_malloc_core(size_t);
HIDDEN void *__crabc_mallocng_realloc_core(void *, size_t);
HIDDEN void __crabc_mallocng_free_core(void *);
HIDDEN void *__crabc_mallocng_aligned_alloc_core(size_t, size_t);
HIDDEN size_t __crabc_mallocng_usable_size_core(void *);
HIDDEN void __crabc_mallocng_donate_gaps(const uintptr_t *);

HIDDEN void __crabc_mallocng_initialize(const uintptr_t *auxv)
{
    if (__crabc_mallocng_secret_ready) __builtin_trap();
    const unsigned char *random = 0;
    for (const uintptr_t *entry = auxv; entry && entry[0]; entry += 2)
        if (entry[0] == AT_RANDOM) random = (const unsigned char *)entry[1];
    if (!random) __builtin_trap();
    memcpy(&__crabc_mallocng_secret, random + 8, sizeof __crabc_mallocng_secret);
    __crabc_mallocng_secret_ready = 1;
#ifndef CRABC_MALLOCNG_STATIC
    __crabc_mallocng_donate_gaps(auxv);
#endif
}

__attribute__((weak)) void *malloc(size_t n)
{
    int saved = errno;
    void *p = __crabc_mallocng_malloc_core(n);
    if (p) errno = saved;
    return p;
}
__asm__(".globl __crabc_mallocng_public_malloc_body\n.hidden __crabc_mallocng_public_malloc_body\n.set __crabc_mallocng_public_malloc_body,malloc");
HIDDEN void *__crabc_mallocng_public_malloc_body(size_t);

void free(void *p)
{
    int saved = errno;
    __crabc_mallocng_free_core(p);
    errno = saved;
}
void *realloc(void *p, size_t n)
{
    int saved = errno;
    void *q = __crabc_mallocng_realloc_core(p, n);
    if (q) errno = saved;
    return q;
}
void *calloc(size_t count, size_t size)
{
    if (size && count > SIZE_MAX / size) { errno = ENOMEM; return 0; }
    size_t total = count * size;
    void *p = malloc(total);
    if (p) memset(p, 0, total);
    return p;
}
void *reallocarray(void *p, size_t count, size_t size)
{
    if (size && count > SIZE_MAX / size) { errno = ENOMEM; return 0; }
    return realloc(p, count * size);
}
void *aligned_alloc(size_t align, size_t size)
{
    if ((align & -align) != align) { errno = EINVAL; return 0; }
    if (size > SIZE_MAX - align || align >= ((size_t)1 << 35)) { errno = ENOMEM; return 0; }
    if (malloc != __crabc_mallocng_public_malloc_body) { errno = ENOMEM; return 0; }
    int saved = errno;
    void *p = __crabc_mallocng_aligned_alloc_core(align, size);
    if (p) errno = saved;
    return p;
}
void *memalign(size_t align, size_t size) { return aligned_alloc(align, size); }
void *valloc(size_t size) { return aligned_alloc(4096, size); }
int posix_memalign(void **result, size_t align, size_t size)
{
    if (!result || align < sizeof(void *)) return EINVAL;
    void *p = aligned_alloc(align, size);
    if (!p) return errno;
    *result = p;
    return 0;
}
size_t malloc_usable_size(void *p) { return __crabc_mallocng_usable_size_core(p); }

HIDDEN void *__crabc_mallocng_malloc(size_t n)
{
    int saved = errno;
    void *p = __crabc_mallocng_malloc_core(n);
    if (p) errno = saved;
    return p;
}
HIDDEN void *__crabc_mallocng_calloc(size_t count, size_t size)
{
    if (size && count > SIZE_MAX / size) { errno = ENOMEM; return 0; }
    size_t total = count * size;
    void *p = __crabc_mallocng_malloc(total);
    if (p) memset(p, 0, total);
    return p;
}
HIDDEN void __crabc_mallocng_free(void *p)
{
    int saved = errno;
    __crabc_mallocng_free_core(p);
    errno = saved;
}
