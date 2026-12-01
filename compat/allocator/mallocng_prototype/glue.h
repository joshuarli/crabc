/*
Runtime glue derived from musl 1.2.6 mallocng and src/thread/__lock.c.

Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*/
#ifndef MALLOC_GLUE_H
#define MALLOC_GLUE_H

#include <stdint.h>
#include <sys/mman.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <sys/syscall.h>
#include "atomic.h"
#include "syscall_arch.h"

#define size_classes __malloc_size_classes
#define ctx __malloc_context
#define alloc_meta __malloc_alloc_meta
#define is_allzero __malloc_allzerop
#define malloc __crabc_mallocng_malloc_core
#define realloc __crabc_mallocng_realloc_core
#define free __crabc_mallocng_free_core
#define aligned_alloc __crabc_mallocng_aligned_alloc_core
#define malloc_usable_size __crabc_mallocng_usable_size_core
void *__crabc_mallocng_malloc_core(size_t);
void __crabc_mallocng_free_core(void *);

#define USE_MADV_FREE 0
#define DISABLE_ALIGNED_ALLOC 0
#define PAGESIZE 4096
#define MT 1
#define RDLOCK_IS_EXCLUSIVE 1

#undef assert
#define assert(x) do { if (!(x)) a_crash(); } while (0)

__attribute__((visibility("hidden"))) extern uint64_t __crabc_mallocng_secret;
__attribute__((visibility("hidden"))) extern int __crabc_mallocng_secret_ready;
__attribute__((visibility("hidden"))) extern int __malloc_lock[1];

static inline uint64_t get_random_secret(void)
{
    if (!__crabc_mallocng_secret_ready) a_crash();
    return __crabc_mallocng_secret;
}
__attribute__((visibility("hidden"))) int *___errno_location(void);
#undef errno
#define errno (*___errno_location())
__attribute__((visibility("hidden"))) void *__mmap(void *, size_t, int, int, int, off_t);
__attribute__((visibility("hidden"))) int __munmap(void *, size_t);
__attribute__((visibility("hidden"))) int __mprotect(void *, size_t, int);
__attribute__((visibility("hidden"))) void *__mremap(void *, size_t, size_t, int, ...);
#define brk(p) ((uintptr_t)__syscall1(SYS_brk, (long)(p)))
#define mmap __mmap
#define munmap __munmap
#define mprotect __mprotect
#define mremap __mremap

static inline void rdlock(void)
{
    int current = a_cas(__malloc_lock, 0, INT_MIN + 1);
    if (!current) return;
    for (unsigned i = 0; i < 10; ++i) {
        if (current < 0) current -= INT_MIN + 1;
        int value = a_cas(__malloc_lock, current, INT_MIN + (current + 1));
        if (value == current) return;
        current = value;
    }
    current = a_fetch_add(__malloc_lock, 1) + 1;
    for (;;) {
        if (current < 0) {
            __syscall4(SYS_futex, (long)__malloc_lock, 128, current, 0);
            current -= INT_MIN + 1;
        }
        int value = a_cas(__malloc_lock, current, INT_MIN + current);
        if (value == current) return;
        current = value;
    }
}
static inline void wrlock(void) { rdlock(); }
static inline void unlock(void)
{
    if (__malloc_lock[0] < 0 &&
        a_fetch_add(__malloc_lock, -(INT_MIN + 1)) != INT_MIN + 1)
        __syscall3(SYS_futex, (long)__malloc_lock, 129, 1);
}
static inline void upgradelock(void) { }
static inline void resetlock(void) { __atomic_store_n(__malloc_lock, 0, __ATOMIC_RELAXED); }
static inline void malloc_atfork(int who)
{
    if (who < 0) rdlock();
    else if (who > 0) resetlock();
    else unlock();
}
#define LOCK_OBJ_DEF \
    void __crabc_mallocng_fork(int who) { malloc_atfork(who); } \
    int __malloc_lock[1]
#endif
