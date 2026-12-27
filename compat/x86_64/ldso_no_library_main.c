/* A program that needs no library, as `go build -buildmode=pie` makes them.
 * It must reach its own entry with its relocations and its TLS image done. */
#include <stddef.h>

static long write_out(const void *bytes, size_t length)
{
#if defined(__aarch64__)
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = 1;
    register long x1 __asm__("x1") = (long)bytes;
    register long x2 __asm__("x2") = (long)length;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
#else
    long result = 1;
    __asm__ volatile("syscall" : "+a"(result) : "D"(1L), "S"(bytes), "d"(length)
                     : "rcx", "r11", "memory", "cc");
    return result;
#endif
}

__thread volatile int initialized = 41;
__thread volatile int zeroed;
static int target = 7;
static int *volatile relocated = &target;

int main(int argc, char **argv)
{
    if (argc != 2 || argv[1][0] != 'x' || argv[2])
        return 10;
    if (relocated != &target || *relocated != 7)
        return 11;
    if (initialized != 41 || zeroed != 0)
        return 12;
    return write_out("no library\n", 11) == 11 ? 0 : 13;
}
