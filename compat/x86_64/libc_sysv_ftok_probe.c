/* Native Linux/x86-64 static SysV ftok C ABI fixture.
 *
 * One project-header C body first executes through pinned musl 1.2.6 and then
 * through the selected freestanding crabc archive. It specifies ftok's
 * stat-derived key formula, the preserved errno on success, and the stat
 * failure result. It deliberately excludes the other SysV IPC calls, POSIX
 * IPC, cross-process policy, general namespace permissions, CRT, loader,
 * sysroot, and public x86 support.
 */

#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || \
    !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__) || \
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this fixture requires native Linux/x86-64 little-endian LP64"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include <errno.h>
#include <stdint.h>
#include <sys/ipc.h>
#include <sys/stat.h>
#include <sys/types.h>

#define CRABC_TYPE_IS(actual, expected) __builtin_types_compatible_p(actual, expected)

_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8,
    "x86 LP64 scalar widths");
_Static_assert(sizeof(struct stat) == 144, "selected project-header record ABI");
_Static_assert(CRABC_TYPE_IS(__typeof__(&ftok), key_t (*)(const char *, int)),
    "selected SysV IPC declaration");

int crabc_x86_64_sysv_ftok_probe(void)
{
    static const char executable_path[] = "/proc/self/exe";
    static const char absent_path[] = "/crabc-x86-64-ftok-absent";
    struct stat executable_stat;
    key_t expected_key;

    if (stat(executable_path, &executable_stat) != 0)
        return 10;
    expected_key = (key_t)((executable_stat.st_ino & 0xffff) |
        ((executable_stat.st_dev & 0xff) << 16) | (0xffu << 24));
    errno = E2BIG;
    if (ftok(executable_path, 0xff) != expected_key || errno != E2BIG)
        return 11;
    errno = 0;
    if (ftok(absent_path, 0x42) != (key_t)-1 || errno != ENOENT)
        return 12;
    return 0;
}

#ifndef CRABC_SYSV_FTOK_FREESTANDING
int main(void)
{
    return crabc_x86_64_sysv_ftok_probe();
}
#endif
