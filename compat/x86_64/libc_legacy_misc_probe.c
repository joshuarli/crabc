/* Static Linux/x86-64 frozen legacy.misc behavior fixture.
 *
 * The aggregate is deliberately narrow: its retained system-information and
 * `issetugid` observations are the five frozen spellings.  The same fixture
 * runs once through pinned musl and once through the default selected-static
 * crabc-libc archive.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || \
    !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__) || \
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this fixture requires native Linux/x86-64 little-endian LP64"
#endif

#include <stdlib.h>
#include <sys/sysinfo.h>
#include <unistd.h>

typedef int (*get_nprocs_signature)(void);
typedef long (*get_pages_signature)(void);
typedef int (*issetugid_signature)(void);

_Static_assert(sizeof(long) == 8, "x86 LP64 long");
_Static_assert(__builtin_types_compatible_p(__typeof__(&get_nprocs_conf),
    get_nprocs_signature), "get_nprocs_conf declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&get_nprocs),
    get_nprocs_signature), "get_nprocs declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&get_phys_pages),
    get_pages_signature), "get_phys_pages declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&get_avphys_pages),
    get_pages_signature), "get_avphys_pages declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&issetugid),
    issetugid_signature), "issetugid declaration");

static int check_retained_observations(void)
{
    const get_nprocs_signature configured = get_nprocs_conf;
    const get_nprocs_signature online = get_nprocs;
    const get_pages_signature physical = get_phys_pages;
    const get_pages_signature available = get_avphys_pages;
    const issetugid_signature secure = issetugid;
    int configured_count;
    int online_count;
    long physical_pages;
    long available_pages;

    if (!configured || !online || !physical || !available || !secure)
        return 1;
    configured_count = configured();
    online_count = online();
    physical_pages = physical();
    available_pages = available();
    if (configured_count <= 0 || online_count <= 0 || physical_pages <= 0 ||
        available_pages < 0)
        return 2;
    /* The ordinary execution path has no AT_SECURE or credential mismatch. */
    return secure() == 0 ? 0 : 3;
}

int crabc_x86_64_legacy_misc_probe(void)
{
    int result = check_retained_observations();

    return result == 0 ? 0 : 10 + result;
}

#ifndef CRABC_LEGACY_MISC_FREESTANDING
int main(void)
{
    return crabc_x86_64_legacy_misc_probe();
}
#endif
