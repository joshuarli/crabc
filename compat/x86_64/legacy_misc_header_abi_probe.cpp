/* C++17 companion for the Linux/x86-64 legacy.misc declaration matrix. */

#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || \
    !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__) || \
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this probe requires native Linux/x86-64 little-endian LP64"
#endif

#include <stdlib.h>
#include <sys/sysinfo.h>
#include <unistd.h>

using get_nprocs_signature = int (*)(void);
using get_pages_signature = long (*)(void);
using issetugid_signature = int (*)(void);

#if defined(CRABC_LEGACY_MISC_EXPECT_BASE)
static_assert(__is_same(decltype(&get_nprocs_conf), get_nprocs_signature),
    "get_nprocs_conf declaration");
static_assert(__is_same(decltype(&get_nprocs), get_nprocs_signature),
    "get_nprocs declaration");
static_assert(__is_same(decltype(&get_phys_pages), get_pages_signature),
    "get_phys_pages declaration");
static_assert(__is_same(decltype(&get_avphys_pages), get_pages_signature),
    "get_avphys_pages declaration");

static get_nprocs_signature get_nprocs_conf_function __attribute__((used)) =
    get_nprocs_conf;
static get_nprocs_signature get_nprocs_function __attribute__((used)) = get_nprocs;
static get_pages_signature get_phys_pages_function __attribute__((used)) =
    get_phys_pages;
static get_pages_signature get_avphys_pages_function __attribute__((used)) =
    get_avphys_pages;
#endif

#if defined(CRABC_LEGACY_MISC_EXPECT_GNU_BSD)
static_assert(__is_same(decltype(&issetugid), issetugid_signature),
    "issetugid declaration");
static issetugid_signature issetugid_function __attribute__((used)) = issetugid;
#endif

#if defined(CRABC_LEGACY_MISC_REQUIRE_ISSETUGID_HIDDEN)
static issetugid_signature issetugid_must_be_hidden __attribute__((used)) =
    issetugid;
#endif

int crabc_x86_64_legacy_misc_header_abi_probe_cpp()
{
#if defined(CRABC_LEGACY_MISC_EXPECT_BASE)
    return get_nprocs_conf_function != nullptr && get_nprocs_function != nullptr &&
        get_phys_pages_function != nullptr && get_avphys_pages_function != nullptr
#if defined(CRABC_LEGACY_MISC_EXPECT_GNU_BSD)
        && issetugid_function != nullptr
#endif
        ? 0 : 1;
#else
    return 0;
#endif
}
