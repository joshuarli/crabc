/* Pinned-musl/project Linux/x86-64 legacy.misc declaration matrix.
 *
 * This probe keeps the frozen aggregate's five C spellings together without
 * treating that aggregate as a public runtime family.  The four sysinfo
 * observations are ordinary declarations; `issetugid` retains
 * GNU/BSD-only visibility.  The companion runner checks the same matrix against pinned
 * musl 1.2.6 and the project header tree.
 */

#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || \
    !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__) || \
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this probe requires native Linux/x86-64 little-endian LP64"
#endif

#include <stdlib.h>
#include <sys/sysinfo.h>
#include <unistd.h>

typedef int (*get_nprocs_signature)(void);
typedef long (*get_pages_signature)(void);
typedef int (*issetugid_signature)(void);

#if defined(CRABC_LEGACY_MISC_EXPECT_BASE)
_Static_assert(__builtin_types_compatible_p(__typeof__(&get_nprocs_conf),
    get_nprocs_signature), "get_nprocs_conf declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&get_nprocs),
    get_nprocs_signature), "get_nprocs declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&get_phys_pages),
    get_pages_signature), "get_phys_pages declaration");
_Static_assert(__builtin_types_compatible_p(__typeof__(&get_avphys_pages),
    get_pages_signature), "get_avphys_pages declaration");

static get_nprocs_signature get_nprocs_conf_function __attribute__((used)) =
    get_nprocs_conf;
static get_nprocs_signature get_nprocs_function __attribute__((used)) = get_nprocs;
static get_pages_signature get_phys_pages_function __attribute__((used)) =
    get_phys_pages;
static get_pages_signature get_avphys_pages_function __attribute__((used)) =
    get_avphys_pages;
#endif

#if defined(CRABC_LEGACY_MISC_EXPECT_GNU_BSD)
_Static_assert(__builtin_types_compatible_p(__typeof__(&issetugid),
    issetugid_signature), "issetugid declaration");
static issetugid_signature issetugid_function __attribute__((used)) = issetugid;
#endif

/* These deliberate unresolved spellings make the profile-hidden tests fail. */
#if defined(CRABC_LEGACY_MISC_REQUIRE_ISSETUGID_HIDDEN)
static issetugid_signature issetugid_must_be_hidden __attribute__((used)) =
    issetugid;
#endif

int crabc_x86_64_legacy_misc_header_abi_probe(void)
{
#if defined(CRABC_LEGACY_MISC_EXPECT_BASE)
    return get_nprocs_conf_function != (get_nprocs_signature)0 &&
        get_nprocs_function != (get_nprocs_signature)0 &&
        get_phys_pages_function != (get_pages_signature)0 &&
        get_avphys_pages_function != (get_pages_signature)0
#if defined(CRABC_LEGACY_MISC_EXPECT_GNU_BSD)
        && issetugid_function != (issetugid_signature)0
#endif
        ? 0 : 1;
#else
    return 0;
#endif
}
