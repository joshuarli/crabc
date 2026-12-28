// C allocation entry points shared by the installed mimalloc provider and
// the static bitmap qualification build.
//
// Keep this boundary separate from the allocator implementation: callers see
// the musl malloc/free/realloc/alignment contracts here, while ownership and
// mapping management remain entirely inside mimalloc.  In particular, the
// `mi_*` symbols are deliberately not exported as libc symbols and the
// `override` feature is not enabled.
//
// Translation provenance is musl 1.2.6 release commit
// 9fa28ece75d8a2191de7c5bb53bed224c5947417, under musl's MIT license.
// `calloc`, `realloc`, `free`, `reallocarray`, `posix_memalign`, `memalign`,
// and `valloc` map respectively to `src/malloc/{calloc,realloc,free,
// reallocarray,posix_memalign,memalign}.c` and `src/legacy/valloc.c`.
// `realloc` and `free` then dispatch to `src/malloc/mallocng/{realloc,free}.c`.
// `aligned_alloc` maps to `src/malloc/mallocng/aligned_alloc.c`. The
// underlying allocation engine is deliberately the pinned C mimalloc
// backend, not a port of musl mallocng; this layer owns only
// the C wrapper's observable argument, overflow, errno, alignment, and
// lifetime boundary. It does not provide allocator lifecycle, threading,
// fork, or dynamic-runtime integration.

// musl 1.2.6 mallocng's `UNIT` is fixed at 16 for the active LP64 targets.
// Keep this oracle constant separate from the backend implementation detail:
// it sets both the C natural-allocation alignment and aligned_alloc's
// maximum accepted alignment.
const MUSL_MALLOCNG_UNIT: usize = 16;
const MIMALLOC_MALLOC_ALIGNMENT: usize = MUSL_MALLOCNG_UNIT;
const MUSL_MALLOCNG_MAX_ALIGNMENT: usize = (1usize << 31) * MUSL_MALLOCNG_UNIT;

/// The block size from which `realloc` reserves room when it grows a block.
#[cfg(not(feature = "owned-bitmap-allocator"))]
const REALLOC_RESERVE_FROM: usize = 1 << 20;

/// How much to ask the backend for when a block of `usable` bytes becomes
/// `new_size`: more than `new_size` when a large block grows, and exactly
/// `new_size` otherwise or when the sum has no valid object size.
///
/// The backend copies a large block at nearly every step of a growing buffer,
/// where musl's mallocng moves its pages with `mremap`. A quarter of spare room
/// makes the copies few: growing to 500 MB in 4 MB steps copies about 2 GB
/// instead of 31. The room is untouched memory at the end of the block, so it
/// costs addresses and no pages, and `malloc_usable_size` reports it, as it may.
#[inline]
#[cfg(not(feature = "owned-bitmap-allocator"))]
fn realloc_growth_reserve(usable: usize, new_size: usize) -> usize {
    if usable < REALLOC_RESERVE_FROM || new_size <= usable {
        return new_size;
    }
    match new_size.checked_add(new_size / 4) {
        Some(reserved) if reserved <= isize::MAX as usize => reserved,
        _ => new_size,
    }
}

#[inline]
fn mimalloc_is_power_of_two(value: usize) -> bool {
    value != 0 && (value & (value - 1)) == 0
}

// Run one backend allocation under musl's errno contract: failure publishes
// ENOMEM, and success leaves the caller's errno exactly as it was. mallocng
// never changes errno on success, and POSIX callers rely on that (for
// example `getpwnam` not-found, `readdir` end-of-directory, `strtol`, and
// a successful `getaddrinfo` all leave errno untouched). mimalloc's lazy
// process and thread initialization and its page reclaim issue libc calls
// that may fail internally, such as the NUMA node `access` probe that ends
// in ENOENT, so the previous value is restored rather than trusted to
// survive.
// Each x86 archive entry owns its backend closure. At opt0, outlining all
// helper instances into one member makes internal allocation pull the public
// calloc/realloc/aligned_alloc objects through their closure references, which
// prevents an application from replacing those strong public symbols.
#[inline(always)]
#[cfg(not(feature = "owned-bitmap-allocator"))]
unsafe fn mimalloc_allocation<T>(allocate: impl FnOnce() -> *mut T) -> *mut T {
    let errno = cabi_allocator_errno();
    // The paired lifecycle owner performs mimalloc's automatic process
    // initialization on the first allocating C entry.  The upstream sequence
    // is only partially once-guarded, so the bridge owns it as one one-shot;
    // `free` of a live pointer never reaches this point first.
    #[cfg(crabc_owned_mimalloc_lifecycle)]
    unsafe {
        crate::x86_64_static_c_abi::allocator_mimalloc_lifecycle::initialize();
    }
    let ptr = allocate();
    // The C mimalloc backend intentionally does not own the process errno. The C ABI
    // does, so publish the allocator outcome at this boundary.
    cabi_set_allocator_errno(if ptr.is_null() { ENOMEM } else { errno });
    ptr
}

// Application replacement follows musl 1.2.6. A static program may define
// `malloc`, `free` and `realloc`, and optionally `calloc`, `reallocarray` and
// the aligned entries. Musl's libc.a keeps each entry in its own member with
// its own binding (weak `malloc`, strong others), so those definitions link
// without a duplicate symbol. On Linux/x86-64 each entry below is its own
// member of the installed static archive (`static_archive_member!`), and the
// strong entries are never inlined into libc callers, which therefore reach
// an application's replacement through the public symbol as musl's do.

// Musl's `src/malloc/lite_malloc.c` object.
static_archive_member! { lite_malloc_source {
    // A hidden alias beside the weak `malloc`. The assembler resolves it to
    // this object's definition, so it names libc's body even when the
    // application's `malloc` preempts the public symbol; `calloc` and
    // `aligned_alloc` compare the two.
    core::arch::global_asm!(
        ".globl __crabc_x86_c_allocator_malloc_body",
        ".hidden __crabc_x86_c_allocator_malloc_body",
        ".type __crabc_x86_c_allocator_malloc_body,@function",
        ".set __crabc_x86_c_allocator_malloc_body, malloc",
    );

    // The static archive extracts a member only when a loaded object names
    // one of its symbols. Every allocating entry calls the lifecycle owner's
    // `initialize`, and this explicit anchor keeps the extraction visible even
    // when an entry is inlined across an archive-member boundary. The pointer
    // is never called here.
    #[cfg(crabc_owned_mimalloc_lifecycle)]
    #[used]
    static LIFECYCLE_MEMBER_ANCHOR: unsafe extern "C" fn() =
        crate::x86_64_static_c_abi::allocator_mimalloc_lifecycle::initialize;

    #[no_mangle]
    #[linkage = "weak"]
    pub unsafe extern "C" fn malloc(size: SizeT) -> *mut c_void {
        // The generic mimalloc entry point need not align zero-sized allocations
        // to the C ABI's 16-byte boundary.  Preserve that boundary for every
        // successful `malloc` result, including a distinct zero-sized object.
        #[cfg(feature = "owned-bitmap-allocator")]
        return crabc_allocator::abi::malloc(size);
        #[cfg(not(feature = "owned-bitmap-allocator"))]
        mimalloc_allocation(|| unsafe { mimalloc_c::mi_malloc_aligned(size, MIMALLOC_MALLOC_ALIGNMENT) })
    }
}}

// Musl's `src/malloc/free.c` object.
static_archive_member! { free_source {
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn free(ptr: *mut c_void) {
        #[cfg(feature = "owned-bitmap-allocator")]
        // SAFETY: the caller relinquishes its allocation from the selected provider.
        unsafe { crabc_allocator::abi::free(ptr) };
        #[cfg(not(feature = "owned-bitmap-allocator"))]
        if !ptr.is_null() {
            // POSIX permits cleanup code to call free without disturbing a prior
            // error.  mimalloc may internally issue VM calls while reclaiming a
            // page, so preserve the libc-owned errno around the implementation.
            let errno = cabi_allocator_errno();
            mimalloc_c::mi_free(ptr);
            cabi_set_allocator_errno(errno);
        }
    }

    /// Give back free memory before the calling thread waits for long.
    ///
    /// The bitmap allocator runs no thread of its own, so a process that stops releasing blocks
    /// keeps its free pages until it calls this. Reference it weakly: it is null in other builds
    /// and when the program replaces `free`, whose archive member it shares.
    #[cfg(feature = "owned-bitmap-allocator")]
    #[no_mangle]
    pub extern "C" fn __crabc_malloc_idle() {
        crabc_allocator::abi::thread_idle();
    }
}}

// Musl's `src/malloc/calloc.c` object.
static_archive_member! { calloc_source {
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn calloc(count: SizeT, size: SizeT) -> *mut c_void {
        let total = match count.checked_mul(size) {
            Some(value) => value,
            None => {
                cabi_set_allocator_errno(ENOMEM);
                return null_mut();
            }
        };

        // musl's calloc reaches its malloc path after the checked multiplication.
        // In particular, a zero product inherits malloc(0)'s successful, distinct,
        // naturally aligned, freeable object instead of exposing a backend-specific
        // null zero-allocation result through the C ABI.
        if total == 0 {
            return malloc(0);
        }

        // With `malloc` replaced, musl's `calloc` allocates through the public
        // `malloc` and zeroes, so the result belongs to the replacement.
            if cabi_application_malloc_replaced() {
            let allocation = cabi_public_malloc(total);
            if !allocation.is_null() {
                core::ptr::write_bytes(allocation.cast::<u8>(), 0, total);
            }
            return allocation;
        }

        #[cfg(feature = "owned-bitmap-allocator")]
        return crabc_allocator::abi::calloc(1, total);
        // The one-word bin has only word alignment. Keep tiny x86 C
        // calloc results suitable for every fundamental C type, including
        // adjacent live blocks from that bin.
        #[cfg(not(feature = "owned-bitmap-allocator"))]
        if total <= core::mem::size_of::<usize>() {
            return mimalloc_allocation(|| unsafe {
                mimalloc_c::mi_zalloc_aligned(total, MIMALLOC_MALLOC_ALIGNMENT)
            });
        }
        #[cfg(not(feature = "owned-bitmap-allocator"))]
        mimalloc_allocation(|| unsafe { mimalloc_c::mi_zalloc(total) })
    }
}}

// Musl's `src/malloc/realloc.c` object.
static_archive_member! { realloc_source {
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn realloc(ptr: *mut c_void, new_size: SizeT) -> *mut c_void {
        // Musl sends a null input through malloc, so retain this wrapper's
        // explicit 16-byte natural-alignment boundary for realloc(NULL, n).
        // For a live allocation, mallocng may retain the existing object for a
        // zero-sized request; callers may only rely on the non-null result being
        // freeable, not on pointer identity or a particular reuse topology.
        if ptr.is_null() {
            return malloc(new_size);
        }

        // The generic mimalloc reallocator may return a word-aligned shrink
        // result. C realloc must remain suitable for every fundamental C type,
        // including after shrink, so retain the wrapper's natural alignment.
        #[cfg(feature = "owned-bitmap-allocator")]
        // SAFETY: the caller passes a live block and retains ownership only on failure.
        return unsafe { crabc_allocator::abi::realloc(ptr, new_size) };
        #[cfg(not(feature = "owned-bitmap-allocator"))]
        mimalloc_allocation(|| unsafe {
            let reserved = realloc_growth_reserve(mimalloc_c::mi_usable_size(ptr), new_size);
            if reserved > new_size {
                let grown = mimalloc_c::mi_realloc_aligned(ptr, reserved, MIMALLOC_MALLOC_ALIGNMENT);
                if !grown.is_null() {
                    return grown;
                }
                // The old block is whole, so the exact size gets its own try.
            }
            mimalloc_c::mi_realloc_aligned(ptr, new_size, MIMALLOC_MALLOC_ALIGNMENT)
        })
    }
}}

// Musl's `src/malloc/reallocarray.c` object.
static_archive_member! { reallocarray_source {
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn reallocarray(
        ptr: *mut c_void,
        count: SizeT,
        size: SizeT,
    ) -> *mut c_void {
        // Keep musl's checked multiplication outside realloc: on overflow the
        // input allocation stays live and observable, while errno becomes ENOMEM.
        let total = match count.checked_mul(size) {
            Some(value) => value,
            None => {
                cabi_set_allocator_errno(ENOMEM);
                return null_mut();
            }
        };
        realloc(ptr, total)
    }
}}

// Musl's `src/malloc/mallocng/aligned_alloc.c` object.
static_archive_member! { aligned_alloc_source {
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn aligned_alloc(alignment: SizeT, size: SizeT) -> *mut c_void {
        // Once `malloc` is replaced, mallocng's `DISABLE_ALIGNED_ALLOC` refuses
        // after its power-of-two test, so no backend pointer reaches the
        // application's `free`. Musl applies it in dynamic processes only; the
        // x86 static archive refuses too, as the native-shadow libc does,
        // so allocation and public free keep matching ownership.
            if cabi_application_malloc_replaced() {
            let error = if alignment != 0 && !mimalloc_is_power_of_two(alignment) { EINVAL } else { ENOMEM };
            cabi_set_allocator_errno(error);
            return null_mut();
        }
        // musl's `(align & -align) != align` test accepts zero, then normalizes
        // it to its natural allocator alignment. Keep that observable historical
        // behavior without forwarding an invalid zero alignment into mimalloc.
        if alignment == 0 {
            return unsafe { malloc(size) };
        }
        // musl accepts a non-multiple size for aligned_alloc, as does its current
        // mallocng implementation. Validate the remaining power-of-two alignment
        // before entering mimalloc.
        if !mimalloc_is_power_of_two(alignment) {
            cabi_set_allocator_errno(EINVAL);
            return null_mut();
        }
        // Keep mallocng's pre-backend rejection order: after accepting zero and
        // rejecting non-powers, reject a size that would overflow the adjusted
        // allocation and every alignment mallocng cannot encode in its metadata.
        if size > usize::MAX - alignment || alignment >= MUSL_MALLOCNG_MAX_ALIGNMENT {
            cabi_set_allocator_errno(ENOMEM);
            return null_mut();
        }
        // Mallocng raises smaller alignments to its natural allocation unit.
        // Adjacent word-sized backend blocks otherwise need not satisfy the
        // x86 C boundary's sixteen-byte natural alignment.
            let alignment = alignment.max(MIMALLOC_MALLOC_ALIGNMENT);
        #[cfg(feature = "owned-bitmap-allocator")]
        return crabc_allocator::abi::aligned_alloc(alignment, size);
        #[cfg(not(feature = "owned-bitmap-allocator"))]
        mimalloc_allocation(|| unsafe { mimalloc_c::mi_malloc_aligned(size, alignment) })
    }
}}

// Musl's `src/malloc/posix_memalign.c` object.
static_archive_member! { posix_memalign_source {
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn posix_memalign(
        result: *mut *mut c_void,
        alignment: SizeT,
        size: SizeT,
    ) -> c_int {
        // POSIX requires the output pointer to remain untouched on every error.
        if result.is_null() {
            return EINVAL;
        }
        if alignment < core::mem::size_of::<*mut c_void>() {
            // Musl returns EINVAL before calling aligned_alloc here, so errno
            // remains the caller's prior value and the output stays untouched.
            return EINVAL;
        }
        if !mimalloc_is_power_of_two(alignment) {
            // For all remaining invalid alignments musl delegates to
            // aligned_alloc, which publishes EINVAL in the calling thread's
            // errno slot and leaves the output untouched.
            cabi_set_allocator_errno(EINVAL);
            return EINVAL;
        }
        // Musl delegates every remaining case to aligned_alloc, including its
        // checked adjusted-size and maximum-alignment failures. Keep those
        // constraints in one wrapper rather than exposing a backend-specific
        // allocation path through posix_memalign.
        let allocation = aligned_alloc(alignment, size);
        if allocation.is_null() {
            return cabi_allocator_errno();
        }
        result.write(allocation);
        0
    }
}}

// Musl's `src/malloc/memalign.c` object.
static_archive_member! { memalign_source {
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn memalign(alignment: SizeT, size: SizeT) -> *mut c_void {
        // Musl keeps this historical entry as a thin adapter. Its zero-alignment
        // case retains the allocator's ordinary natural-alignment behavior rather
        // than forwarding an invalid alignment to aligned_alloc.
        if alignment == 0 {
            malloc(size)
        } else {
            aligned_alloc(alignment, size)
        }
    }
}}

// Musl's `src/legacy/valloc.c` object.
static_archive_member! { valloc_source {
    #[no_mangle]
    #[inline(never)]
    pub unsafe extern "C" fn valloc(size: SizeT) -> *mut c_void {
        // The Linux/AArch64 and Linux/x86-64 runtimes both
        // select a 4 KiB base page. This legacy adapter changes only allocation
        // alignment; it does not expose page allocation policy.
        memalign(4096, size)
    }
}}
