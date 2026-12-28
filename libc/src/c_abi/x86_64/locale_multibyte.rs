//! Selected static Linux/x86-64 named-locale and multibyte C ABI.
//!
//! This leaf owns one deliberately bounded, stateful C text-runtime core:
//! `setlocale`/`localeconv`, `__ctype_get_mb_cur_max`, and the ordinary C
//! multibyte conversion entries from `<stdlib.h>` and `<wchar.h>`. It retains
//! exactly the named `C`, `POSIX`, and `C.UTF-8` global profile. As in musl's
//! built-in map, only `LC_CTYPE` retains `C.UTF-8`; every other selected
//! category remains `C`. `C` and `POSIX` use musl's byte-to-private-code-unit
//! representation while `C.UTF-8` uses musl's UTF-8 state machine. The global
//! selection has a small atomic lock solely for the named category state and `LC_ALL` result
//! serialization. The owned runtime also resolves empty names through its
//! existing environment owner; the private freestanding artifact does not.
//! Neither selects a locale database, allocator,
//! locale-object allocation, collation, iconv, wide-stream, syscall,
//! loader, CRT, or general stdio boundary.
//!
//! Translation provenance is pinned musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, under musl's MIT license:
//!
//! - `src/locale/setlocale.c`, `src/locale/locale_map.c`, and
//!   `src/locale/localeconv.c` map to the named-global category selection,
//!   CTYPE-only built-in UTF-8 map, and immutable POSIX `lconv` record.
//! - `src/ctype/__ctype_get_mb_cur_max.c` maps to the active CTYPE width.
//! - `src/multibyte/internal.{h,c}`, `mbrtowc.c`, `wcrtomb.c`, `mbrlen.c`,
//!   `mbsinit.c`, `mblen.c`, `mbtowc.c`, `wctomb.c`, `mbsrtowcs.c`,
//!   `wcsrtombs.c`, `mbstowcs.c`, `wcstombs.c`, `btowc.c`, and `wctob.c`
//!   map to the corresponding entries below.
//!
//! Environment-backed `setlocale(category, "")` is selected only by the owned
//! runtime, with `LC_ALL`, category, then `LANG` precedence and a `C.UTF-8`
//! default. `LC_ALL` names follow musl's six-component `;` parser, with every
//! component limited to a profile name or, in the owned runtime, an empty
//! environment request. Arbitrary locale-map names remain unselected. The separate
//! `locale_objects` leaf can override this global CTYPE mode for the selected
//! main/worker Static Initial TLS v1 paths without changing this module's
//! process-global named-category owner. An
//! unsupported name returns null without changing the current named state;
//! the freestanding artifact also rejects empty environment requests.
//! The null-state `mbrtowc` and `mbrlen`
//! paths retain distinct atomic internal state words like musl's distinct
//! static words; callers requiring one logical conversion must supply a
//! caller-owned `mbstate_t`. `setlocale` is not async-signal-safe, so a signal
//! handler must not re-enter it while the interrupted call owns its lock.
//!
//! The `setlocale`/`localeconv` subset of this leaf uses no TLS, locale object,
//! conversion, numeric, time, or stdio entry and must keep the fixed-profile
//! state independent of environment lookup and allocation.

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
)))]
compile_error!("the x86 locale/multibyte leaf requires little-endian Linux/x86-64");

use core::ffi::{c_char, c_int};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU8, Ordering};

use super::errno;
#[cfg(crabc_x86_owned_runtime)]
use super::musl_lock;

const EILSEQ: c_int = 84;

const LC_CTYPE: c_int = 0;
const LC_ALL: c_int = 6;
const LOCALE_CATEGORY_COUNT: usize = 6;
const LC_CTYPE_UTF8_MASK: u8 = 1 << LC_CTYPE;

const MB_RET_ILSEQ: usize = usize::MAX;
const MB_RET_INCOMPLETE: usize = usize::MAX - 1;
const MB_CUR_MAX_C: usize = 1;
const MB_CUR_MAX_UTF8: usize = 4;

const SA: u8 = 0xc2;
const SB: u8 = 0xf4;

// This is musl's `src/multibyte/internal.c` transition table. Its upper
// state bits retain the continuation-byte interval constraints used by OOB.
const BITTAB: [u32; 51] = [
    0xc000_0002, 0xc000_0003, 0xc000_0004, 0xc000_0005, 0xc000_0006, 0xc000_0007,
    0xc000_0008, 0xc000_0009, 0xc000_000a, 0xc000_000b, 0xc000_000c, 0xc000_000d,
    0xc000_000e, 0xc000_000f, 0xc000_0010, 0xc000_0011, 0xc000_0012, 0xc000_0013,
    0xc000_0014, 0xc000_0015, 0xc000_0016, 0xc000_0017, 0xc000_0018, 0xc000_0019,
    0xc000_001a, 0xc000_001b, 0xc000_001c, 0xc000_001d, 0xc000_001e, 0xc000_001f,
    0xb300_0000, 0xc300_0001, 0xc300_0002, 0xc300_0003, 0xc300_0004, 0xc300_0005,
    0xc300_0006, 0xc300_0007, 0xc300_0008, 0xc300_0009, 0xc300_000a, 0xc300_000b,
    0xc300_000c, 0xd300_000d, 0xc300_000e, 0xc300_000f, 0xbb0c_0000, 0xc30c_0001,
    0xc30c_0002, 0xc30c_0003, 0xdb0c_0004,
];

static C_NAME: [u8; 2] = *b"C\0";
static POSIX_NAME: [u8; 6] = *b"POSIX\0";
static UTF8_NAME: [u8; 8] = *b"C.UTF-8\0";

// One C.UTF-8 CTYPE name, five C names, five semicolons, and a terminator.
const LC_ALL_RESULT_BYTES: usize = (UTF8_NAME.len() - 1) + 5 * (C_NAME.len() - 1) + 5 + 1;
static mut LC_ALL_RESULT: [u8; LC_ALL_RESULT_BYTES] = [0; LC_ALL_RESULT_BYTES];
// This stores only the selected LC_CTYPE C.UTF-8 bit. The other five named
// builtin categories are always C, matching musl's `locale_map.c` behavior.
static LOCALE_STATE: AtomicU8 = AtomicU8::new(0);
static LOCALE_LOCK: AtomicI32 = AtomicI32::new(0);

// Musl keeps these two null-state conversion channels independent. Atomic
// storage removes a Rust data race without promising that concurrent callers
// share a meaningful conversion sequence; a caller-owned mbstate_t is the
// selected stateful interface.
static MBRTOWC_INTERNAL_STATE: AtomicU32 = AtomicU32::new(0);
static MBRLEN_INTERNAL_STATE: AtomicU32 = AtomicU32::new(0);

static EMPTY_STRING: [u8; 1] = [0];
static DECIMAL_POINT: [u8; 2] = *b".\0";

/// The public x86 `mbstate_t` layout from `bits/alltypes.h`.
///
/// Musl stores its state machine in only the first opaque word and leaves the
/// second word untouched. C callers must provide one suitably aligned, live
/// `mbstate_t` for the entire conversion sequence and must not race another
/// conversion through the same state object.
#[repr(C)]
pub(super) struct MbState {
    opaque1: u32,
    _opaque2: u32,
}

/// The public x86 `struct lconv` layout from `<locale.h>`.
#[repr(C)]
pub(super) struct Lconv {
    decimal_point: *mut c_char,
    thousands_sep: *mut c_char,
    grouping: *mut c_char,
    int_curr_symbol: *mut c_char,
    currency_symbol: *mut c_char,
    mon_decimal_point: *mut c_char,
    mon_thousands_sep: *mut c_char,
    mon_grouping: *mut c_char,
    positive_sign: *mut c_char,
    negative_sign: *mut c_char,
    int_frac_digits: c_char,
    frac_digits: c_char,
    p_cs_precedes: c_char,
    p_sep_by_space: c_char,
    n_cs_precedes: c_char,
    n_sep_by_space: c_char,
    p_sign_posn: c_char,
    n_sign_posn: c_char,
    int_p_cs_precedes: c_char,
    int_p_sep_by_space: c_char,
    int_n_cs_precedes: c_char,
    int_n_sep_by_space: c_char,
    int_p_sign_posn: c_char,
    int_n_sign_posn: c_char,
}

// Like musl's const `posix_lconv`, this record only refers to immutable
// strings. It is `static mut` solely because the C ABI returns a mutable
// pointer type; Rust never reads or mutates it after initialization.
static mut POSIX_LCONV: Lconv = Lconv {
    decimal_point: DECIMAL_POINT.as_ptr() as *mut c_char,
    thousands_sep: EMPTY_STRING.as_ptr() as *mut c_char,
    grouping: EMPTY_STRING.as_ptr() as *mut c_char,
    int_curr_symbol: EMPTY_STRING.as_ptr() as *mut c_char,
    currency_symbol: EMPTY_STRING.as_ptr() as *mut c_char,
    mon_decimal_point: EMPTY_STRING.as_ptr() as *mut c_char,
    mon_thousands_sep: EMPTY_STRING.as_ptr() as *mut c_char,
    mon_grouping: EMPTY_STRING.as_ptr() as *mut c_char,
    positive_sign: EMPTY_STRING.as_ptr() as *mut c_char,
    negative_sign: EMPTY_STRING.as_ptr() as *mut c_char,
    int_frac_digits: c_char::MAX,
    frac_digits: c_char::MAX,
    p_cs_precedes: c_char::MAX,
    p_sep_by_space: c_char::MAX,
    n_cs_precedes: c_char::MAX,
    n_sep_by_space: c_char::MAX,
    p_sign_posn: c_char::MAX,
    n_sign_posn: c_char::MAX,
    int_p_cs_precedes: c_char::MAX,
    int_p_sep_by_space: c_char::MAX,
    int_n_cs_precedes: c_char::MAX,
    int_n_sep_by_space: c_char::MAX,
    int_p_sign_posn: c_char::MAX,
    int_n_sign_posn: c_char::MAX,
};

#[derive(Clone, Copy)]
struct DecodeOutcome {
    result: usize,
    next_state: u32,
    wide: c_int,
    writes_wide: bool,
    error: bool,
}

#[inline]
pub(super) fn locale_ctype_is_utf8() -> bool {
    super::locale_objects::current_ctype_override().unwrap_or_else(global_ctype_is_utf8)
}

/// Read the process-global named LC_CTYPE mode for locale-object snapshots.
#[inline]
pub(super) fn global_ctype_is_utf8() -> bool {
    LOCALE_STATE.load(Ordering::Acquire) & (1 << LC_CTYPE) != 0
}

#[inline]
fn codeunit(byte: u8) -> c_int {
    0xdfff & c_int::from(byte as i8)
}

#[inline]
fn is_codeunit(wide: u32) -> bool {
    wide.wrapping_sub(0xdf80) < 0x80
}

#[inline]
fn mb_oob(state: u32, byte: u8) -> u32 {
    let bucket = u32::from(byte >> 3);
    (bucket.wrapping_sub(0x10) | bucket.wrapping_add((state as i32 >> 26) as u32)) & !7
}

/// Take the lock as musl's `__locale_lockptr`. The fixed locale profile outside
/// the owned runtime makes no system calls, so it spins instead of waiting.
#[inline]
fn lock_locale() {
    #[cfg(crabc_x86_owned_runtime)]
    musl_lock::lock(&LOCALE_LOCK);
    #[cfg(not(crabc_x86_owned_runtime))]
    while LOCALE_LOCK
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline]
fn unlock_locale() {
    #[cfg(crabc_x86_owned_runtime)]
    musl_lock::unlock(&LOCALE_LOCK);
    #[cfg(not(crabc_x86_owned_runtime))]
    LOCALE_LOCK.store(0, Ordering::Release);
}

/// Acquire the locale lock before raw `fork`, in musl's order.
///
/// # Safety
/// The caller makes exactly one matching parent/error or child completion
/// before user callbacks resume.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn pthread_fork_prepare() {
    lock_locale();
}

/// Release the locale lock in the original process after raw `fork`.
///
/// # Safety
/// Completes one preceding `pthread_fork_prepare` in the parent or on failure.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn pthread_fork_parent() {
    unlock_locale();
}

/// Clear the copied locale lock in the sole `fork` child. The locale survives.
///
/// # Safety
/// Runs once after the matching prepared raw fork, before user callbacks.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn pthread_fork_child() {
    LOCALE_LOCK.store(0, Ordering::Relaxed);
}

#[inline]
unsafe fn read_state(state: *const MbState) -> u32 {
    // SAFETY: the C caller supplies one readable, properly aligned mbstate_t.
    unsafe { core::ptr::read(state.cast::<u32>()) }
}

#[inline]
unsafe fn write_state(state: *mut MbState, value: u32) {
    // SAFETY: the C caller supplies one writable, properly aligned mbstate_t.
    unsafe { core::ptr::write(state.cast::<u32>(), value) };
}

#[inline]
unsafe fn c_string_equal(value: *const c_char, expected: &[u8]) -> bool {
    for (index, expected_byte) in expected.iter().enumerate() {
        // SAFETY: C string arguments must remain readable through their NUL.
        if unsafe { core::ptr::read(value.cast::<u8>().add(index)) } != *expected_byte {
            return false;
        }
    }
    true
}

#[inline]
unsafe fn named_locale_mode(name: *const c_char) -> Option<bool> {
    if unsafe { c_string_equal(name, &C_NAME) } || unsafe { c_string_equal(name, &POSIX_NAME) } {
        Some(false)
    } else if unsafe { c_string_equal(name, &UTF8_NAME) } {
        Some(true)
    } else {
        None
    }
}

/// Musl's `LOCALE_NAME_MAX`: a longer `LC_ALL` component is not copied.
const LOCALE_NAME_MAX: usize = 23;

/// Resolve one `LC_ALL` component of `length` bytes at `component`.
///
/// Returns the category's C.UTF-8 mode, or `None` for a name outside the
/// fixed profile. An empty component is musl's environment request; only the
/// owned runtime has an environment owner to resolve it.
unsafe fn locale_component_mode(category: usize, component: *const u8, length: usize) -> Option<bool> {
    if length == 0 {
        #[cfg(crabc_x86_owned_runtime)]
        // SAFETY: category is below LC_ALL; the public setlocale contract
        // excludes concurrent environment mutation.
        return unsafe { environment_locale_mode(category as c_int) };
        #[cfg(not(crabc_x86_owned_runtime))]
        return None;
    }
    for (utf8, name) in [(false, &C_NAME[..]), (false, &POSIX_NAME[..]), (true, &UTF8_NAME[..])] {
        let bytes = &name[..name.len() - 1];
        if bytes.len() == length
            // SAFETY: the caller measured `length` readable bytes before the
            // component's `;` or NUL delimiter.
            && bytes.iter().enumerate().all(|(index, byte)| unsafe { core::ptr::read(component.add(index)) } == *byte)
        {
            return Some(utf8);
        }
    }
    None
}

/// Parse an `LC_ALL` name with musl `setlocale.c`'s six-component rule.
///
/// Components are separated by `;`. Once the name is exhausted, each later
/// category reuses the last component, so a plain `C.UTF-8` selects every
/// category and `C.UTF-8;C` selects C for the other five; components after
/// the sixth are ignored. Musl's builtin C.UTF-8 map affects only LC_CTYPE,
/// so only component 0 can set the UTF-8 bit. Every component must be a
/// profile name (or, in the owned runtime, an empty environment request);
/// musl's fallback of copying no over-long component is an unsupported name
/// here. The state is published only after all six components resolve.
unsafe fn parse_all_locale_state(name: *const c_char) -> Option<u8> {
    let mut cursor = name.cast::<u8>();
    let mut state = 0u8;
    for category in 0..LOCALE_CATEGORY_COUNT {
        let mut end = 0usize;
        // SAFETY: the caller's C string is readable through its NUL.
        while !matches!(unsafe { core::ptr::read(cursor.add(end)) }, 0 | b';') {
            end += 1;
        }
        if end > LOCALE_NAME_MAX {
            return None;
        }
        // SAFETY: `cursor` has `end` readable bytes before its delimiter.
        let utf8 = unsafe { locale_component_mode(category, cursor, end) }?;
        // SAFETY: `end` indexes the delimiter just read above. At the NUL,
        // musl's `p` stays put and later categories reparse this component.
        if unsafe { core::ptr::read(cursor.add(end)) } == b';' {
            // SAFETY: the byte after a `;` belongs to the same C string.
            cursor = unsafe { cursor.add(end + 1) };
        }
        if category == LC_CTYPE as usize && utf8 {
            state |= LC_CTYPE_UTF8_MASK;
        }
    }
    Some(state)
}

#[inline]
fn locale_name(utf8: bool) -> *mut c_char {
    if utf8 {
        UTF8_NAME.as_ptr() as *mut c_char
    } else {
        C_NAME.as_ptr() as *mut c_char
    }
}

unsafe fn serialize_all_locale_state(state: u8) -> *mut c_char {
    let mut output = core::ptr::addr_of_mut!(LC_ALL_RESULT).cast::<u8>();
    for category in 0..LOCALE_CATEGORY_COUNT {
        let name = if category == LC_CTYPE as usize && state & LC_CTYPE_UTF8_MASK != 0 {
            &UTF8_NAME[..UTF8_NAME.len() - 1]
        } else {
            &C_NAME[..C_NAME.len() - 1]
        };
        for byte in name {
            // SAFETY: LC_ALL_RESULT is sized for one C.UTF-8 name, five C
            // names, all five separators, and its final NUL; the locale lock
            // owns writes.
            unsafe { core::ptr::write(output, *byte) };
            output = unsafe { output.add(1) };
        }
        if category + 1 != LOCALE_CATEGORY_COUNT {
            // SAFETY: the fixed result buffer has room for every separator.
            unsafe { core::ptr::write(output, b';') };
            output = unsafe { output.add(1) };
        }
    }
    // SAFETY: the fixed serialization length leaves this one terminator byte.
    unsafe { core::ptr::write(output, 0) };
    core::ptr::addr_of_mut!(LC_ALL_RESULT).cast::<c_char>()
}

unsafe fn query_locale_locked(category: c_int, state: u8) -> *mut c_char {
    if category == LC_ALL {
        if state == 0 {
            locale_name(false)
        } else {
            // SAFETY: setlocale's mutex owns the reusable mixed-category
            // result buffer until this call returns, matching musl's buffer.
            unsafe { serialize_all_locale_state(state) }
        }
    } else {
        locale_name(category == LC_CTYPE && state & LC_CTYPE_UTF8_MASK != 0)
    }
}

unsafe fn setlocale_locked(category: c_int, name: *const c_char) -> *mut c_char {
    let current = LOCALE_STATE.load(Ordering::Relaxed);
    if name.is_null() {
        // SAFETY: category was range-checked by the public entry point.
        return unsafe { query_locale_locked(category, current) };
    }

    #[cfg(crabc_x86_owned_runtime)]
    if unsafe { *name } == 0 {
        let categories = if category == LC_ALL { 0..LC_ALL } else { category..category + 1 };
        let mut next = current;
        for selected in categories {
            // Resolve every requested category before publishing any change.
            let Some(utf8) = (unsafe { environment_locale_mode(selected) }) else {
                return core::ptr::null_mut();
            };
            if selected == LC_CTYPE {
                next = if utf8 { LC_CTYPE_UTF8_MASK } else { 0 };
            }
        }
        LOCALE_STATE.store(next, Ordering::Release);
        return unsafe { query_locale_locked(category, next) };
    }

    let next = if category == LC_ALL {
        // SAFETY: name is a caller-owned NUL-terminated C string.
        match unsafe { parse_all_locale_state(name) } {
            Some(next) => next,
            None => return core::ptr::null_mut(),
        }
    } else {
        // SAFETY: name is a caller-owned NUL-terminated C string.
        let utf8 = match unsafe { named_locale_mode(name) } {
            Some(utf8) => utf8,
            None => return core::ptr::null_mut(),
        };
        if category == LC_CTYPE && utf8 {
            current | LC_CTYPE_UTF8_MASK
        } else if category == LC_CTYPE {
            current & !LC_CTYPE_UTF8_MASK
        } else {
            current
        }
    };

    LOCALE_STATE.store(next, Ordering::Release);
    // SAFETY: category was range-checked by the public entry point.
    unsafe { query_locale_locked(category, next) }
}

/// Resolve one built-in category through musl `locale_map.c`'s environment
/// precedence. Empty variables are skipped; an absent selection defaults to
/// C.UTF-8. Unsupported names fail within this project's fixed locale profile.
/// The owned runtime already provides the environment owner; private
/// freestanding locale artifacts keep their original dependency boundary.
///
/// The caller supplies a category in 0..6 and excludes concurrent environment
/// mutation for the borrowed getenv values, as required by that C interface.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn environment_locale_mode(category: c_int) -> Option<bool> {
    const CATEGORY_NAMES: [&[u8]; 6] = [
        b"LC_CTYPE\0", b"LC_NUMERIC\0", b"LC_TIME\0",
        b"LC_COLLATE\0", b"LC_MONETARY\0", b"LC_MESSAGES\0",
    ];
    for variable in [b"LC_ALL\0".as_slice(), CATEGORY_NAMES[category as usize], b"LANG\0".as_slice()] {
        let value = unsafe { super::environment::getenv(variable.as_ptr().cast()) };
        if !value.is_null() && unsafe { *value } != 0 {
            return unsafe { named_locale_mode(value) };
        }
    }
    Some(true)
}

// Musl's `src/locale/setlocale.c` object.
static_archive_member! { setlocale_source {
    /// Select or query the bounded global C/POSIX/C.UTF-8 category state.
    ///
    /// `locale` must be null or a readable NUL-terminated C string. A non-null
    /// name accepts only `C`, `POSIX`, and `C.UTF-8`; for `LC_ALL` it may also be
    /// musl's `;`-separated per-category list of those names. The pinned
    /// built-in `C.UTF-8` map affects `LC_CTYPE` alone, so a global selection
    /// serializes as `C.UTF-8;C;C;C;C;C`. In the owned runtime an empty name
    /// resolves supported names from the environment; the freestanding artifact
    /// rejects that request. Arbitrary locale-map names remain unsupported.
    /// The returned pointer is libc-owned and may be overwritten by a later call.
    ///
    /// # Safety
    ///
    /// `locale` must be null or point to a readable NUL-terminated string. Exclude
    /// concurrent environment mutation during an environment-backed selection.
    /// Do not read a returned mixed-category buffer while another call changes it.
    #[no_mangle]
    pub unsafe extern "C" fn setlocale(category: c_int, locale: *const c_char) -> *mut c_char {
        if !(LC_CTYPE..=LC_ALL).contains(&category) {
            return core::ptr::null_mut();
        }
        lock_locale();
        // SAFETY: the public caller contract supplies the C string if non-null;
        // the lock owns the global state and mixed-result buffer.
        let result = unsafe { setlocale_locked(category, locale) };
        unlock_locale();
        result
    }
}}

// Musl's `src/locale/localeconv.c` object.
static_archive_member! { localeconv_source {
    /// Return musl's immutable POSIX numeric/monetary locale record.
    #[no_mangle]
    pub unsafe extern "C" fn localeconv() -> *mut Lconv {
        core::ptr::addr_of_mut!(POSIX_LCONV)
    }
}}

// Musl's `src/ctype/__ctype_get_mb_cur_max.c` object.
static_archive_member! { __ctype_get_mb_cur_max_source {
    /// Return the active CTYPE maximum multibyte sequence width.
    #[no_mangle]
    pub extern "C" fn __ctype_get_mb_cur_max() -> usize {
        if locale_ctype_is_utf8() {
            MB_CUR_MAX_UTF8
        } else {
            MB_CUR_MAX_C
        }
    }
}}

/// Decode one C-locale code unit or UTF-8 code point with musl's state shape.
///
/// No Rust reference is formed from the caller's source. The result carries
/// exactly the state and errno decision; public wrappers own the specific
/// caller/internal state channel and optional output write.
unsafe fn decode_mbrtowc(current: u32, source: *const c_char, count: usize, utf8: bool) -> DecodeOutcome {
    let mut state = current;
    let mut cursor = source.cast::<u8>();
    let original_count = count;
    let mut remaining = count;

    if cursor.is_null() {
        return if state != 0 {
            DecodeOutcome {
                result: MB_RET_ILSEQ,
                next_state: 0,
                wide: 0,
                writes_wide: false,
                error: true,
            }
        } else {
            DecodeOutcome {
                result: 0,
                next_state: 0,
                wide: 0,
                writes_wide: false,
                error: false,
            }
        };
    }
    if remaining == 0 {
        return DecodeOutcome {
            result: MB_RET_INCOMPLETE,
            next_state: state,
            wide: 0,
            writes_wide: false,
            error: false,
        };
    }

    if state == 0 {
        // SAFETY: count is nonzero and the C API promises the first source
        // byte is readable.
        let first = unsafe { core::ptr::read(cursor) };
        if first < 0x80 {
            return DecodeOutcome {
                result: usize::from(first != 0),
                next_state: 0,
                wide: c_int::from(first),
                writes_wide: true,
                error: false,
            };
        }
        if !utf8 {
            return DecodeOutcome {
                result: 1,
                next_state: 0,
                wide: codeunit(first),
                writes_wide: true,
                error: false,
            };
        }
        if first.wrapping_sub(SA) > SB - SA {
            return DecodeOutcome {
                result: MB_RET_ILSEQ,
                next_state: 0,
                wide: 0,
                writes_wide: false,
                error: true,
            };
        }
        state = BITTAB[usize::from(first - SA)];
        // SAFETY: the lead byte was readable and remaining had at least one.
        cursor = unsafe { cursor.add(1) };
        remaining -= 1;
    }

    if remaining != 0 {
        // SAFETY: remaining nonzero means this continuation candidate is
        // readable under the C API's byte-count contract.
        if mb_oob(state, unsafe { core::ptr::read(cursor) }) != 0 {
            return DecodeOutcome {
                result: MB_RET_ILSEQ,
                next_state: 0,
                wide: 0,
                writes_wide: false,
                error: true,
            };
        }
        loop {
            // SAFETY: the loop consumes only bytes covered by remaining.
            let byte = unsafe { core::ptr::read(cursor) };
            state = (state << 6) | u32::from(byte.wrapping_sub(0x80));
            cursor = unsafe { cursor.add(1) };
            remaining -= 1;
            if state & (1 << 31) == 0 {
                return DecodeOutcome {
                    result: original_count - remaining,
                    next_state: 0,
                    wide: state as c_int,
                    writes_wide: true,
                    error: false,
                };
            }
            if remaining == 0 {
                break;
            }
            // SAFETY: remaining is nonzero, so this next continuation byte
            // belongs to the supplied byte-count range.
            if unsafe { core::ptr::read(cursor) }.wrapping_sub(0x80) >= 0x40 {
                return DecodeOutcome {
                    result: MB_RET_ILSEQ,
                    next_state: 0,
                    wide: 0,
                    writes_wide: false,
                    error: true,
                };
            }
        }
    }

    DecodeOutcome {
        result: MB_RET_INCOMPLETE,
        next_state: state,
        wide: 0,
        writes_wide: false,
        error: false,
    }
}

/// One UTF-8 decode from the initial conversion state, as musl's `iconv`
/// obtains it through `mbrtowc` with a fresh local `mbstate_t`.
pub(super) enum Utf8Decode {
    /// A complete scalar and the number of bytes it consumed.
    Scalar(u32, usize),
    /// A lead or available continuation byte is invalid (`EILSEQ`).
    Invalid,
    /// Every available byte is a valid prefix of a longer sequence (`EINVAL`).
    Incomplete,
}

/// Decode one non-ASCII UTF-8 sequence with musl's `mbrtowc` transition
/// table, which rejects an invalid available continuation byte before it
/// reports an incomplete tail.
///
/// # Safety
///
/// `source` must be readable for `count` bytes, and `count` must be nonzero.
pub(super) unsafe fn decode_utf8_initial(source: *const u8, count: usize) -> Utf8Decode {
    // SAFETY: forwarded caller contract; a zero initial state needs no
    // mbstate_t storage and the outcome is not published anywhere.
    let outcome = unsafe { decode_mbrtowc(0, source.cast(), count, true) };
    if outcome.error {
        Utf8Decode::Invalid
    } else if outcome.result == MB_RET_INCOMPLETE {
        Utf8Decode::Incomplete
    } else {
        Utf8Decode::Scalar(outcome.wide as u32, outcome.result)
    }
}

#[inline]
unsafe fn publish_decode_state(state: *mut MbState, internal: &AtomicU32, value: u32) {
    if state.is_null() {
        internal.store(value, Ordering::Release);
    } else {
        // SAFETY: the public C caller supplied writable mbstate_t storage.
        unsafe { write_state(state, value) };
    }
}

#[inline]
unsafe fn load_decode_state(state: *const MbState, internal: &AtomicU32) -> u32 {
    if state.is_null() {
        internal.load(Ordering::Acquire)
    } else {
        // SAFETY: the public C caller supplied readable mbstate_t storage.
        unsafe { read_state(state) }
    }
}

// Musl's `src/multibyte/mbrtowc.c` object.
static_archive_member! { mbrtowc_source {
    /// Decode one multibyte sequence while retaining its supplied conversion state.
    ///
    /// `source` must be null or readable for `count` bytes; `wide`, when non-null,
    /// must point to writable x86 `wchar_t` storage; and `state`, when non-null,
    /// must point to initialized writable x86 `mbstate_t` storage. The null-state
    /// channel is intentionally distinct from `mbrlen`'s channel.
    #[no_mangle]
    pub unsafe extern "C" fn mbrtowc(
        wide: *mut c_int,
        source: *const c_char,
        count: usize,
        state: *mut MbState,
    ) -> usize {
        // SAFETY: state is null or a caller-owned mbstate_t under this API's C
        // object/lifetime contract.
        let current = unsafe { load_decode_state(state, &MBRTOWC_INTERNAL_STATE) };
        let outcome = unsafe { decode_mbrtowc(current, source, count, locale_ctype_is_utf8()) };
        // SAFETY: same state-storage contract as above.
        unsafe { publish_decode_state(state, &MBRTOWC_INTERNAL_STATE, outcome.next_state) };
        if outcome.error {
            // SAFETY: mbrtowc's EILSEQ result belongs to the calling C thread.
            unsafe { errno::set_errno(EILSEQ) };
        }
        if outcome.writes_wide && !wide.is_null() {
            // SAFETY: the C caller supplied writable wchar_t storage; x86
            // wchar_t is the same 32-bit signed ABI as c_int.
            unsafe { core::ptr::write(wide, outcome.wide) };
        }
        outcome.result
    }
}}

// FILE orientation snapshots only the fixed-profile CTYPE choice, not a
// mutable locale object. The held caller owns state/output; wide FILE wrappers
// also scope the thread locale so callbacks retain source observations.
#[cfg(crabc_x86_owned_runtime)]
pub(super) unsafe fn decode_for_stream(wide: *mut c_int, source: *const c_char,
    count: usize, state: &mut u32, utf8: bool, legacy: bool) -> usize {
    let outcome = unsafe { decode_mbrtowc(*state, source, count, utf8) };
    *state = outcome.next_state;
    if outcome.error || legacy && outcome.result == MB_RET_INCOMPLETE {
        unsafe { errno::set_errno(EILSEQ); }
        return MB_RET_ILSEQ;
    }
    if outcome.writes_wide && !wide.is_null() { unsafe { wide.write(outcome.wide); } }
    outcome.result
}

// Musl's `src/multibyte/wcrtomb.c` object.
static_archive_member! { wcrtomb_source {
    /// Encode one C-locale code unit or UTF-8 code point.
    ///
    /// `destination`, when non-null, must have room for four bytes. Musl ignores
    /// its `mbstate_t` argument because both selected encodings are stateless for
    /// output; this translation retains that ABI shape without modifying it.
    #[no_mangle]
    pub unsafe extern "C" fn wcrtomb(
        destination: *mut c_char,
        wide: c_int,
        _state: *mut MbState,
    ) -> usize {
        unsafe { encode_for_locale(destination, wide, locale_ctype_is_utf8()) }
    }
}}

// Shared source wcrtomb kernel: public conversions use current CTYPE while
// oriented FILE callers supply their immutable fixed-profile snapshot.
pub(super) unsafe fn encode_for_locale(destination: *mut c_char, wide: c_int, utf8: bool) -> usize {
    if destination.is_null() {
        return 1;
    }
    let wide_unsigned = wide as u32;
    if wide_unsigned < 0x80 {
        // SAFETY: caller supplied a writable destination byte.
        unsafe { core::ptr::write(destination, wide as c_char) };
        return 1;
    }
    if !utf8 {
        if !is_codeunit(wide_unsigned) {
            // SAFETY: this C conversion error belongs to the calling thread.
            unsafe { errno::set_errno(EILSEQ) };
            return MB_RET_ILSEQ;
        }
        // SAFETY: caller supplied a writable destination byte.
        unsafe { core::ptr::write(destination, wide as c_char) };
        return 1;
    }
    if wide_unsigned < 0x800 {
        // SAFETY: caller supplied room for the selected maximum of four bytes.
        unsafe {
            core::ptr::write(destination, (0xc0 | (wide_unsigned >> 6)) as c_char);
            core::ptr::write(destination.add(1), (0x80 | (wide_unsigned & 0x3f)) as c_char);
        }
        return 2;
    }
    if wide_unsigned < 0xd800 || wide_unsigned.wrapping_sub(0xe000) < 0x2000 {
        // SAFETY: caller supplied room for the selected maximum of four bytes.
        unsafe {
            core::ptr::write(destination, (0xe0 | (wide_unsigned >> 12)) as c_char);
            core::ptr::write(destination.add(1), (0x80 | ((wide_unsigned >> 6) & 0x3f)) as c_char);
            core::ptr::write(destination.add(2), (0x80 | (wide_unsigned & 0x3f)) as c_char);
        }
        return 3;
    }
    if wide_unsigned.wrapping_sub(0x10000) < 0x100000 {
        // SAFETY: caller supplied room for the selected maximum of four bytes.
        unsafe {
            core::ptr::write(destination, (0xf0 | (wide_unsigned >> 18)) as c_char);
            core::ptr::write(destination.add(1), (0x80 | ((wide_unsigned >> 12) & 0x3f)) as c_char);
            core::ptr::write(destination.add(2), (0x80 | ((wide_unsigned >> 6) & 0x3f)) as c_char);
            core::ptr::write(destination.add(3), (0x80 | (wide_unsigned & 0x3f)) as c_char);
        }
        return 4;
    }
    // SAFETY: this C conversion error belongs to the calling thread.
    unsafe { errno::set_errno(EILSEQ) };
    MB_RET_ILSEQ
}

// Musl's `src/multibyte/mbsinit.c` object.
static_archive_member! { mbsinit_source {
    /// Report whether a supplied multibyte state is in its initial state.
    ///
    /// A non-null `state` must point to initialized readable x86 `mbstate_t`
    /// storage.
    #[no_mangle]
    pub unsafe extern "C" fn mbsinit(state: *const MbState) -> c_int {
        if state.is_null() {
            1
        } else {
            // SAFETY: the caller supplied readable mbstate_t storage.
            (unsafe { read_state(state) } == 0) as c_int
        }
    }
}}

// Musl's `src/multibyte/mbtowc.c` object.
static_archive_member! { mbtowc_source {
    /// Decode one multibyte sequence without retaining a caller-visible state.
    ///
    /// `source` must be null or readable for `count` bytes, and a non-null `wide`
    /// must point to writable x86 `wchar_t` storage.
    #[no_mangle]
    pub unsafe extern "C" fn mbtowc(
        wide: *mut c_int,
        source: *const c_char,
        count: usize,
    ) -> c_int {
        if source.is_null() {
            return 0;
        }
        let outcome = unsafe { decode_mbrtowc(0, source, count, locale_ctype_is_utf8()) };
        if outcome.error || outcome.result == MB_RET_INCOMPLETE {
            // Unlike mbrtowc, musl's legacy mbtowc reports an incomplete input as
            // EILSEQ/-1 rather than the restartable -2 result.
            if !outcome.error {
                // SAFETY: this legacy conversion failure belongs to this thread.
                unsafe { errno::set_errno(EILSEQ) };
            } else {
                // SAFETY: decode_mbrtowc identified a malformed byte sequence.
                unsafe { errno::set_errno(EILSEQ) };
            }
            return -1;
        }
        if outcome.writes_wide && !wide.is_null() {
            // SAFETY: caller supplied writable wchar_t storage when non-null.
            unsafe { core::ptr::write(wide, outcome.wide) };
        }
        outcome.result as c_int
    }
}}

// Musl's `src/multibyte/mbrlen.c` object.
static_archive_member! { mbrlen_source {
    /// Decode one multibyte sequence through mbrtowc's distinct internal channel.
    ///
    /// `source` must be null or readable for `count` bytes. A non-null `state`
    /// must point to initialized writable x86 `mbstate_t` storage.
    #[no_mangle]
    pub unsafe extern "C" fn mbrlen(
        source: *const c_char,
        count: usize,
        state: *mut MbState,
    ) -> usize {
        // SAFETY: state is null or a caller-owned mbstate_t under the C API.
        let current = unsafe { load_decode_state(state, &MBRLEN_INTERNAL_STATE) };
        let outcome = unsafe { decode_mbrtowc(current, source, count, locale_ctype_is_utf8()) };
        // SAFETY: same state-storage contract as above.
        unsafe { publish_decode_state(state, &MBRLEN_INTERNAL_STATE, outcome.next_state) };
        if outcome.error {
            // SAFETY: mbrlen inherits mbrtowc's EILSEQ publication.
            unsafe { errno::set_errno(EILSEQ) };
        }
        outcome.result
    }
}}

// Musl's `src/multibyte/mblen.c` object.
static_archive_member! { mblen_source {
    /// Legacy mblen adapter over musl's stateless mbtowc route.
    ///
    /// `source` must be null or readable for `count` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn mblen(source: *const c_char, count: usize) -> c_int {
        unsafe { mbtowc(core::ptr::null_mut(), source, count) }
    }
}}

// Musl's `src/multibyte/wctomb.c` object.
static_archive_member! { wctomb_source {
    /// Legacy wctomb adapter over the selected stateless output route.
    ///
    /// A non-null `destination` must point to writable storage for four bytes.
    #[no_mangle]
    pub unsafe extern "C" fn wctomb(destination: *mut c_char, wide: c_int) -> c_int {
        if destination.is_null() {
            return 0;
        }
        let result = unsafe { wcrtomb(destination, wide, core::ptr::null_mut()) };
        if result == MB_RET_ILSEQ {
            -1
        } else {
            result as c_int
        }
    }
}}

#[inline]
unsafe fn c_string_len(source: *const u8) -> usize {
    let mut cursor = source;
    let mut length = 0usize;
    // SAFETY: C string callers supply a readable terminating NUL byte.
    while unsafe { core::ptr::read(cursor) } != 0 {
        cursor = unsafe { cursor.add(1) };
        length = length.wrapping_add(1);
    }
    length
}

// Musl's `src/multibyte/mbsrtowcs.c` object.
static_archive_member! { mbsrtowcs_source {
    /// Convert a NUL-terminated multibyte string into wide characters.
    ///
    /// `source` must point to a live writable pointer to a readable NUL-terminated
    /// C string. When `destination` is non-null it must hold `count` wide slots.
    /// `state` must be null or point to initialized writable x86 `mbstate_t`
    /// storage.
    /// A non-null destination with zero capacity converts nothing and preserves
    /// source, state, output, and errno, including a pending UTF-8 character.
    /// Positive-capacity resumed errors retain musl's one-byte source rewind;
    /// callers must retain the original backing object before dereferencing that
    /// diagnostic cursor. Null-state conversions use no hidden state, as in musl.
    #[no_mangle]
    pub unsafe extern "C" fn mbsrtowcs(
        destination: *mut c_int,
        source: *mut *const c_char,
        count: usize,
        state: *mut MbState,
    ) -> usize {
        // Stop before reading input or clearing a pending state when no wide
        // slot is available. Musl's resume label precedes its capacity check;
        // this boundary preserves the output limit and the resumable sequence.
        if !destination.is_null() && count == 0 {
            return 0;
        }
        // SAFETY: source is a caller-owned readable pointer-to-pointer object.
        let mut cursor = unsafe { core::ptr::read(source) }.cast::<u8>();
        let utf8_now = locale_ctype_is_utf8();
        let initial_state = if state.is_null() {
            0
        } else {
            // SAFETY: the caller supplied readable mbstate_t storage.
            unsafe { read_state(state) }
        };
        // Musl resumes a pre-existing state before inspecting the current locale.
        // After that resume label it remains on its UTF-8 path for this call.
        let force_utf8 = initial_state != 0;

        if destination.is_null() {
            if initial_state == 0 && !utf8_now {
                // SAFETY: source is a valid NUL-terminated C byte string.
                return unsafe { c_string_len(cursor) };
            }

            let mut produced = 0usize;
            let mut pending = initial_state;
            loop {
                // A zero state followed by NUL terminates the input. A pending
                // state treats that NUL as an invalid continuation just like musl.
                if pending == 0 {
                    // SAFETY: source is a readable NUL-terminated C string.
                    let first = unsafe { core::ptr::read(cursor) };
                    if first == 0 {
                        return produced;
                    }
                    if !utf8_now && !force_utf8 {
                        cursor = unsafe { cursor.add(1) };
                        produced = produced.wrapping_add(1);
                        continue;
                    }
                }
                let outcome = unsafe { decode_mbrtowc(pending, cursor.cast(), 4, true) };
                if outcome.error || outcome.result == MB_RET_INCOMPLETE {
                    // SAFETY: mbsrtowcs reports malformed or incomplete input as
                    // EILSEQ; count mode leaves source and caller state untouched.
                    unsafe { errno::set_errno(EILSEQ) };
                    return MB_RET_ILSEQ;
                }
                cursor = unsafe { cursor.add(outcome.result) };
                produced = produced.wrapping_add(1);
                pending = 0;
            }
        }

        let initial_count = count;
        let mut remaining = count;
        let mut output = destination;
        let mut pending = initial_state;
        if pending != 0 {
            // Musl clears a caller state before its output-producing resume path.
            // SAFETY: state is non-null because pending came from it.
            unsafe { write_state(state, 0) };
        }

        loop {
            if pending == 0 {
                if remaining == 0 {
                    // SAFETY: caller supplied a writable source pointer object.
                    unsafe { core::ptr::write(source, cursor.cast()) };
                    return initial_count;
                }
                // SAFETY: source is a readable NUL-terminated C string.
                let first = unsafe { core::ptr::read(cursor) };
                if first == 0 {
                    // SAFETY: destination has at least one slot because remaining
                    // is nonzero, and source is the caller's writable pointer.
                    unsafe {
                        core::ptr::write(output, 0);
                        core::ptr::write(source, core::ptr::null());
                    }
                    return initial_count - remaining;
                }
                if !utf8_now && !force_utf8 {
                    // SAFETY: destination has one remaining slot and cursor has
                    // one readable non-NUL source byte.
                    unsafe { core::ptr::write(output, codeunit(first)) };
                    output = unsafe { output.add(1) };
                    cursor = unsafe { cursor.add(1) };
                    remaining -= 1;
                    continue;
                }
            }

            let outcome = unsafe { decode_mbrtowc(pending, cursor.cast(), 4, true) };
            if outcome.error || outcome.result == MB_RET_INCOMPLETE {
                let error_source = if pending != 0 {
                    // The initial pending byte was consumed by a prior call.
                    // Musl backs up one byte from this call's starting source
                    // regardless of which continuation failed. Forming a raw
                    // address without dereferencing permits a disjoint tail.
                    cursor.wrapping_sub(1).cast()
                } else {
                    cursor.cast()
                };
                // SAFETY: malformed input belongs to this C thread, and source
                // points to the caller's writable pointer object.
                unsafe {
                    errno::set_errno(EILSEQ);
                    core::ptr::write(source, error_source);
                }
                return MB_RET_ILSEQ;
            }
            // SAFETY: the capacity check precedes both initial-state decoding
            // and a pending resume, so one wchar_t slot remains available.
            unsafe { core::ptr::write(output, outcome.wide) };
            output = unsafe { output.add(1) };
            cursor = unsafe { cursor.add(outcome.result) };
            remaining -= 1;
            pending = 0;
        }
    }
}}

// Musl's `src/multibyte/wcsrtombs.c` object.
static_archive_member! { wcsrtombs_source {
    /// Convert a NUL-terminated wide string into multibyte bytes.
    ///
    /// `source` must point to a live writable pointer to a readable terminated x86
    /// `wchar_t` sequence. A non-null destination must hold `count` bytes. Musl
    /// ignores its mbstate_t argument for this stateless output conversion. As in
    /// musl's `wcsrtombs.c`, an output conversion advances `*source` per element:
    /// an unencodable element returns `(size_t)-1` with `*source` naming it, while
    /// the null-destination count mode never writes `*source`.
    #[no_mangle]
    pub unsafe extern "C" fn wcsrtombs(
        destination: *mut c_char,
        source: *mut *const c_int,
        count: usize,
        _state: *mut MbState,
    ) -> usize {
        // SAFETY: source is a caller-owned readable pointer-to-pointer object.
        let mut cursor = unsafe { core::ptr::read(source) };

        if destination.is_null() {
            let mut total = 0usize;
            loop {
                // SAFETY: source points through a NUL-terminated wide sequence.
                let wide = unsafe { core::ptr::read(cursor) };
                if wide == 0 {
                    return total;
                }
                if (wide as u32) >= 0x80 {
                    let mut bytes = [0 as c_char; 4];
                    let encoded = unsafe { wcrtomb(bytes.as_mut_ptr(), wide, core::ptr::null_mut()) };
                    if encoded == MB_RET_ILSEQ {
                        return MB_RET_ILSEQ;
                    }
                    total = total.wrapping_add(encoded);
                } else {
                    total = total.wrapping_add(1);
                }
                cursor = unsafe { cursor.add(1) };
            }
        }

        let initial_count = count;
        let mut remaining = count;
        let mut output = destination;
        while remaining >= 4 {
            // SAFETY: source points through a NUL-terminated wide sequence.
            let wide = unsafe { core::ptr::read(cursor) };
            if (wide as u32).wrapping_sub(1) >= 0x7f {
                if wide == 0 {
                    // SAFETY: output has room and source is a writable pointer.
                    unsafe {
                        core::ptr::write(output, 0);
                        core::ptr::write(source, core::ptr::null());
                    }
                    return initial_count - remaining;
                }
                let encoded = unsafe { wcrtomb(output, wide, core::ptr::null_mut()) };
                if encoded == MB_RET_ILSEQ {
                    // SAFETY: musl advances `*ws` per converted element, so the
                    // caller's source pointer names the unencodable element.
                    unsafe { core::ptr::write(source, cursor) };
                    return MB_RET_ILSEQ;
                }
                output = unsafe { output.add(encoded) };
                remaining -= encoded;
            } else {
                // SAFETY: output has at least one remaining byte slot.
                unsafe { core::ptr::write(output, wide as c_char) };
                output = unsafe { output.add(1) };
                remaining -= 1;
            }
            cursor = unsafe { cursor.add(1) };
        }

        while remaining != 0 {
            // SAFETY: source points through a NUL-terminated wide sequence.
            let wide = unsafe { core::ptr::read(cursor) };
            if (wide as u32).wrapping_sub(1) >= 0x7f {
                if wide == 0 {
                    // SAFETY: output has at least one remaining byte slot.
                    unsafe {
                        core::ptr::write(output, 0);
                        core::ptr::write(source, core::ptr::null());
                    }
                    return initial_count - remaining;
                }
                let mut bytes = [0 as c_char; 4];
                let encoded = unsafe { wcrtomb(bytes.as_mut_ptr(), wide, core::ptr::null_mut()) };
                if encoded == MB_RET_ILSEQ {
                    // SAFETY: as above, publish the per-element source progress.
                    unsafe { core::ptr::write(source, cursor) };
                    return MB_RET_ILSEQ;
                }
                if encoded > remaining {
                    // SAFETY: the current wide code point did not fit, so musl
                    // leaves the caller's source at that unconverted element.
                    unsafe { core::ptr::write(source, cursor) };
                    return initial_count - remaining;
                }
                // SAFETY: encoded is at most remaining and the source scratch is
                // initialized by wcrtomb for exactly encoded bytes.
                unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), output, encoded) };
                output = unsafe { output.add(encoded) };
                remaining -= encoded;
            } else {
                // SAFETY: output has at least one remaining byte slot.
                unsafe { core::ptr::write(output, wide as c_char) };
                output = unsafe { output.add(1) };
                remaining -= 1;
            }
            cursor = unsafe { cursor.add(1) };
        }
        // SAFETY: source is the caller's writable pointer-to-pointer object.
        unsafe { core::ptr::write(source, cursor) };
        initial_count
    }
}}

// Musl's `src/multibyte/mbstowcs.c` object.
static_archive_member! { mbstowcs_source {
    /// Legacy null-state adapter over mbsrtowcs.
    ///
    /// `source` must point to a readable NUL-terminated C string, and a non-null
    /// `destination` must hold `count` x86 `wchar_t` slots.
    #[no_mangle]
    pub unsafe extern "C" fn mbstowcs(
        destination: *mut c_int,
        source: *const c_char,
        count: usize,
    ) -> usize {
        let mut source = source;
        // SAFETY: forwards the legacy C string and destination contract directly.
        unsafe { mbsrtowcs(destination, &mut source, count, core::ptr::null_mut()) }
    }
}}

// Musl's `src/multibyte/wcstombs.c` object.
static_archive_member! { wcstombs_source {
    /// Legacy null-state adapter over wcsrtombs.
    ///
    /// `source` must point to a readable NUL-terminated x86 `wchar_t` sequence,
    /// and a non-null `destination` must hold `count` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn wcstombs(
        destination: *mut c_char,
        source: *const c_int,
        count: usize,
    ) -> usize {
        let mut source = source;
        // SAFETY: forwards the legacy wide-string and destination contract.
        unsafe { wcsrtombs(destination, &mut source, count, core::ptr::null_mut()) }
    }
}}

// Musl's `src/multibyte/btowc.c` object.
static_archive_member! { btowc_source {
    /// Convert one byte to a wide C code unit under the active CTYPE mode.
    #[no_mangle]
    pub extern "C" fn btowc(value: c_int) -> u32 {
        let byte = value as u8;
        if byte < 0x80 {
            u32::from(byte)
        } else if !locale_ctype_is_utf8() && value != -1 {
            codeunit(byte) as u32
        } else {
            u32::MAX
        }
    }
}}

// Musl's `src/multibyte/wctob.c` object.
static_archive_member! { wctob_source {
    /// Convert one wide C code unit to a byte under the active CTYPE mode.
    #[no_mangle]
    pub extern "C" fn wctob(value: u32) -> c_int {
        if value < 0x80 {
            value as c_int
        } else if !locale_ctype_is_utf8() && is_codeunit(value) {
            value as u8 as c_int
        } else {
            -1
        }
    }
}}
