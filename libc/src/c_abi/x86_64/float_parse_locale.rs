//! Fixed-locale completion for the staged x86 floating-conversion capability.
//!
//! This leaf completes `numeric.parse-float-locale` around the separately
//! translated narrow `strtof`/`strtod`/`strtold` scanner. Locale arguments are
//! intentionally ignored, matching musl and the repository's bounded
//! C/POSIX/C.UTF-8 locale profile. Wide floating input uses musl's 60-byte
//! refill adapter over that same scanner, wide integer input retains the
//! `intscan` end-pointer/range rules without an input-length cap.
//!
//! ## Fixed source and license provenance
//!
//! The behavior and source mapping are pinned to musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, release SHA-256
//! `d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a`,
//! under musl's MIT license:
//!
//! - `src/locale/strtod_l.c` maps to the three public wrappers and three weak
//!   `__strto*_l` aliases in `float_parse_locale_aliases_x86_64.S`.
//! - `src/stdlib/wcstod.c`, `src/ctype/iswspace.c`, and the already translated
//!   `src/internal/{floatscan,shgetc}.c` map to
//!   `float_parse_locale_musl_x86_64.S`. The checked assembly was generated
//!   with the pinned native image's Alpine GCC 15.2.0, musl's
//!   `-std=c99 -ffreestanding -frounding-math` configuration, and private
//!   helper renaming; only labels/sections and the local whitespace helper were
//!   normalized for the Rust integrated assembler.
//! - `src/stdlib/wcstol.c` and `src/internal/intscan.c` map to the target-local
//!   wide scanner below. It preserves arbitrary-length NUL-terminated input;
//!   unlike the removed AArch64 staging implementation (`libc/src/c_abi.rs`),
//!   it has no 256-byte narrowing buffer.
//!
//! Linux/x86-64 uses four-byte `wchar_t`, LP64 integer widths, and x87
//! binary80-in-16-byte `long double`. Public callers retain the C APIs' normal
//! readable NUL-terminated input and writable output/end-pointer obligations.

use core::ffi::{
    c_int, c_long, c_longlong, c_ulong, c_ulonglong,
};

use super::errno;

const EINVAL: c_int = 22;
const ERANGE: c_int = 34;

#[inline]
fn wide_space(character: u32) -> bool {
    matches!(
        character,
        0x20 | 0x09 | 0x0a | 0x0d | 0x0b | 0x0c | 0x0085 | 0x2000 | 0x2001
            | 0x2002 | 0x2003 | 0x2004 | 0x2005 | 0x2006 | 0x2008 | 0x2009
            | 0x200a | 0x2028 | 0x2029 | 0x205f | 0x3000
    )
}

#[inline]
fn wide_digit(character: u32) -> u8 {
    match character {
        value @ 0x30..=0x39 => (value - 0x30) as u8,
        value @ 0x61..=0x7a => (value - 0x61 + 10) as u8,
        value @ 0x41..=0x5a => (value - 0x41 + 10) as u8,
        _ => u8::MAX,
    }
}

struct WideScanResult {
    value: u64,
    end: *const u32,
}

unsafe fn scan_wide(input: *const u32, requested_base: c_int, limit: u64) -> WideScanResult {
    if requested_base < 0 || requested_base == 1 || requested_base > 36 {
        unsafe { errno::set_errno(EINVAL) };
        return WideScanResult { value: 0, end: input };
    }
    let mut cursor = input;
    while wide_space(unsafe { core::ptr::read(cursor) }) {
        cursor = cursor.wrapping_add(1);
    }
    let mut negative = false;
    match unsafe { core::ptr::read(cursor) } {
        0x2d => {
            negative = true;
            cursor = cursor.wrapping_add(1);
        }
        0x2b => cursor = cursor.wrapping_add(1),
        _ => {}
    }

    let mut base = requested_base as u8;
    let digits_start;
    if (base == 0 || base == 16) && unsafe { core::ptr::read(cursor) } == 0x30 {
        let zero = cursor;
        cursor = cursor.wrapping_add(1);
        if unsafe { core::ptr::read(cursor) } | 0x20 == 0x78 {
            cursor = cursor.wrapping_add(1);
            if wide_digit(unsafe { core::ptr::read(cursor) }) >= 16 {
                return WideScanResult {
                    value: 0,
                    end: zero.wrapping_add(1),
                };
            }
            base = 16;
            digits_start = cursor;
        } else {
            if base == 0 {
                base = 8;
            }
            digits_start = zero;
        }
    } else {
        if base == 0 {
            base = 10;
        }
        if wide_digit(unsafe { core::ptr::read(cursor) }) >= base {
            unsafe { errno::set_errno(EINVAL) };
            return WideScanResult { value: 0, end: input };
        }
        digits_start = cursor;
    }

    cursor = digits_start;
    let radix = u64::from(base);
    let mut value = 0u64;
    let mut overflowed = false;
    loop {
        let digit = wide_digit(unsafe { core::ptr::read(cursor) });
        if digit >= base {
            break;
        }
        if value > (u64::MAX - u64::from(digit)) / radix {
            overflowed = true;
        } else if !overflowed {
            value = value * radix + u64::from(digit);
        }
        cursor = cursor.wrapping_add(1);
    }
    if overflowed {
        unsafe { errno::set_errno(ERANGE) };
        value = limit;
        if limit & 1 != 0 {
            negative = false;
        }
    }
    if value >= limit {
        if limit & 1 == 0 && !negative {
            unsafe { errno::set_errno(ERANGE) };
            value = limit - 1;
        } else if value > limit {
            unsafe { errno::set_errno(ERANGE) };
            value = limit;
        }
    }
    WideScanResult {
        value: if negative { value.wrapping_neg() } else { value },
        end: cursor,
    }
}

unsafe fn scan_wide_with_end(
    input: *const u32,
    end: *mut *mut u32,
    base: c_int,
    limit: u64,
) -> u64 {
    let result = unsafe { scan_wide(input, base, limit) };
    if !end.is_null() {
        unsafe { core::ptr::write(end, result.end.cast_mut()) };
    }
    result.value
}

// Musl's `src/stdlib/wcstol.c` object.
static_archive_member! { wcstol_source {
    #[no_mangle]
    pub unsafe extern "C" fn wcstol(input: *const u32, end: *mut *mut u32, base: c_int) -> c_long {
        unsafe { scan_wide_with_end(input, end, base, c_long::MIN as u64) as c_long }
    }

    #[no_mangle]
    pub unsafe extern "C" fn wcstoul(input: *const u32, end: *mut *mut u32, base: c_int) -> c_ulong {
        unsafe { scan_wide_with_end(input, end, base, c_ulong::MAX as u64) as c_ulong }
    }

    #[no_mangle]
    pub unsafe extern "C" fn wcstoll(input: *const u32, end: *mut *mut u32, base: c_int) -> c_longlong {
        unsafe { scan_wide_with_end(input, end, base, c_longlong::MIN as u64) as c_longlong }
    }

    #[no_mangle]
    pub unsafe extern "C" fn wcstoull(input: *const u32, end: *mut *mut u32, base: c_int) -> c_ulonglong {
        unsafe { scan_wide_with_end(input, end, base, c_ulonglong::MAX as u64) as c_ulonglong }
    }

    #[no_mangle]
    pub unsafe extern "C" fn wcstoimax(input: *const u32, end: *mut *mut u32, base: c_int) -> c_long {
        unsafe { wcstoll(input, end, base) as c_long }
    }

    #[no_mangle]
    pub unsafe extern "C" fn wcstoumax(input: *const u32, end: *mut *mut u32, base: c_int) -> c_ulong {
        unsafe { wcstoull(input, end, base) as c_ulong }
    }
}}





