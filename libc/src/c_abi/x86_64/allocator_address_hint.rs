//! Address hints of the pinned C mimalloc backend.
//!
//! Upstream asks the kernel for aligned memory between 2 and 30 TiB
//! (`_mi_os_get_aligned_hint`, `src/os.c`), so that an aligned request needs
//! one mapping instead of an oversized one and its trims. The compilers'
//! address and thread checkers put their shadow memory there and end the
//! program when they find it taken. This module moves those hints to a range
//! that both leave to the application from GCC 14 and Clang 18 on, below the
//! kernel's own mappings. Older thread checkers keep their own heap at 123 to
//! 124 TiB on x86-64, so a program built with one may still not start.
//!
//! | architecture | upstream's hint | moved to |
//! | --- | --- | --- |
//! | x86-64 | 2 to 30 TiB | 122 to 126 TiB |
//! | arm64, 48-bit addresses | 2 to 30 TiB | 252 to 254 TiB |
//!
//! It keeps upstream's alignment and random start, modulo the smaller range.
//! A hint is only a wish: where the range is taken or beyond the process's
//! address space, the kernel chooses and upstream aligns the result itself.
//! The product builders compile the backend with `-Dmmap=__crabc_allocator_mmap`.

use core::ffi::{c_int, c_long, c_void};

const TIB: usize = 1 << 40;
const HINTS: core::ops::Range<usize> = 2 * TIB..32 * TIB;
#[cfg(target_arch = "x86_64")]
const MOVED: core::ops::Range<usize> = 122 * TIB..126 * TIB;
#[cfg(target_arch = "aarch64")]
const MOVED: core::ops::Range<usize> = 252 * TIB..254 * TIB;
const MAP_FIXED: c_int = 0x10;

unsafe extern "C" {
    fn __mmap(address: *mut c_void, length: usize, protection: c_int, flags: c_int, fd: c_int, offset: c_long) -> *mut c_void;
}

core::arch::global_asm!(".hidden __mmap", ".hidden __crabc_allocator_mmap");

/// # Safety
/// The caller is upstream's `mmap` call site and keeps `mmap`'s contract.
#[no_mangle]
pub unsafe extern "C" fn __crabc_allocator_mmap(
    address: *mut c_void, length: usize, protection: c_int, flags: c_int, fd: c_int, offset: c_long,
) -> *mut c_void {
    let mut hint = address as usize;
    if HINTS.contains(&hint) && flags & MAP_FIXED == 0 {
        hint = MOVED.start + (hint - HINTS.start) % (MOVED.end - MOVED.start);
    }
    unsafe { __mmap(hint as *mut c_void, length, protection, flags, fd, offset) }
}
