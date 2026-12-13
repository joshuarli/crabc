//! Owned Linux/x86-64 `times` C boundary.
//!
//! This owned-product leaf maps pinned musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, under musl's MIT license:
//! `src/time/times.c::times` maps to [`times`].
//!
//! On Linux/x86-64, musl's `times` deliberately uses raw `__syscall` rather
//! than its ordinary errno translator. Its signed return therefore preserves
//! both the kernel's elapsed-tick bit pattern, including a wrapped negative
//! value, and a raw negative errno range.

use core::ffi::c_long;
use core::mem::{align_of, offset_of, size_of};

use super::raw_syscall;

/// Exact Linux/x86-64 `struct tms` storage used by musl `times`.
#[repr(C)]
struct Tms {
    user: c_long,
    system: c_long,
    children_user: c_long,
    children_system: c_long,
}

const _: () = {
    assert!(size_of::<Tms>() == 32);
    assert!(align_of::<Tms>() == 8);
    assert!(offset_of!(Tms, user) == 0);
    assert!(offset_of!(Tms, system) == 8);
    assert!(offset_of!(Tms, children_user) == 16);
    assert!(offset_of!(Tms, children_system) == 24);
};

// Musl's `src/time/times.c` object.
static_archive_member! { times_source {
    /// Read the calling process's Linux accounting ticks without error decoding.
    ///
    /// # Safety
    ///
    /// `output` may be null, as Linux `times(2)` permits, or it must point to one
    /// writable, aligned x86-64 `struct tms` record for the syscall duration. The
    /// result deliberately remains raw: callers must not treat every negative
    /// `clock_t` as an errno return because the elapsed kernel tick count can wrap
    /// into that signed range.
    #[no_mangle]
    pub unsafe extern "C" fn times(output: *mut Tms) -> c_long {
        // SAFETY: the caller owns Linux's nullable-or-writable `times(2)` output
        // contract. Musl uses `__syscall`, so do not publish an errno or collapse
        // a valid wrapped tick count to C's ordinary error sentinel.
        unsafe { raw_syscall::syscall1(raw_syscall::SYS_TIMES, output as usize as i64) as c_long }
    }
}}
