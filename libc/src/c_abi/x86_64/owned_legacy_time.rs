//! Owned Linux/x86-64 `times` and `settimeofday` C boundaries.
//!
//! This owned-product leaf maps pinned musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, under musl's MIT license:
//!
//! - `src/time/times.c::times` maps to [`times`].
//! - `src/linux/settimeofday.c::settimeofday` maps to [`settimeofday`].
//!
//! On Linux/x86-64, musl's `times` deliberately uses raw `__syscall` rather
//! than its ordinary errno translator. Its signed return therefore preserves
//! both the kernel's elapsed-tick bit pattern, including a wrapped negative
//! value, and a raw negative errno range.
//!
//! `settimeofday` checks the microseconds itself and hands the time to
//! `clock_settime`, which stays the only owner of the clock-setting syscall.
//! Its fixture reaches that syscall only under a seccomp filter that refuses it.

use core::ffi::{c_int, c_long, c_void};
use core::mem::{align_of, offset_of, size_of};

use super::{errno, raw_syscall};

const CLOCK_REALTIME: c_int = 0;
const EINVAL: c_int = 22;
const MICROSECONDS_PER_SECOND: u64 = 1_000_000;

/// Exact Linux/x86-64 `struct timeval` storage read by `settimeofday`.
#[repr(C)]
struct Timeval {
    seconds: c_long,
    microseconds: c_long,
}

/// Exact Linux/x86-64 `struct timespec` storage passed to `clock_settime`.
#[repr(C)]
struct Timespec {
    seconds: c_long,
    nanoseconds: c_long,
}

/// Exact Linux/x86-64 `struct tms` storage used by musl `times`.
#[repr(C)]
struct Tms {
    user: c_long,
    system: c_long,
    children_user: c_long,
    children_system: c_long,
}

const _: () = {
    assert!(size_of::<Timeval>() == 16);
    assert!(offset_of!(Timeval, microseconds) == 8);
    assert!(size_of::<Timespec>() == 16);
    assert!(offset_of!(Timespec, nanoseconds) == 8);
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

// Musl's `src/linux/settimeofday.c` object.
static_archive_member! { settimeofday_source {
    /// Set the realtime clock from a `timeval`.
    ///
    /// # Safety
    ///
    /// `value` must be null, which succeeds and changes nothing, or point to
    /// one readable, aligned x86-64 `struct timeval`. As in musl, `_timezone`
    /// is never read.
    #[no_mangle]
    pub unsafe extern "C" fn settimeofday(
        value: *const Timeval,
        _timezone: *const c_void,
    ) -> c_int {
        if value.is_null() {
            return 0;
        }
        // SAFETY: the caller supplies one readable `timeval`.
        let value = unsafe { value.read() };
        // Musl compares with an unsigned constant, so a negative count is
        // refused like one of a second or more.
        if value.microseconds as u64 >= MICROSECONDS_PER_SECOND {
            // SAFETY: the calling thread's selected C errno slot.
            unsafe { errno::set_errno(EINVAL) };
            return -1;
        }
        let request = Timespec {
            seconds: value.seconds,
            nanoseconds: value.microseconds * 1_000,
        };
        // SAFETY: `request` is a complete local LP64 `timespec`.
        unsafe {
            crate::x86_64_static_c_abi::clock_settime::clock_settime(
                CLOCK_REALTIME,
                (&raw const request).cast::<c_void>(),
            )
        }
    }
}}
