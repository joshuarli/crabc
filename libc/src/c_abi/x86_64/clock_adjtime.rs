//! Selected static Linux/x86-64 C `clock_adjtime` error-ABI boundary.
//!
//! Translation provenance is the pinned musl snapshot at
//! `7813e9119eb5fe681b6750b8a033a0490bca0941`, under musl's MIT license.
//! The native LP64 branch of `src/linux/clock_adjtime.c` calls
//! `SYS_adjtimex` for `CLOCK_REALTIME` and `SYS_clock_adjtime` for other
//! clock IDs. Both calls borrow the public `struct timex` directly.
//!
//! The private static fixture invokes only rejected `-1` and `CLOCK_MONOTONIC`
//! IDs with a writable zero `struct timex`, so its differential never asks
//! Linux to adjust `CLOCK_REALTIME`. Linux may report those rejected IDs as
//! `EINVAL`, capability-first `EPERM`, or the direct `EOPNOTSUPP` device
//! result. This exact wrapper does not install an authority guard: a valid
//! caller can still reach Linux and remains outside what the fixture exercises. The
//! artifact therefore establishes only the direct rejected-ID C error ABI, not
//! clock adjustment authority, successful discipline/state semantics, time
//! observation, calendar/time-zone behavior, POSIX timers, cancellation,
//! libc.so, CRT, dynamic TLS, loader, or sysroot.

use core::ffi::{c_int, c_void};

use super::clock_nanosleep::CLOCK_REALTIME;
use super::{c_status, raw_syscall};

/// Forward one raw clock-adjustment request through Linux's C status convention.
///
/// # Safety
///
/// `state` must either be null for a deliberate raw-kernel request or point to
/// writable 208-byte, align-eight x86-64 `struct timex` storage for the syscall
/// duration. The caller owns the clock ID's authority, adjustment, and output-
/// record consequences. This private selected artifact proves only rejected-ID
/// error translation; it does not establish any successful clock-adjustment
/// contract.
#[no_mangle]
pub unsafe extern "C" fn clock_adjtime(clock_id: c_int, state: *mut c_void) -> c_int {
    let result = if clock_id == CLOCK_REALTIME {
        // SAFETY: The caller supplies the timex record and owns the adjustment.
        unsafe { raw_syscall::syscall1(raw_syscall::SYS_ADJTIMEX, state as usize as i64) }
    } else {
        // SAFETY: The caller owns the clock ID, adjustment, and output record.
        unsafe { raw_syscall::syscall2(raw_syscall::SYS_CLOCK_ADJTIME, i64::from(clock_id), state as usize as i64) }
    };
    c_status(result)
}
