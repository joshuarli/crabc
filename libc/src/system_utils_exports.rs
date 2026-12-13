// system and legacy utility exports.
//
// These are deliberately small ABI shims around Linux's native interfaces:
// the historical signal spellings share signal()'s implementation, and the
// priority functions translate the kernel's inverted priority range to the
// values required by libc callers.

// musl exports these historical spellings as weak aliases of signal().
// Keep wrappers rather than duplicate signal state, so installing a handler
// through one spelling is immediately visible through all three spellings.
#[no_mangle]
#[linkage = "weak"]
pub unsafe extern "C" fn bsd_signal(signum: c_int, handler: usize) -> usize {
    signal(signum, handler)
}

#[no_mangle]
#[linkage = "weak"]
pub unsafe extern "C" fn __sysv_signal(signum: c_int, handler: usize) -> usize {
    signal(signum, handler)
}

// Linux uses the AArch64 generic syscall numbers for getpriority and
// setpriority.



const CABI_SYS_GETPRIORITY: i64 = 141;
const CABI_SYS_SETPRIORITY: i64 = 140;

const CABI_PRIO_PROCESS: c_int = 0;
const CABI_NZERO: c_int = 20;
const CABI_EPERM: c_int = 1;
const CABI_EACCES: c_int = 13;

#[inline]
unsafe fn cabi_priority_errno(result: i64) -> c_int {
    if result < 0 {
        ERRNO = (-result) as c_int;
        -1
    } else {
        result as c_int
    }
}

#[no_mangle]
pub unsafe extern "C" fn getpriority(which: c_int, who: c_uint) -> c_int {
    let result = aarch64::syscall::syscall2(CABI_SYS_GETPRIORITY, which as i64, who as i64);
    if result < 0 {
        ERRNO = (-result) as c_int;
        return -1;
    }

    // The kernel returns 0..40 with the ordering inverted: 20 is the
    // highest priority and -20 is the lowest.  libc exposes the nice value.
    20 - result as c_int
}

#[no_mangle]
pub unsafe extern "C" fn setpriority(which: c_int, who: c_uint, value: c_int) -> c_int {
    let result = aarch64::syscall::syscall3(
        CABI_SYS_SETPRIORITY,
        which as i64,
        who as i64,
        value as i64,
    );
    cabi_priority_errno(result)
}

#[no_mangle]
pub unsafe extern "C" fn nice(inc: c_int) -> c_int {
    let mut priority = inc;
    // Querying first is needed to return the resulting nice value.  For large
    // increments musl avoids the query and integer overflow; the subsequent
    // clamp makes the syscall's target explicit.
    if inc > -2 * CABI_NZERO && inc < 2 * CABI_NZERO {
        priority += getpriority(CABI_PRIO_PROCESS, 0);
    }
    if priority > CABI_NZERO - 1 {
        priority = CABI_NZERO - 1;
    }
    if priority < -CABI_NZERO {
        priority = -CABI_NZERO;
    }

    if setpriority(CABI_PRIO_PROCESS, 0, priority) != 0 {
        if ERRNO == CABI_EACCES {
            ERRNO = CABI_EPERM;
        }
        -1
    } else {
        priority
    }
}
