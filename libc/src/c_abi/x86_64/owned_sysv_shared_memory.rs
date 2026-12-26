//! Owned Linux/x86-64 System V shared-memory C boundary.
//!
//! `shmget`, `shmat` and `shmdt`, which Alpine's `libcrypto.so.3` needs.
//! `shmctl` and the message-queue calls are not provided. Translation
//! provenance is pinned musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, under musl's MIT license:
//! `src/ipc/shmget.c`, `src/ipc/shmat.c` and `src/ipc/shmdt.c` map to the
//! functions of the same names.

use core::ffi::{c_int, c_void};

use super::{c_pointer_status, c_status, raw_syscall};

// Musl's `src/ipc/shmget.c` object.
static_archive_member! { shmget_source {
    /// Create or obtain one System V shared-memory segment through `shmget(2)`.
    ///
    /// `key` and `flags` are forwarded unchanged. Match musl's only local range
    /// rewrite: x86 LP64 sizes above `PTRDIFF_MAX` become `SIZE_MAX` before Linux
    /// sees them; Linux owns the resulting validation and errno state.
    #[no_mangle]
    pub extern "C" fn shmget(key: c_int, mut size: usize, flags: c_int) -> c_int {
        if size > isize::MAX as usize {
            size = usize::MAX;
        }
        // SAFETY: the three scalar C words map directly to Linux x86-64 shmget=29.
        let result = unsafe {
            raw_syscall::syscall3(
                raw_syscall::SYS_SHMGET,
                i64::from(key),
                size as i64,
                i64::from(flags),
            )
        };
        c_status(result)
    }
}}

// Musl's `src/ipc/shmat.c` object.
static_archive_member! { shmat_source {
    /// Attach one System V shared-memory segment through Linux `shmat(2)`.
    ///
    /// # Safety
    ///
    /// `address` is a caller-owned optional placement hint and must satisfy the
    /// selected Linux `shmat` address/flag contract. On any Linux error this
    /// returns exactly `(void *)-1` after publishing errno; null is not an error
    /// sentinel for this API.
    #[no_mangle]
    pub unsafe extern "C" fn shmat(
        segment_id: c_int,
        address: *const c_void,
        flags: c_int,
    ) -> *mut c_void {
        // SAFETY: the caller owns the kernel address/flag contract. The pointer
        // translator recognizes only Linux's -4095..=-1 error range and thereby
        // preserves the required MAP_FAILED all-ones sentinel.
        let result = unsafe {
            raw_syscall::syscall3(
                raw_syscall::SYS_SHMAT,
                i64::from(segment_id),
                address as usize as i64,
                i64::from(flags),
            )
        };
        c_pointer_status(result)
    }
}}

// Musl's `src/ipc/shmdt.c` object.
static_archive_member! { shmdt_source {
    /// Detach one previously attached System V shared-memory mapping.
    ///
    /// # Safety
    ///
    /// `address` must be an attachment pointer owned by the caller according to
    /// Linux `shmdt(2)`; all mapping lifetime and concurrency policy remain with
    /// the caller.
    #[no_mangle]
    pub unsafe extern "C" fn shmdt(address: *const c_void) -> c_int {
        // SAFETY: the caller owns the attachment-pointer contract for shmdt=67.
        let result = unsafe {
            raw_syscall::syscall1(raw_syscall::SYS_SHMDT, address as usize as i64)
        };
        c_status(result)
    }
}}
