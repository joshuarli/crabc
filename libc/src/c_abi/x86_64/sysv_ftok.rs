//! Selected static Linux/x86-64 System V IPC key C boundary.
//!
//! This leaf owns `ftok` alone. It composes the existing x86 stat-layout owner;
//! it is not the SysV semaphore leaf, POSIX message queues/shared memory or
//! named/timed semaphores, an IPC namespace or permission policy, a general
//! C/POSIX runtime, libc.so, CRT, dynamic TLS, loader, sysroot, or allocator.
//!
//! Translation provenance is pinned musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, under musl's MIT license:
//! `src/ipc/ftok.c` maps to [`ftok`] through the sole x86 stat-layout owner.

use core::ffi::{c_char, c_int};

use super::stat_compat;

// Musl's `src/ipc/ftok.c` object.
static_archive_member! { ftok_source {
    /// Derive a System V IPC key from one pathname and low-byte project id.
    ///
    /// # Safety
    ///
    /// `path` must point to a readable NUL-terminated pathname for the duration
    /// of the metadata lookup. The filesystem lookup, access checks, and C errno
    /// state belong to the caller and Linux.
    #[no_mangle]
    pub unsafe extern "C" fn ftok(path: *const c_char, project_id: c_int) -> c_int {
        // SAFETY: the public C caller owns the pathname contract and the helper
        // preserves the existing x86 `stat` errno result on failure.
        let (device, inode) = match unsafe { stat_compat::stat_device_and_inode(path) } {
            Some(words) => words,
            None => return -1,
        };

        // Match musl's unsigned masking exactly. A set high project-id byte is a
        // successful negative `key_t`, not a C error result.
        ((inode & 0xffff)
            | ((device & 0xff) << 16)
            | (((project_id as u32 as u64) & 0xff) << 24)) as c_int
    }
}}
