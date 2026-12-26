//! Selected static Linux/x86-64 C directory-stream boundary.
//!
//! This leaf owns one bounded native C `DIR`/`dirent` block: `opendir`,
//! `fdopendir`, `closedir`, `dirfd`, `readdir`, `readdir_r`, `rewinddir`,
//! `seekdir`, `telldir`, C-locale `alphasort`, GNU `versionsort`, GNU/BSD
//! `getdents`, and `posix_getdents`. It composes the raw Linux syscall-register
//! boundary, selected initial-TLS C `errno`, the private x86 `stat` layout
//! owner, and the selected stateless GNU `strverscmp` byte-string leaf. Its
//! default artifact is not `scandir`, a C allocator, a general directory-walk
//! policy, a general locale/collation subsystem, libc.so, CRT, pthread/TLS
//! lifecycle, dynamic TLS, loader, or sysroot.
//!
//! Translation provenance is pinned musl 1.2.6 release commit
//! `9fa28ece75d8a2191de7c5bb53bed224c5947417`, under musl's MIT license:
//!
//! - `src/dirent/opendir.c`, `fdopendir.c`, `closedir.c`, and `dirfd.c` map
//!   to descriptor acquisition, validation, ownership, and release below.
//! - `src/dirent/readdir.c`, `readdir_r.c`, `rewinddir.c`, `seekdir.c`, and
//!   `telldir.c` map to the private buffered record/cursor state machine.
//! - `src/dirent/alphasort.c`, `versionsort.c`, `getdents.c`, and
//!   `posix_getdents.c` map to the selected comparator and raw-record wrappers.
//!   The `versionsort.c` callback delegates to the separately selected
//!   `src/string/strverscmp.c` byte-string leaf rather than duplicating its
//!   digit/leading-zero state machine.
//! - Under the separately opt-in `x86-scandir` feature only,
//!   `src/dirent/scandir.c` maps to the allocation-owned result boundary below.
//!
//! Musl allocates stream state through `calloc` and releases it through
//! `free`. The installed products (`crabc_x86_owned_runtime`) do the same
//! through the selected C allocator. The frozen allocation-free static
//! archive selects no public or hidden C allocator; there each `DIR` state
//! object owns one private anonymous 4 KiB mapping and `closedir` releases
//! that exact mapping, a bounded implementation detail rather than a
//! reusable allocator. As in musl, `opendir` relies on `O_DIRECTORY` and
//! makes only `open`'s close-on-exec fix-up after the descriptor, while
//! `fdopendir` alone validates a caller descriptor. The
//! selected standalone direct syscall paths omit musl cancellation-point
//! machinery. The owned runtime composes its close provider for `closedir`
//! so descriptor coordination and cancellation retain their public behavior.
//! The standalone `x86-scandir` feature preserves its direct syscall boundary,
//! and the owned static aggregate deliberately does not add an entry checkpoint:
//! pinned musl
//! 1.2.6 `src/dirent/scandir.c` has no cancellation-state wrapper around its
//! stream, allocation, selector, or comparator work. The project supports
//! only `C`, `POSIX`, and `C.UTF-8` locale profiles, whose selected `alphasort`
//! behavior is byte collation; broad locale collation is intentionally absent.
//! The default archive excludes `scandir`; the opt-in `x86-scandir` client
//! reaches the separately audited C
//! `malloc`/`realloc`/`free` ABI and remains a mixed-runtime artifact rather
//! than making the private DIR mapping reusable allocation. `versionsort` is a
//! pure GNU comparison callback using the selected stateless `strverscmp`
//! leaf; it adds no directory-local string state or allocation.
//!
//! Linux 5.10 is the project baseline. The source preserves musl's deleted
//! directory `ENOENT`-as-end-of-stream behavior and record-length/NUL checks;
//! malformed kernel records report `EIO` before being exposed through the C
//! ABI. Linux owns pathname races, descriptor state, directory mutation,
//! opaque cookies, and all raw getdents record content.
//!
//! As in musl, each stream carries one `__lock` word. `readdir_r`, `seekdir`,
//! and `rewinddir` hold it across their cursor update, so concurrent
//! `readdir_r` callers on one stream partition its records; plain `readdir`
//! stays unlocked, and its callers own their serialization. Stream state is
//! therefore reached through raw field projections rather than a `&mut` to
//! the whole stream, which another reader's lock-word access would alias.

use core::ffi::{c_char, c_int, c_long, c_void};
use core::mem::{align_of, offset_of, size_of};
use core::ptr;
use core::sync::atomic::AtomicI32;

use super::{
    byte_strings, c_ssize_status, c_status, errno, musl_lock, raw_syscall, stat_compat,
};

#[cfg(crabc_x86_scandir)]
const PTHREAD_CANCEL_DISABLE: c_int = 1;
const DIRECTORY_BUFFER_SIZE: usize = 2_048;
const DIRECTORY_MAPPING_SIZE: usize = 4_096;
const LINUX_DIRENT64_HEADER_SIZE: usize = 19;
const DIRECTORY_NAME_MAX: usize = 255;
const DIRECTORY_RESULT_MAX: usize = 0x7fff_ffff;
const LINUX_ERRNO_MAX: i64 = 4_095;

const EBADF: c_int = 9;
const EIO: c_int = 5;
#[cfg(not(crabc_x86_owned_runtime))]
const EINTR: c_int = 4;
const ENOENT: c_int = 2;
// The frozen archive's private stream mapping only.
#[cfg(not(crabc_x86_owned_runtime))]
const ENOMEM: c_int = 12;
const ENOTDIR: c_int = 20;
const EOPNOTSUPP: c_int = 95;

const AT_FDCWD: c_int = -100;
const FD_CLOEXEC: c_int = 1;
const F_GETFL: c_int = 3;
const F_SETFD: c_int = 2;
// The frozen archive's private stream mapping only.
#[cfg(not(crabc_x86_owned_runtime))]
const MAP_ANONYMOUS: c_int = 0x20;
#[cfg(not(crabc_x86_owned_runtime))]
const MAP_PRIVATE: c_int = 0x02;
const O_CLOEXEC: c_int = 0x80_000;
const O_DIRECTORY: c_int = super::raw_syscall::O_DIRECTORY as c_int;
const O_LARGEFILE: c_int = super::raw_syscall::O_LARGEFILE as c_int;
const O_PATH: c_int = 0x20_0000;
const O_RDONLY: c_int = 0;
// The frozen archive's private stream mapping only.
#[cfg(not(crabc_x86_owned_runtime))]
const PROT_READ: c_int = 0x1;
#[cfg(not(crabc_x86_owned_runtime))]
const PROT_WRITE: c_int = 0x2;
const SEEK_SET: c_int = 0;
const S_IFDIR: u32 = 0o040_000;
const S_IFMT: u32 = 0o170_000;

/// The exact public x86 `struct dirent` record returned from a buffered Linux
/// `getdents64` block. The installed C header owns its public spelling.
#[repr(C)]
pub(super) struct Dirent {
    inode: u64,
    offset: i64,
    record_length: u16,
    entry_type: u8,
    name: [c_char; DIRECTORY_NAME_MAX + 1],
}

/// Private state behind the opaque public `DIR` typedef.
#[repr(C)]
pub(super) struct DirectoryStream {
    tell: c_long,
    file_descriptor: c_int,
    /// Musl's `volatile int lock[1]`, zero while unlocked.
    lock: AtomicI32,
    buffer_position: usize,
    buffer_end: usize,
    buffer: [u8; DIRECTORY_BUFFER_SIZE],
}

/// One borrowed validated directory-entry name for an internal consumer.
///
/// The bytes are owned by the `DIR` buffer and remain valid only until the
/// next operation on that same stream or `closedir`. Keeping the public
/// `dirent` layout private prevents another x86 leaf from recapitulating its
/// raw-record offsets merely to consume a name immediately.
pub(super) struct DirectoryEntryName {
    pub(super) bytes: *const c_char,
    pub(super) length: usize,
    /// The validated Linux d_type fact from this exact record. Consumers must
    /// retain `DT_UNKNOWN` as unknown rather than infer a non-directory.
    pub(super) entry_type: u8,
}

const _: () = {
    assert!(size_of::<Dirent>() == 280);
    assert!(align_of::<Dirent>() == 8);
    assert!(offset_of!(Dirent, inode) == 0);
    assert!(offset_of!(Dirent, offset) == 8);
    assert!(offset_of!(Dirent, record_length) == 16);
    assert!(offset_of!(Dirent, entry_type) == 18);
    assert!(offset_of!(Dirent, name) == 19);
    assert!(align_of::<DirectoryStream>() <= align_of::<usize>());
    assert!(offset_of!(DirectoryStream, buffer) % align_of::<Dirent>() == 0);
    assert!(size_of::<DirectoryStream>() <= DIRECTORY_MAPPING_SIZE);
};

#[inline]
fn is_linux_error(result: i64) -> bool {
    result < 0 && result >= -LINUX_ERRNO_MAX
}

#[inline]
unsafe fn set_linux_error(result: i64) {
    debug_assert!(is_linux_error(result));
    // SAFETY: the checked Linux error range encodes one positive errno for the
    // selected static C ABI's initial-TLS errno slot.
    unsafe { errno::set_errno(result.wrapping_neg() as c_int) };
}

#[inline]
unsafe fn directory_failure(error: c_int) -> *mut DirectoryStream {
    // SAFETY: this selected C boundary owns publication of its concrete local
    // validation/ownership error through the initial-TLS errno slot.
    unsafe { errno::set_errno(error) };
    ptr::null_mut()
}

// Musl's `calloc`/`free` stream ownership, through the installed C allocator.
#[cfg(crabc_x86_owned_runtime)]
unsafe extern "C" {
    fn calloc(count: usize, size: usize) -> *mut c_void;
    fn free(allocation: *mut c_void);
}

/// Allocate zero-filled stream state as musl's `calloc(1, sizeof *dir)`.
///
/// A null result has published the allocator's `ENOMEM`.
#[cfg(crabc_x86_owned_runtime)]
#[inline(always)]
unsafe fn allocate_stream() -> *mut DirectoryStream {
    // SAFETY: the C allocator returns null or one zero-filled allocation of
    // the requested size with `malloc` alignment, which covers
    // `DirectoryStream`'s pointer-sized alignment.
    unsafe { calloc(1, size_of::<DirectoryStream>()) }.cast()
}

/// Release stream state from [`allocate_stream`].
#[cfg(crabc_x86_owned_runtime)]
#[inline(always)]
unsafe fn release_stream(stream: *mut DirectoryStream) {
    // SAFETY: the caller passes one live allocation from `allocate_stream`.
    unsafe { free(stream.cast()) };
}

/// Release stream state from [`allocate_stream`]'s private mapping.
#[cfg(not(crabc_x86_owned_runtime))]
#[inline(always)]
unsafe fn release_stream(stream: *mut DirectoryStream) {
    // The mapping is private state with a known address and fixed length. Its
    // unmap failure cannot arise for a valid stream; preserve musl's public
    // closedir result from close rather than expose a second allocator-like
    // failure channel.
    let _ = unsafe {
        raw_syscall::syscall2(
            raw_syscall::SYS_MUNMAP,
            stream as usize as i64,
            DIRECTORY_MAPPING_SIZE as i64,
        )
    };
}

/// Allocate one private, zero-filled stream-state mapping without selecting a
/// C allocator.
#[cfg(not(crabc_x86_owned_runtime))]
#[inline(always)]
unsafe fn allocate_stream() -> *mut DirectoryStream {
    // SAFETY: this is the fixed private anonymous mapping contract: no input
    // address, a page-sized writable buffer, no descriptor, and zero offset.
    let result = unsafe {
        raw_syscall::syscall6(
            raw_syscall::SYS_MMAP,
            0,
            DIRECTORY_MAPPING_SIZE as i64,
            i64::from(PROT_READ | PROT_WRITE),
            i64::from(MAP_PRIVATE | MAP_ANONYMOUS),
            -1,
            0,
        )
    };
    if is_linux_error(result) {
        // SAFETY: the result was checked as Linux's errno encoding.
        unsafe { set_linux_error(result) };
        return ptr::null_mut();
    }
    let stream = result as usize as *mut DirectoryStream;
    if stream.is_null() {
        // A zero mapping address cannot represent successful C `DIR *`
        // allocation. Release it if a permissive host allowed it, then retain
        // C's null result/error contract instead of leaking private state.
        let _ = unsafe {
            raw_syscall::syscall2(raw_syscall::SYS_MUNMAP, 0, DIRECTORY_MAPPING_SIZE as i64)
        };
        // SAFETY: this selected mapping boundary owns the definite failure.
        unsafe { errno::set_errno(ENOMEM) };
    }
    stream
}

/// Musl's best-effort close-on-exec update. Its result is deliberately
/// ignored: `open` issues it after every `O_CLOEXEC` descriptor, and
/// `fdopendir` after transferring ownership.
#[inline(always)]
unsafe fn set_close_on_exec(file_descriptor: c_int) {
    let _ = unsafe {
        raw_syscall::syscall3(
            raw_syscall::SYS_FCNTL,
            i64::from(file_descriptor),
            i64::from(F_SETFD),
            i64::from(FD_CLOEXEC),
        )
    };
}

/// Create stream state that owns `file_descriptor`, or return null with the
/// allocation error published.
#[inline(always)]
unsafe fn new_directory_stream(file_descriptor: c_int) -> *mut DirectoryStream {
    let stream = unsafe { allocate_stream() };
    if !stream.is_null() {
        // SAFETY: `stream` is fresh, zero-filled, exclusively owned storage
        // large enough and aligned for `DirectoryStream`.
        unsafe {
            (*stream).tell = 0;
            (*stream).file_descriptor = file_descriptor;
            ptr::addr_of_mut!((*stream).lock).write(AtomicI32::new(0));
            (*stream).buffer_position = 0;
            (*stream).buffer_end = 0;
        }
    }
    stream
}

/// Validate a caller descriptor and create state that owns it on success,
/// as musl's `fdopendir`.
#[inline(always)]
unsafe fn adopt_directory_descriptor(file_descriptor: c_int) -> *mut DirectoryStream {
    let mode = match unsafe { stat_compat::fstat_mode(file_descriptor) } {
        Ok(mode) => mode,
        Err(error) => {
            // SAFETY: the private stat owner returned a checked Linux errno.
            return unsafe { directory_failure(error) };
        }
    };
    let status_flags = unsafe {
        raw_syscall::syscall3(
            raw_syscall::SYS_FCNTL,
            i64::from(file_descriptor),
            i64::from(F_GETFL),
            0,
        )
    };
    if is_linux_error(status_flags) || status_flags as c_int & O_PATH != 0 {
        // Musl tests the fcntl wrapper's -1 result against O_PATH, so both a
        // failed flag lookup and an O_PATH descriptor report EBADF. Neither
        // failure transfers ownership of the caller's descriptor.
        return unsafe { directory_failure(EBADF) };
    }
    if mode & S_IFMT != S_IFDIR {
        // SAFETY: selected `fdopendir` retains the C ENOTDIR boundary.
        return unsafe { directory_failure(ENOTDIR) };
    }

    let stream = unsafe { new_directory_stream(file_descriptor) };
    if !stream.is_null() {
        unsafe { set_close_on_exec(file_descriptor) };
    }
    stream
}

/// Borrow one stream's lock word without viewing the rest of its state.
///
/// # Safety
///
/// `stream` must be a live `DIR *` returned by this leaf.
#[inline(always)]
unsafe fn stream_lock<'a>(stream: *mut DirectoryStream) -> &'a AtomicI32 {
    // SAFETY: the word lives as long as the stream and is only accessed
    // atomically; no other reference covers it.
    unsafe { &*ptr::addr_of!((*stream).lock) }
}

/// Refill and validate one private buffered Linux `getdents64` record.
///
/// # Safety
///
/// `stream` must be a live `DIR *` returned by this leaf whose cursor and
/// buffer no other task accesses for the duration of the call.
#[inline(always)]
unsafe fn next_record(stream: *mut DirectoryStream) -> *mut Dirent {
    // SAFETY: the caller's exclusive cursor contract covers these field
    // projections; none of them overlaps the concurrently accessed lock word.
    let buffer = unsafe { ptr::addr_of_mut!((*stream).buffer).cast::<u8>() };
    let position = unsafe { &mut *ptr::addr_of_mut!((*stream).buffer_position) };
    let end = unsafe { &mut *ptr::addr_of_mut!((*stream).buffer_end) };
    if *position >= *end {
        let result = unsafe {
            raw_syscall::syscall3(
                raw_syscall::SYS_GETDENTS64,
                i64::from((*stream).file_descriptor),
                buffer as usize as i64,
                DIRECTORY_BUFFER_SIZE as i64,
            )
        };
        if result == 0 {
            return ptr::null_mut();
        }
        if is_linux_error(result) {
            // Musl presents deletion of an already-open directory as a normal
            // exhausted stream. Other kernel failures remain observable.
            if result != -i64::from(ENOENT) {
                // SAFETY: the result was checked as Linux's errno encoding.
                unsafe { set_linux_error(result) };
            }
            return ptr::null_mut();
        }
        let length = result as usize;
        if length > DIRECTORY_BUFFER_SIZE {
            // SAFETY: a kernel result larger than the submitted buffer cannot
            // form a valid stream record boundary for this C ABI leaf.
            unsafe { errno::set_errno(EIO) };
            return ptr::null_mut();
        }
        *position = 0;
        *end = length;
    }

    let record = unsafe { buffer.add(*position) };
    let remaining = *end - *position;
    if remaining < LINUX_DIRENT64_HEADER_SIZE {
        *position = *end;
        // SAFETY: selected malformed-record handling owns the C errno result.
        unsafe { errno::set_errno(EIO) };
        return ptr::null_mut();
    }
    let record_length = unsafe { ptr::read_unaligned(record.add(16) as *const u16) } as usize;
    if record_length < LINUX_DIRENT64_HEADER_SIZE
        || record_length > size_of::<Dirent>()
        || record_length > remaining
    {
        *position = *end;
        // SAFETY: selected malformed-record handling owns the C errno result.
        unsafe { errno::set_errno(EIO) };
        return ptr::null_mut();
    }
    let name = unsafe { record.add(LINUX_DIRENT64_HEADER_SIZE) };
    let name_limit = record_length - LINUX_DIRENT64_HEADER_SIZE;
    let mut name_length = 0;
    while name_length < name_limit && unsafe { *name.add(name_length) } != 0 {
        name_length += 1;
    }
    if name_length == name_limit || name_length > DIRECTORY_NAME_MAX {
        *position = *end;
        // SAFETY: selected malformed-record handling owns the C errno result.
        unsafe { errno::set_errno(EIO) };
        return ptr::null_mut();
    }

    *position += record_length;
    unsafe {
        (*stream).tell = ptr::read_unaligned(record.add(8) as *const i64) as c_long;
    }
    record as *mut Dirent
}

// Musl's `src/dirent/opendir.c` object.
static_archive_member! { opendir_source {
    /// Open one pathname as an owned close-on-exec directory stream.
    ///
    /// # Safety
    ///
    /// `path` must point to a readable NUL-terminated pathname for the complete
    /// raw Linux `openat(2)` call, unless the caller deliberately exercises a
    /// kernel pointer-fault path. The caller owns pathname resolution races.
    // Internal callers such as `nftw` reach this one public provider, as they
    // reach musl's separate `opendir.c`; keep it a call rather than an inlined
    // copy now that its body is small.
    #[inline(never)]
    #[no_mangle]
    pub unsafe extern "C" fn opendir(path: *const c_char) -> *mut DirectoryStream {
        // Musl's opendir opens through the public `open`, so the owned
        // runtimes call it; an application definition then reaches this call.
        #[cfg(crabc_x86_owned_runtime)]
        let descriptor = {
            unsafe extern "C" {
                fn open(path: *const c_char, flags: c_int, ...) -> c_int;
            }
            // SAFETY: the caller owns the raw pathname contract.
            let descriptor = unsafe { open(path, (O_RDONLY | O_DIRECTORY | O_CLOEXEC) as c_int) };
            if descriptor < 0 {
                return ptr::null_mut();
            }
            i64::from(descriptor)
        };
        // SAFETY: the caller owns the raw pathname contract; Linux x86's fourth
        // openat word is zero mode and `syscall4` places it in r10.
        #[cfg(not(crabc_x86_owned_runtime))]
        let descriptor = unsafe {
            raw_syscall::syscall4(
                raw_syscall::SYS_OPENAT,
                i64::from(AT_FDCWD),
                path as usize as i64,
                i64::from(O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_LARGEFILE),
                0,
            )
        };
        #[cfg(not(crabc_x86_owned_runtime))]
        {
            if is_linux_error(descriptor) {
                // SAFETY: the result was checked as Linux's errno encoding.
                unsafe { set_linux_error(descriptor) };
                return ptr::null_mut();
            }
            // Musl's `open` follows every O_CLOEXEC descriptor with this fix-up;
            // O_DIRECTORY has already rejected a non-directory.
            unsafe { set_close_on_exec(descriptor as c_int) };
        }
        let stream = unsafe { new_directory_stream(descriptor as c_int) };
        if stream.is_null() {
            // The raw close publishes no errno, so the allocation failure stays
            // the reported error, as in musl's `__syscall(SYS_close, fd)`.
            let _ = unsafe { raw_syscall::syscall1(raw_syscall::SYS_CLOSE, descriptor) };
        }
        stream
    }
}}

// Musl's `src/dirent/fdopendir.c` object.
static_archive_member! { fdopendir_source {
    /// Transfer one existing descriptor into a directory stream on success.
    ///
    /// A failure leaves the descriptor owned by the caller. The selected leaf
    /// rejects an `O_PATH` descriptor with `EBADF` and a non-directory descriptor
    /// with `ENOTDIR`; all other descriptor behavior remains Linux-owned.
    #[no_mangle]
    pub extern "C" fn fdopendir(file_descriptor: c_int) -> *mut DirectoryStream {
        // SAFETY: Linux validates the scalar descriptor and the helper does not
        // dereference caller-provided memory.
        unsafe { adopt_directory_descriptor(file_descriptor) }
    }
}}

// Musl's `src/dirent/closedir.c` object.
static_archive_member! { closedir_source {
    /// Close the owned descriptor and release its stream state.
    ///
    /// # Safety
    ///
    /// `stream` must be a live, exclusive `DIR *` previously returned by this
    /// leaf. The pointer becomes invalid on every return path, and callers must
    /// not concurrently access it or retain `readdir` record pointers afterward.
    #[no_mangle]
    pub unsafe extern "C" fn closedir(stream: *mut DirectoryStream) -> c_int {
        if stream.is_null() {
            // SAFETY: this selected C ABI owns its defensive null-stream errno.
            unsafe { errno::set_errno(EBADF) };
            return -1;
        }
        let file_descriptor = unsafe { (*stream).file_descriptor };
        #[cfg(crabc_x86_owned_runtime)]
        let close_result = {
            unsafe extern "C" {
                fn close(file_descriptor: c_int) -> c_int;
            }
            // SAFETY: this live stream owns its scalar descriptor. The owned
            // close provider coordinates AIO and the cancellation transition
            // before stream state is released.
            unsafe { close(file_descriptor) }
        };
        #[cfg(not(crabc_x86_owned_runtime))]
        let close_result = unsafe {
            raw_syscall::syscall1(raw_syscall::SYS_CLOSE, i64::from(file_descriptor))
        };
        // SAFETY: `stream` is the caller's live exclusive stream; it is not used
        // after release.
        unsafe { release_stream(stream) };
        #[cfg(crabc_x86_owned_runtime)]
        {
            close_result
        }
        #[cfg(not(crabc_x86_owned_runtime))]
        {
            // Linux may have consumed the descriptor even when close reports
            // EINTR. Musl returns success and never retries that number.
            if close_result == -i64::from(EINTR) {
                0
            } else {
                c_status(close_result)
            }
        }
    }
}}

// Musl's `src/dirent/dirfd.c` object.
static_archive_member! { dirfd_source {
    /// Return the descriptor owned by one live directory stream.
    ///
    /// # Safety
    ///
    /// `stream` must be a live, exclusively accessible `DIR *` returned by this
    /// leaf for the duration of the read.
    #[no_mangle]
    pub unsafe extern "C" fn dirfd(stream: *mut DirectoryStream) -> c_int {
        if stream.is_null() {
            // SAFETY: this selected C ABI owns its defensive null-stream errno.
            unsafe { errno::set_errno(EBADF) };
            -1
        } else {
            unsafe { (*stream).file_descriptor }
        }
    }
}}

// Musl's `src/dirent/readdir.c` object.
static_archive_member! { readdir_source {
    /// Read the next validated directory record, or return null at exhaustion.
    ///
    /// # Safety
    ///
    /// `stream` must be a live, exclusively accessible `DIR *` returned by this
    /// leaf. A non-null record pointer borrows private stream storage and remains
    /// valid only until the next directory operation on that stream or `closedir`.
    #[no_mangle]
    pub unsafe extern "C" fn readdir(stream: *mut DirectoryStream) -> *mut Dirent {
        if stream.is_null() {
            // SAFETY: this selected C ABI owns its defensive null-stream errno.
            unsafe { errno::set_errno(EBADF) };
            return ptr::null_mut();
        }
        // SAFETY: the caller's documented live/exclusive stream requirement
        // covers the cursor state for this unlocked musl `readdir`.
        unsafe { next_record(stream) }
    }
}}

/// Read one validated entry name without exposing the private `dirent` layout.
///
/// Normal end-of-stream restores the caller's prior errno, while malformed
/// records and kernel I/O failures return their raw selected errno for the
/// sibling to publish through its own C boundary.
///
/// # Safety
///
/// `stream` must be a live, exclusively accessible `DIR *` returned by this
/// leaf. A returned name borrows its private buffer until the next operation
/// on `stream` or `closedir`.
pub(super) unsafe fn next_entry_name(
    stream: *mut DirectoryStream,
) -> Result<Option<DirectoryEntryName>, c_int> {
    if stream.is_null() {
        return Err(EBADF);
    }
    let saved_errno = unsafe { errno::get_errno() };
    // A zero errno distinguishes normal exhaustion from a null result caused
    // by the selected raw-record/I/O failure path.
    unsafe { errno::set_errno(0) };
    // SAFETY: the caller's live/exclusive stream contract covers the same
    // private cursor state used by readdir.
    let record = unsafe { next_record(stream) };
    let read_errno = unsafe { errno::get_errno() };
    if record.is_null() {
        if read_errno != 0 {
            return Err(read_errno);
        }
        // SAFETY: normal end-of-stream preserves a preexisting errno exactly
        // as the selected public readdir boundary does.
        unsafe { errno::set_errno(saved_errno) };
        return Ok(None);
    }

    let name = unsafe { (*record).name.as_ptr() };
    let mut length = 0;
    while length <= DIRECTORY_NAME_MAX && unsafe { *name.add(length) } != 0 {
        length += 1;
    }
    debug_assert!(length <= DIRECTORY_NAME_MAX);
    // SAFETY: a successful record read does not own errno publication.
    unsafe { errno::set_errno(saved_errno) };
    Ok(Some(DirectoryEntryName {
        bytes: name,
        length,
        entry_type: unsafe { (*record).entry_type },
    }))
}

// Musl's `src/dirent/readdir_r.c` object.
static_archive_member! { readdir_r_source {
    /// Copy the next directory record into caller-owned `struct dirent` storage.
    ///
    /// # Safety
    ///
    /// `stream` must be live and exclusively accessible. `buffer` must designate
    /// writable storage for one complete x86 `struct dirent`, and `result` must
    /// designate writable storage for one record pointer; those regions must not
    /// overlap the private stream state in a way that violates the copy contract.
    #[no_mangle]
    pub unsafe extern "C" fn readdir_r(
        stream: *mut DirectoryStream,
        buffer: *mut Dirent,
        result: *mut *mut Dirent,
    ) -> c_int {
        if stream.is_null() || buffer.is_null() || result.is_null() {
            return EBADF;
        }
        let saved_errno = unsafe { errno::get_errno() };
        let lock = unsafe { stream_lock(stream) };
        musl_lock::lock(lock);
        // SAFETY: a zero errno distinguishes normal exhaustion from readdir's
        // selected error result for this legacy C API.
        unsafe { errno::set_errno(0) };
        // SAFETY: the held stream lock serializes this cursor update with every
        // other readdir_r, seekdir, and rewinddir caller.
        let record = unsafe { next_record(stream) };
        let read_errno = unsafe { errno::get_errno() };
        if read_errno != 0 {
            musl_lock::unlock(lock);
            return read_errno;
        }
        // SAFETY: normal EOF must leave the caller's previous errno observable.
        unsafe { errno::set_errno(saved_errno) };
        let published = if record.is_null() {
            ptr::null_mut()
        } else {
            let record_length = unsafe { (*record).record_length } as usize;
            // SAFETY: `next_record` validates that this raw record fits in the
            // private buffer and in the public 280-byte dirent layout; the caller
            // provides one complete output dirent. Musl copies it before unlocking
            // because another reader may refill the buffer afterward.
            unsafe {
                ptr::copy_nonoverlapping(record.cast::<u8>(), buffer.cast::<u8>(), record_length)
            };
            buffer
        };
        musl_lock::unlock(lock);
        // SAFETY: the caller provides writable result-pointer storage; musl
        // publishes it after releasing the stream.
        unsafe { *result = published };
        0
    }
}}

// `scandir` is an allocation client, not a second allocator.  The x86 thunks
// keep calls at the C ABI spelling even though this crate also owns strong
// realloc/free definitions: a direct Rust extern reference can otherwise be
// folded into the allocator wrapper's backend implementation before the link
// boundary.  The opaque assembly tail calls leave the ordinary C symbols for
// the linker (and the allocation-failure wrapper test) to resolve.
#[cfg(crabc_x86_scandir)]
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    r#"
    .text
    .p2align 4
    .globl __crabc_x86_scandir_cabi_malloc
    .hidden __crabc_x86_scandir_cabi_malloc
    .type __crabc_x86_scandir_cabi_malloc,@function
__crabc_x86_scandir_cabi_malloc:
    jmp malloc
    .size __crabc_x86_scandir_cabi_malloc, .-__crabc_x86_scandir_cabi_malloc

    .p2align 4
    .globl __crabc_x86_scandir_cabi_realloc
    .hidden __crabc_x86_scandir_cabi_realloc
    .type __crabc_x86_scandir_cabi_realloc,@function
__crabc_x86_scandir_cabi_realloc:
    jmp realloc
    .size __crabc_x86_scandir_cabi_realloc, .-__crabc_x86_scandir_cabi_realloc

    .p2align 4
    .globl __crabc_x86_scandir_cabi_free
    .hidden __crabc_x86_scandir_cabi_free
    .type __crabc_x86_scandir_cabi_free,@function
__crabc_x86_scandir_cabi_free:
    jmp free
    .size __crabc_x86_scandir_cabi_free, .-__crabc_x86_scandir_cabi_free
"#
);

#[cfg(all(crabc_x86_scandir, target_arch = "aarch64"))]
core::arch::global_asm!(include_str!("scandir_thunks_aarch64.S"));

#[cfg(crabc_x86_scandir)]
unsafe extern "C" {
    #[link_name = "__crabc_x86_scandir_cabi_malloc"]
    fn cabi_scandir_malloc(size: usize) -> *mut c_void;
    #[link_name = "__crabc_x86_scandir_cabi_realloc"]
    fn cabi_scandir_realloc(pointer: *mut c_void, size: usize) -> *mut c_void;
    #[link_name = "__crabc_x86_scandir_cabi_free"]
    fn cabi_scandir_free(pointer: *mut c_void);
}

#[cfg(crabc_x86_scandir)]
type ScandirSelector = unsafe extern "C" fn(*const Dirent) -> c_int;
#[cfg(crabc_x86_scandir)]
type ScandirComparator = unsafe extern "C" fn(*const *const Dirent, *const *const Dirent) -> c_int;

/// Release one unpublished scandir result list through the selected C
/// allocation boundary.
#[cfg(crabc_x86_scandir)]
unsafe fn scandir_free_partial(names: *mut *mut Dirent, mut count: usize) {
    if names.is_null() {
        return;
    }
    while count != 0 {
        count -= 1;
        // SAFETY: every slot below count was initialized immediately after a
        // successful record allocation; the C free ABI accepts each exact
        // allocation and preserves the active failure errno during cleanup.
        unsafe { cabi_scandir_free(names.add(count).read().cast()) };
    }
    // SAFETY: `names` is the one vector allocation held by this partial list.
    unsafe { cabi_scandir_free(names.cast()) };
}

/// Set the calling thread's cancellation state around scandir's private
/// stream and list, returning the previous state. The standalone feature has no
/// cancellation owner, so there the state does not exist.
#[cfg(crabc_x86_scandir)]
unsafe fn scandir_cancellation_state(state: c_int) -> c_int {
    let mut previous = 0;
    #[cfg(crabc_x86_owned_runtime)]
    // SAFETY: the C ABI takes one pinned state and one writable local int.
    unsafe {
        super::pthread_cancel::pthread_setcancelstate(state, &mut previous)
    };
    #[cfg(not(crabc_x86_owned_runtime))]
    let _ = (state, &mut previous);
    previous
}

/// Adapt scandir's pointer-to-pointer comparator to the existing musl qsort
/// worker's context-bearing callback ABI.
#[cfg(crabc_x86_scandir)]
unsafe extern "C" fn scandir_qsort_compare(
    left: *const c_void,
    right: *const c_void,
    context: *mut c_void,
) -> c_int {
    // SAFETY: scandir passes exactly one non-null C comparator function
    // pointer as qsort context; both input records are adjacent vector slots.
    let comparator: ScandirComparator = unsafe { core::mem::transmute(context) };
    // SAFETY: qsort supplies pointers to `struct dirent *` vector slots, the
    // exact ABI expected by scandir's comparator type.
    unsafe { comparator(left.cast(), right.cast()) }
}

// Musl's `src/dirent/scandir.c` object.
#[cfg(crabc_x86_scandir)]
static_archive_member! { scandir_source {
    /// Collect selected directory records into caller-owned C allocations.
    ///
    /// This is enabled only by the opt-in `x86-scandir` mixed-runtime feature. It
    /// follows musl 1.2.6 `src/dirent/scandir.c`: each accepted transient readdir
    /// record is copied through its exact `d_reclen`, and successful callers free
    /// every returned record followed by the returned pointer vector through the
    /// same C `free` ABI. A zero-result scan stores a null vector and returns zero.
    ///
    /// Three points follow later musl instead. Cancellation is off while the
    /// stream and the list are private, so a cancelled thread cannot lose them.
    /// `selector` sees the errno from before the scan. A failed close of the
    /// finished stream does not discard a complete list.
    ///
    /// # Safety
    ///
    /// `path` must meet `opendir`'s NUL-terminated pathname requirement and
    /// `result` must designate writable storage for one `struct dirent **` on the
    /// successful-result path. If non-null, `selector` receives a transient
    /// readdir record valid only for that callback; if non-null, `comparator`
    /// receives pointers to live returned-record slots while sorting. Both callbacks
    /// must remain valid, obey their C pointer contracts, and return normally:
    /// C++ exceptions and C `longjmp` must not cross this Rust boundary.
    #[cfg(crabc_x86_scandir)]
    #[no_mangle]
    pub unsafe extern "C" fn scandir(
        path: *const c_char,
        result: *mut *mut *mut Dirent,
        selector: Option<ScandirSelector>,
        comparator: Option<ScandirComparator>,
    ) -> c_int {
        // Preserve musl's initialization order: opendir owns its direct failure
        // errno, while a successful scan restores the errno observed immediately
        // after opening.
        let cancellation = unsafe { scandir_cancellation_state(PTHREAD_CANCEL_DISABLE) };
        let directory = unsafe { opendir(path) };
        let saved_errno = unsafe { errno::get_errno() };
        if directory.is_null() {
            unsafe { scandir_cancellation_state(cancellation) };
            return -1;
        }

        let mut names: *mut *mut Dirent = ptr::null_mut();
        let mut count = 0usize;
        let mut length = 0usize;

        loop {
            // Like musl, distinguish ordinary end-of-stream from readdir failure
            // through the selected calling-thread errno slot on every iteration.
            unsafe { errno::set_errno(0) };
            let entry = unsafe { readdir(directory) };
            if entry.is_null() {
                break;
            }
            if let Some(select) = selector {
                // SAFETY: the live directory stream supplies this transient,
                // validated record for the callback's duration only.
                unsafe { errno::set_errno(saved_errno) };
                if unsafe { select(entry.cast_const()) } == 0 {
                    continue;
                }
            }

            if count >= length {
                // Musl's size_t growth sequence is 1, 3, 7, ... . The following
                // multiplication guard is source-faithful: it exits the loop
                // before realloc rather than manufacturing another error policy.
                length = length.wrapping_mul(2).wrapping_add(1);
                if length > usize::MAX / size_of::<*mut Dirent>() {
                    break;
                }
                let replacement = unsafe {
                    cabi_scandir_realloc(
                        names.cast(),
                        length * size_of::<*mut Dirent>(),
                    )
                }
                .cast::<*mut Dirent>();
                if replacement.is_null() {
                    break;
                }
                names = replacement;
            }

            // `next_record` has already checked the Linux record framing and NUL
            // termination. Preserve musl's exact allocated/copy length instead of
            // copying the complete fixed public 280-byte representation.
            let record_length = unsafe { (*entry).record_length } as usize;
            let copy = unsafe { cabi_scandir_malloc(record_length) }.cast::<Dirent>();
            if copy.is_null() {
                break;
            }
            unsafe {
                ptr::copy_nonoverlapping(entry.cast::<u8>(), copy.cast::<u8>(), record_length);
                names.add(count).write(copy);
            }
            count = count.wrapping_add(1);
        }

        // Every exit from the loop leaves its own error in errno, or zero at the
        // end of the directory.
        let error = unsafe { errno::get_errno() };
        let _ = unsafe { closedir(directory) };
        unsafe { scandir_cancellation_state(cancellation) };
        if error != 0 {
            unsafe {
                scandir_free_partial(names, count);
                errno::set_errno(error);
            }
            return -1;
        }
        unsafe { errno::set_errno(saved_errno) };

        if let Some(compare) = comparator {
            // SAFETY: every initialized vector slot owns one full copied record;
            // qsort consumes only this contiguous pointer array and the callback
            // boundary is documented above.
            unsafe {
                crate::x86_64_static_c_abi::qsort::qsort_with_context(
                    names.cast(),
                    count,
                    size_of::<*mut Dirent>(),
                    scandir_qsort_compare,
                    compare as *mut c_void,
                )
            };
        }

        // Match musl's success publication point. In particular, a failed open or
        // scan never writes `result`, and no null-result hardening is introduced.
        unsafe { result.write(names) };
        count as c_int
    }
}}


// Musl's `src/dirent/rewinddir.c` object.
static_archive_member! { rewinddir_source {
    /// Reset a stream to Linux directory offset zero and discard buffered records.
    ///
    /// # Safety
    ///
    /// `stream` must be a live, exclusively accessible `DIR *` returned by this
    /// leaf. The caller owns concurrent directory mutation and cookie semantics.
    #[no_mangle]
    pub unsafe extern "C" fn rewinddir(stream: *mut DirectoryStream) {
        if stream.is_null() {
            // SAFETY: this selected C ABI owns its defensive null-stream errno.
            unsafe { errno::set_errno(EBADF) };
            return;
        }
        let lock = unsafe { stream_lock(stream) };
        musl_lock::lock(lock);
        let result = unsafe {
            raw_syscall::syscall3(
                raw_syscall::SYS_LSEEK,
                i64::from((*stream).file_descriptor),
                0,
                i64::from(SEEK_SET),
            )
        };
        if is_linux_error(result) {
            // SAFETY: the result was checked as Linux's errno encoding.
            unsafe { set_linux_error(result) };
        }
        // SAFETY: the held stream lock serializes this cursor reset.
        unsafe {
            (*stream).buffer_position = 0;
            (*stream).buffer_end = 0;
            (*stream).tell = 0;
        }
        musl_lock::unlock(lock);
    }
}}

// Musl's `src/dirent/seekdir.c` object.
static_archive_member! { seekdir_source {
    /// Seek to one opaque directory cookie and discard buffered records.
    ///
    /// # Safety
    ///
    /// `stream` must be a live, exclusively accessible `DIR *` returned by this
    /// leaf. `offset` must be a cookie previously obtained from this stream for
    /// portable behavior; all other kernel cookie semantics remain Linux-owned.
    #[no_mangle]
    pub unsafe extern "C" fn seekdir(stream: *mut DirectoryStream, offset: c_long) {
        if stream.is_null() {
            // SAFETY: this selected C ABI owns its defensive null-stream errno.
            unsafe { errno::set_errno(EBADF) };
            return;
        }
        let lock = unsafe { stream_lock(stream) };
        musl_lock::lock(lock);
        let result = unsafe {
            raw_syscall::syscall3(
                raw_syscall::SYS_LSEEK,
                i64::from((*stream).file_descriptor),
                offset,
                i64::from(SEEK_SET),
            )
        };
        // SAFETY: the held stream lock serializes this cursor replacement.
        unsafe {
            if is_linux_error(result) {
                set_linux_error(result);
                (*stream).tell = -1;
            } else {
                (*stream).tell = result as c_long;
            }
            (*stream).buffer_position = 0;
            (*stream).buffer_end = 0;
        }
        musl_lock::unlock(lock);
    }
}}

// Musl's `src/dirent/telldir.c` object.
static_archive_member! { telldir_source {
    /// Return the last opaque directory cookie observed by this stream.
    ///
    /// # Safety
    ///
    /// `stream` must be a live, exclusively accessible `DIR *` returned by this
    /// leaf for the duration of the read.
    #[no_mangle]
    pub unsafe extern "C" fn telldir(stream: *mut DirectoryStream) -> c_long {
        if stream.is_null() {
            // SAFETY: this selected C ABI owns its defensive null-stream errno.
            unsafe { errno::set_errno(EBADF) };
            -1
        } else {
            unsafe { (*stream).tell }
        }
    }
}}

// Musl's `src/dirent/alphasort.c` object.
static_archive_member! { alphasort_source {
    /// Compare two directory entries using the selected C/POSIX/C.UTF-8 byte
    /// collation profile.
    ///
    /// # Safety
    ///
    /// `left` and `right` must each point to one valid pointer to a `struct
    /// dirent` whose `d_name` is a readable NUL-terminated byte string.
    #[no_mangle]
    pub unsafe extern "C" fn alphasort(
        left: *const *const Dirent,
        right: *const *const Dirent,
    ) -> c_int {
        let mut left_name = unsafe { (*left).cast::<u8>().add(offset_of!(Dirent, name)) };
        let mut right_name = unsafe { (*right).cast::<u8>().add(offset_of!(Dirent, name)) };
        loop {
            let left_byte = unsafe { *left_name };
            let right_byte = unsafe { *right_name };
            if left_byte != right_byte {
                return i32::from(left_byte) - i32::from(right_byte);
            }
            if left_byte == 0 {
                return 0;
            }
            left_name = unsafe { left_name.add(1) };
            right_name = unsafe { right_name.add(1) };
        }
    }
}}

// Musl's `src/dirent/versionsort.c` object.
static_archive_member! { versionsort_source {
    /// Compare two directory entry names with GNU `versionsort` ordering.
    ///
    /// # Safety
    ///
    /// `left` and `right` must each point to one valid pointer to a `struct
    /// dirent` whose `d_name` is a readable NUL-terminated byte string. The
    /// callback has no allocation or locale state and delegates to the selected
    /// GNU `strverscmp` entry.
    #[no_mangle]
    pub unsafe extern "C" fn versionsort(
        left: *const *const Dirent,
        right: *const *const Dirent,
    ) -> c_int {
        let left_name = unsafe { (*left).cast::<u8>().add(offset_of!(Dirent, name)) };
        let right_name = unsafe { (*right).cast::<u8>().add(offset_of!(Dirent, name)) };
        // SAFETY: the caller's documented pointers provide two readable
        // NUL-terminated directory names for the selected C-string comparator.
        unsafe { byte_strings::strverscmp(left_name.cast(), right_name.cast()) }
    }
}}

// Musl's `src/linux/getdents.c` object.
static_archive_member! { getdents_source {
    /// Fill one caller buffer with raw Linux `getdents64` records.
    ///
    /// # Safety
    ///
    /// `buffer` must designate `length` writable bytes for Linux's complete
    /// `getdents64(2)` call. The caller owns descriptor lifetime, buffer parsing,
    /// filesystem mutation, and any record-pointer lifetime.
    #[no_mangle]
    pub unsafe extern "C" fn getdents(
        file_descriptor: c_int,
        buffer: *mut Dirent,
        length: usize,
    ) -> c_int {
        let length = length.min(DIRECTORY_RESULT_MAX);
        // SAFETY: the caller supplies the full raw Linux output-buffer contract.
        let result = unsafe {
            raw_syscall::syscall3(
                raw_syscall::SYS_GETDENTS64,
                i64::from(file_descriptor),
                buffer as usize as i64,
                length as i64,
            )
        };
        c_status(result)
    }
}}

// Musl's `src/dirent/posix_getdents.c` object.
static_archive_member! { posix_getdents_source {
    /// Fill one caller buffer with raw Linux records when no POSIX extension flag
    /// is requested.
    ///
    /// # Safety
    ///
    /// `buffer` must designate `length` writable bytes for Linux's complete
    /// `getdents64(2)` call when `flags` is zero. The caller owns descriptor and
    /// output-buffer lifetime, filesystem mutation, and record parsing.
    #[no_mangle]
    pub unsafe extern "C" fn posix_getdents(
        file_descriptor: c_int,
        buffer: *mut c_void,
        length: usize,
        flags: c_int,
    ) -> isize {
        if flags != 0 {
            // SAFETY: selected POSIX extension flags have one explicit unsupported
            // boundary rather than a broad flag-translation layer.
            unsafe { errno::set_errno(EOPNOTSUPP) };
            return -1;
        }
        let length = length.min(DIRECTORY_RESULT_MAX);
        // SAFETY: the caller supplies the full raw Linux output-buffer contract.
        let result = unsafe {
            raw_syscall::syscall3(
                raw_syscall::SYS_GETDENTS64,
                i64::from(file_descriptor),
                buffer as usize as i64,
                length as i64,
            )
        };
        c_ssize_status(result)
    }
}}
