//! Darwin pipe creation over libSystem `pipe` and `fcntl`.

use core::ffi::c_int;

use super::errno::{self, Errno, Result};
use super::sys;
use crate::OwnedFd;

/// The maximum size of an atomically written pipe record on Darwin.
pub const PIPE_BUF: usize = sys::PIPE_BUF;

bitflags::bitflags! {
    /// Flags accepted by [`pipe_with`], with Darwin values.
    ///
    /// Darwin has no packet-mode pipes, so there is no `DIRECT` flag. Unknown
    /// bits are retained so that [`pipe_with`] can reject them with
    /// [`crate::Errno::INVAL`].
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub struct PipeFlags: u32 {
        /// `O_NONBLOCK`.
        const NONBLOCK = sys::O_NONBLOCK.cast_unsigned();
        /// `O_CLOEXEC`.
        const CLOEXEC = sys::O_CLOEXEC.cast_unsigned();
        /// Preserve unknown bits for libSystem validation.
        const _ = !0;
    }
}

/// Creates a pipe and applies the requested flags to both ends.
///
/// macOS 26 has no `pipe2`, so the pipe is created with `pipe` and each flag
/// is set with `fcntl` afterwards. A `fork` on another thread between those
/// calls gives its child copies of both ends without close-on-exec; a child
/// that then `exec`s keeps them open, and a reader in this process may not
/// see end-of-file until that program exits. Bits outside [`PipeFlags`] fail
/// with [`Errno::INVAL`] before any descriptor is created.
pub fn pipe_with(flags: PipeFlags) -> Result<(OwnedFd, OwnedFd)> {
    if !(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).contains(flags) {
        return Err(Errno::INVAL);
    }
    let mut fds: [c_int; 2] = [-1, -1];
    // SAFETY: `fds` is writable storage for the two descriptors `pipe`
    // stores on success, and it stays live for the call.
    errno::check(unsafe { sys::pipe(fds.as_mut_ptr()) })?;
    let [reader, writer] = fds;
    // SAFETY: a successful `pipe` stored two new, non-negative descriptors;
    // ownership of the read end transfers to this owner.
    let reader = unsafe { OwnedFd::from_raw_fd(reader) };
    // SAFETY: as above, for the write end.
    let writer = unsafe { OwnedFd::from_raw_fd(writer) };
    for end in [&reader, &writer] {
        let fd = end.as_raw_fd();
        if flags.contains(PipeFlags::CLOEXEC) {
            // SAFETY: `F_SETFD` takes one `int` and touches no caller memory.
            errno::check(unsafe { sys::fcntl(fd, sys::F_SETFD, sys::FD_CLOEXEC) })?;
        }
        if flags.contains(PipeFlags::NONBLOCK) {
            // SAFETY: a new pipe end has no other status flags to preserve;
            // `F_SETFL` takes one `int` and touches no caller memory.
            errno::check(unsafe { sys::fcntl(fd, sys::F_SETFL, sys::O_NONBLOCK) })?;
        }
    }
    Ok((reader, writer))
}
