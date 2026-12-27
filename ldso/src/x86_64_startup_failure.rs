//! The lines that tell a user why a program did not start, in musl's words.
//! Each line is one write, so lines of several processes do not mix.

use super::*;

const SYS_WRITEV: i64 = if cfg!(target_arch = "aarch64") { 66 } else { 20 };

unsafe fn line(parts: &[&[u8]]) {
    #[repr(C)]
    struct IoVector { base: *const u8, length: usize }
    let mut vectors = [const { IoVector { base: core::ptr::null(), length: 0 } }; 8];
    for (vector, part) in vectors.iter_mut().zip(parts) {
        *vector = IoVector { base: part.as_ptr(), length: part.len() };
    }
    unsafe { syscall3(SYS_WRITEV, 2, vectors.as_ptr() as i64, parts.len() as i64); }
}

/// The pathname musl shows for an object. The kernel-mapped program keeps an
/// empty search name, so it is named as the caller started it.
unsafe fn object_name(object: &Object) -> &[u8] {
    match unsafe { object.search_name.bytes() } {
        b"" => unsafe { x86_64_library_search::application() },
        name => name,
    }
}

/// musl's `strerror` text for the errors that opening and mapping can report.
fn error_text(errno: i32) -> &'static [u8] {
    match errno {
        1 => b"Operation not permitted",
        2 => b"No such file or directory",
        5 => b"I/O error",
        ENOEXEC => b"Exec format error",
        12 => b"Out of memory",
        13 => b"Permission denied",
        20 => b"Not a directory",
        EISDIR => b"Is a directory",
        22 => b"Invalid argument",
        23 => b"Too many open files in system",
        24 => b"No file descriptors available",
        36 => b"Filename too long",
        40 => b"Symbolic link loop",
        _ => b"No error information",
    }
}

pub(super) unsafe fn missing_library(name: &[u8], errno: i32, requester: &Object) {
    unsafe {
        line(&[b"Error loading shared library ", name, b": ", error_text(errno),
            b" (needed by ", object_name(requester), b")\n"]);
    }
}

pub(super) unsafe fn missing_symbol(object: &Object, symbol: &[u8]) {
    unsafe { line(&[b"Error relocating ", object_name(object), b": ", symbol, b": symbol not found\n"]); }
}
