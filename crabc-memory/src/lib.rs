//! crabc's `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp` for a program that still links musl.
//!
//! musl's x86-64 `memcpy` starts a string move for every length, which costs a copy of a few bytes
//! many times the copy itself. A static musl program replaces the five by naming this crate once:
//!
//! ```ignore
//! use crabc_memory as _;
//! ```
//!
//! The linker then finds these symbols before musl's. No build script, C compiler or linker flag is
//! needed. The code is libc's own `memory.rs`, not a copy of it. On every other target the crate is
//! empty and changes nothing: musl's AArch64 routines already copy short ranges well.
#![no_std]
#![allow(unused_macros)]

#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
include!("../../libc/src/c_abi/x86_64/static_archive_member.rs");

#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
#[path = "../../libc/src/c_abi/x86_64/memory.rs"]
mod memory;
