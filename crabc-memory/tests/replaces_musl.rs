//! A static musl program that names the crate runs on its routines. `compat/x86_64/libc_memory_probe.c`
//! owns their exact behavior at guard pages.
#![cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]

use crabc_memory as _;
use std::ffi::c_void;
use std::hint::black_box;

extern "C" {
    fn memcpy(destination: *mut c_void, source: *const c_void, length: usize) -> *mut c_void;
    fn __memcpy_fwd(destination: *mut c_void, source: *const c_void, length: usize) -> *mut c_void;
}

#[test]
fn musl_memcpy_is_not_linked() {
    // In musl both names are one address. Here `memcpy` is a routine of its own.
    assert_ne!(memcpy as *const () as usize, __memcpy_fwd as *const () as usize);
}

#[test]
fn copies_and_moves_match_a_byte_loop() {
    let source: Vec<u8> = (0..9000u32).map(|index| (index * 31 + index / 256) as u8).collect();
    for length in (0..=700).chain([4032, 4095, 4096, 4097, 4160, 8192]) {
        for (from, to) in [(0, 0), (1, 0), (0, 1), (7, 33), (64, 5), (5, 64)] {
            let mut copied = vec![0xAA; length + 80];
            copied[to..to + black_box(length)].copy_from_slice(&source[from..from + length]);
            for (index, byte) in copied.iter().enumerate() {
                let wanted = if (to..to + length).contains(&index) { source[index - to + from] } else { 0xAA };
                assert_eq!(*byte, wanted, "{length} bytes from {from} to {to}, at {index}");
            }
            let mut moved = source.clone();
            moved.copy_within(from..from + black_box(length), to);
            assert!(moved[to..to + length] == source[from..from + length], "{length} bytes moved from {from} to {to}");
            assert!(moved[..to] == source[..to] && moved[to + length..] == source[to + length..]);
        }
    }
}
