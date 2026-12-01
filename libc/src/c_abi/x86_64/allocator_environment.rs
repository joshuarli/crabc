//! Hidden environment accessor for the pinned C mimalloc backend.
//!
//! The product builders compile unedited upstream `src/prim/unix/prim.c` with
//! `-Denviron=(*__crabc_allocator_environ())`, so its `_mi_prim_getenv` scans
//! the vector this returns. Secure execution, as cached by
//! super::startup_security, supplies an empty vector so a privileged process
//! never honors caller-controlled `MIMALLOC_*` options; otherwise the live C
//! `environ` is returned. On x86-64 automatic initialization also uses the
//! empty vector when the bounded environment scan finds no allocator options.
//! The symbol is hidden and never part of the C ABI.

use core::{ffi::c_char, ptr};
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicBool, Ordering};

use super::startup_security;

core::arch::global_asm!(".hidden __crabc_allocator_environ");

unsafe extern "C" {
    static mut environ: *mut *mut c_char;
}

static mut EMPTY_ENVIRONMENT: [*mut c_char; 1] = [ptr::null_mut()];
static mut EMPTY_ENVIRONMENT_POINTER: *mut *mut c_char = ptr::addr_of_mut!(EMPTY_ENVIRONMENT).cast();

#[cfg(target_arch = "x86_64")]
static DEFAULT_OPTIONS: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
unsafe fn options_absent() -> bool {
    // SAFETY: The selected initial task owns the environment during allocator
    // initialization, before the first owned worker can run.
    let environment = unsafe { ptr::addr_of!(environ).read() };
    if environment.is_null() {
        return false;
    }
    // The pinned Unix primitive considers at most 10,000 environment entries,
    // and its only caller uses ASCII case-insensitive mimalloc_ option names.
    for index in 0..10_000 {
        // SAFETY: Each preceding vector element was non-null.
        let entry = unsafe { environment.add(index).read() }.cast::<u8>();
        if entry.is_null() {
            return true;
        }
        if b"mimalloc_".iter().enumerate().all(|(offset, wanted)| {
            // SAFETY: The previously matched bytes were all non-NUL.
            let byte = unsafe { entry.add(offset).read() };
            byte.eq_ignore_ascii_case(wanted)
        }) {
            return false;
        }
    }
    false
}

/// # Safety
/// The caller uniquely owns the allocator's automatic process initialization
/// on the initial task, before another task can mutate the environment.
#[cfg(target_arch = "x86_64")]
pub(super) unsafe fn initialize_options(initialize: unsafe extern "C" fn()) {
    // SAFETY: The lifecycle caller exclusively owns initial option evaluation.
    let default_options = !startup_security::is_secure() && unsafe { options_absent() };
    DEFAULT_OPTIONS.store(default_options, Ordering::Relaxed);
    // SAFETY: The lifecycle caller owns the one-shot automatic initializer.
    unsafe { initialize() };
    DEFAULT_OPTIONS.store(false, Ordering::Relaxed);
}

/// Return the address of the environment vector the C allocator may scan.
#[no_mangle]
pub extern "C" fn __crabc_allocator_environ() -> *mut *mut *mut c_char {
    #[cfg(target_arch = "x86_64")]
    if DEFAULT_OPTIONS.load(Ordering::Relaxed) {
        return ptr::addr_of_mut!(EMPTY_ENVIRONMENT_POINTER);
    }
    if startup_security::is_secure() {
        ptr::addr_of_mut!(EMPTY_ENVIRONMENT_POINTER)
    } else {
        ptr::addr_of_mut!(environ)
    }
}
