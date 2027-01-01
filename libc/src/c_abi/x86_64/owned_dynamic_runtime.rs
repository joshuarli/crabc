//! Installed shared-libc process composition over the canonical x86 leaves.
//!
//! This module selects lifecycle ownership, not a second libc implementation.
//! The same errno, allocator, environment, pthread and FILE registries remain
//! siblings in the target root. Loader initial TLS is retained for all workers;
//! runtime module growth and unloading are outside this module.

use super::{
    auxv_observation, environment, errno, immediate_termination, kernel_page_size, startup_security,
};
#[path = "process_exit.rs"]
pub(super) mod process_exit;
#[path = "dynamic_main_thread_runtime_v1_lifecycle.rs"]
mod startup;
#[path = "conventional_startup_v1.rs"]
mod conventional_startup;

pub(super) unsafe fn prepare(argc: core::ffi::c_int, argv: *const *const core::ffi::c_char) -> bool {
    if !unsafe { super::static_tls::attach_initial_thread() } { return false; }
    // SAFETY: the dynamic TLS owner installed this initial task's concrete
    // FS+32 cache word above.  Publish the process-lifetime cancellation
    // state before process globals or executable constructors are visible;
    // the signal handler and delivery transaction remain a separate owner.
    unsafe { super::pthread_create_join::publish_initial_selected_pthread_cancellation_state() };
    #[cfg(feature = "x86-owned-dynamic-bitmap")]
    if !kernel_page_size::kernel_page_size().is_some_and(|size| {
        // SAFETY: startup published the initial auxv and attached TLS before allocator users or constructors.
        unsafe { crabc_allocator::initialize(size) }
    }) {
        return false;
    }
    // The authenticated loader handoff owns TLS mappings only. No allocator
    // pointer crosses it. Publish the native process owner after startup's
    // environment/auxv/security handoff, before preinit or DSO constructors.
    #[cfg(feature = "x86-owned-dynamic-native-shadow")]
    {
        let saved_errno = unsafe { errno::get_errno() };
        let ready = auxv_observation::initial_page_size().is_some_and(|page_size| unsafe {
            super::native_mimalloc_lifecycle::initialize_selected_process(page_size)
        });
        unsafe { errno::set_errno(saved_errno) };
        if !ready { return false; }
    }
    unsafe { super::process_globals::install(argc, argv) };
    true
}

pub(super) unsafe fn flush_on_exit() {
    unsafe { super::stdio_standard::flush_all_on_exit() };
}

/// Complete ordinary process exit for the final selected pthread task.
///
/// The shared pthread registry has committed the unique final live task after
/// cleanup/TSD teardown. This startup owner still owns process registrations,
/// executable and loader finalization, and buffered stdio; the loader's main
/// TLS mapping remains process-lifetime storage throughout those callbacks.
pub(super) unsafe fn exit(status: core::ffi::c_int) -> ! {
    unsafe { startup::exit(status) }
}
