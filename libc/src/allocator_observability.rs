// Public allocator observation over the native Crabc bitmap backend.
//
// Keep this leaf separate from the allocation entries: `malloc_usable_size`
// is its own capability and has strong ELF binding, while the basic
// allocation entries deliberately retain their weak interposition contract.

#[no_mangle]
pub unsafe extern "C" fn malloc_usable_size(ptr: *mut c_void) -> usize {
    if ptr.is_null() {
        return 0;
    }
    // SAFETY: the null case returned above. The caller supplies a live
    // allocation from the selected provider.
    unsafe { crabc_allocator::abi::malloc_usable_size(ptr.cast_const()) }
}
