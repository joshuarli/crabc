use crabc_allocator::initialize;

unsafe extern "C" {
    safe fn getauxval(key: usize) -> usize;
}

#[test]
fn rejects_invalid_and_conflicting_page_sizes() {
    let actual = getauxval(6);
    let other = if actual == 4096 { 16384 } else { 4096 };
    // SAFETY: rejected sizes cannot publish a page size; this isolated process
    // has no allocator users, and successful initialization uses AT_PAGESZ.
    unsafe {
        for invalid in [0, 1, 8192, usize::MAX] {
            assert!(!initialize(invalid));
        }
        assert!(initialize(actual));
        assert!(initialize(actual));
        assert!(!initialize(other));
        assert!(initialize(actual));
    }
}
