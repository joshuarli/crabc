use super::*;
use super::super::x86_64_initial_graph_state::ObjectIdentity;

struct Image(*mut u8);
impl Image {
    fn new() -> Self {
        let mapping = unsafe { syscall6(SYS_MMAP, 0, PAGE as i64,
            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
        assert!(!is_linux_error(mapping));
        let image = Self(mapping as *mut u8);
        image.word(0, PT_LOAD as u64 | ((PF_R | PF_W) as u64) << 32);
        image.word(32, PAGE as u64);
        image.word(40, PAGE as u64);
        image.word(56, PT_DYNAMIC as u64);
        image.word(72, 0x400);
        image.word(88, 32);
        image.word(96, 32);
        image.word(0x400, DT_DEBUG);
        image.word(0x218, 1 | (0x11u64 << 32) | (1u64 << 48));
        image.word(0x220, 0x500);
        image.word(0x228, 8);
        unsafe { core::ptr::copy_nonoverlapping(b"\0_dl_debug_addr\0".as_ptr(), image.0.add(0x300), 16); }
        // One-bucket SysV table: nbucket 1, nchain 2, bucket[0] = symbol 1,
        // and both chains terminate.
        for (offset, value) in [(0x340, 1u32), (0x344, 2), (0x348, 1), (0x34c, 0), (0x350, 0)] {
            unsafe { image.0.add(offset).cast::<u32>().write(value); }
        }
        image
    }
    fn word(&self, offset: usize, value: u64) { unsafe { self.0.add(offset).cast::<u64>().write(value); } }
    fn object(&self, libc: bool) -> Object {
        Object { base: self.0 as u64, phdr: self.0, phnum: 2,
            dynamic: unsafe { self.0.add(0x400) },
            symtab: unsafe { self.0.add(0x200) }, symcount: 2,
            strtab: unsafe { self.0.add(0x300) }, strsz: 16,
            symbol_lookup: SymbolLookupTable::Sysv {
                bucket_count: 1, buckets: unsafe { self.0.add(0x348).cast() },
                chains: unsafe { self.0.add(0x34c).cast() }, symbol_count: 2,
            },
            role: if libc { ObjectRole::Library } else { ObjectRole::Main },
            canonical_libc_identity: libc.then_some(ObjectIdentity { device: 1, inode: 2 }),
            ..EMPTY_OBJECT }
    }
}
impl Drop for Image {
    fn drop(&mut self) { unsafe { syscall2(SYS_MUNMAP, self.0 as i64, PAGE as i64); } }
}

#[test]
fn debugger_publication_preserves_one_pointer_and_rejects_wrong_receiver_metadata() {
    let main = Image::new();
    let libc = Image::new();
    let objects = [main.object(false), libc.object(true)];
    let prepared = unsafe { PreparedInitialDebugger::prepare(&objects) }.unwrap();
    unsafe { prepared.relocate(); }
    assert_eq!(unsafe { read_u64(libc.0.add(0x500)) }, address() as u64);
    assert_eq!(unsafe { read_u64(main.0.add(0x408)) }, address() as u64);
    for (offset, replacement) in [(0x218, 1 | (0x21u64 << 32) | (1u64 << 48)),
        (0x218, 1 | (0x11u64 << 32) | (2u64 << 40) | (1u64 << 48)),
        (0x218, 1 | (0x11u64 << 32)), (0x220, 0x501), (0x228, 40)] {
        let saved = unsafe { read_u64(libc.0.add(offset)) };
        libc.word(offset, replacement);
        assert!(unsafe { PreparedInitialDebugger::prepare(&objects) }.is_none(), "offset {offset:#x}");
        libc.word(offset, saved);
    }
    let mut missing = objects;
    missing[1].canonical_libc_identity = None;
    assert!(unsafe { PreparedInitialDebugger::prepare(&missing) }.is_none());
    let mut ambiguous = objects;
    ambiguous[0].canonical_libc_identity = ambiguous[1].canonical_libc_identity;
    assert!(unsafe { PreparedInitialDebugger::prepare(&ambiguous) }.is_none());
}

#[test]
fn debugger_dynamic_tag_may_be_absent_but_must_be_unique_and_writable() {
    let main = Image::new();
    let libc = Image::new();
    let objects = [main.object(false), libc.object(true)];
    main.word(0x400, 0);
    assert!(unsafe { PreparedInitialDebugger::prepare(&objects) }.is_some());
    main.word(0x400, DT_DEBUG);
    main.word(96, 48);
    main.word(0x410, DT_DEBUG);
    assert!(unsafe { PreparedInitialDebugger::prepare(&objects) }.is_none());
    main.word(0x410, 0);
    main.word(0, PT_LOAD as u64 | (PF_R as u64) << 32);
    assert!(unsafe { PreparedInitialDebugger::prepare(&objects) }.is_none());
}

#[test]
fn debugger_add_guard_restores_consistent_on_every_transaction_exit() {
    let guard = RuntimeGuard::acquire();
    let operation = || -> Result<(), ()> {
        let _notification = AddNotification::begin(&guard);
        assert_eq!(unsafe { (*RENDEZVOUS.0.get()).state }, RT_ADD);
        Err(())
    };
    assert!(operation().is_err());
    assert_eq!(unsafe { (*RENDEZVOUS.0.get()).state }, RT_CONSISTENT);
    {
        let _notification = AddNotification::begin(&guard);
        assert_eq!(unsafe { (*RENDEZVOUS.0.get()).state }, RT_ADD);
    }
    assert_eq!(unsafe { (*RENDEZVOUS.0.get()).state }, RT_CONSISTENT);
}

fn two_object_graph() -> super::super::x86_64_initial_graph_state::InitialGraphState {
    use super::super::x86_64_initial_graph_state::{InitialGraphState, ObjectAdmission};
    let mut graph = InitialGraphState::new(ObjectIdentity { device: 1, inode: 0 });
    assert!(matches!(graph.admit_mapped(ObjectIdentity { device: 1, inode: 1 }), Ok(ObjectAdmission::New { .. })));
    graph.attach_needed(0, 1).unwrap();
    graph.finish_discovery(1).unwrap();
    graph.finish_discovery(0).unwrap();
    graph
}

// As in musl, relocation does not reserve the debugger slots: a RELATIVE
// write into either published slot is applied, and the debugger publication
// that follows word relocation replaces it. A write beside a slot keeps its
// relocated value.
#[test]
fn debugger_publication_replaces_a_relocation_of_its_slot() {
    for (image_index, target, published) in [(1usize, 0x500u64, true), (1, 0x508, false),
        (0, 0x408, true), (0, 0x410, false)] {
        let main = Image::new();
        let libc = Image::new();
        let images = [&main, &libc];
        // One RELATIVE record at 0x600 writing `target` in the chosen image.
        images[image_index].word(0x600, target);
        images[image_index].word(0x608, R_X86_64_RELATIVE as u64);
        images[image_index].word(0x610, 0x40);
        let objects = [main.object(false), libc.object(true)];
        let debugger = unsafe { PreparedInitialDebugger::prepare(&objects) }.unwrap();
        let mut relocated = objects;
        relocated[image_index].rela = unsafe { images[image_index].0.add(0x600) };
        relocated[image_index].relasz = 24;
        // The unit graph has no canonical-libc startup import to validate.
        relocated[1].canonical_libc_identity = None;
        let result = unsafe {
            super::super::x86_64_general_relocation::relocate_initial_graph_with_debugger(
                &two_object_graph(), &mut relocated, &debugger)
        };
        assert!(result.is_some(), "target {target:#x}");
        let expected = if published { address() as u64 } else { images[image_index].0 as u64 + 0x40 };
        assert_eq!(unsafe { read_u64(images[image_index].0.add(target as usize)) }, expected, "target {target:#x}");
    }
}

#[test]
fn initial_preflight_restores_main_buckets_after_an_unresolved_import() {
    let main = Image::new();
    let libc = Image::new();
    let mut objects = [main.object(false), libc.object(true)];
    let graph = two_object_graph();
    // SAFETY: Both parsed images own their mappings for the whole transaction.
    let debugger = unsafe { PreparedInitialDebugger::prepare(&objects) }.unwrap();
    let SymbolLookupTable::Sysv { buckets: original, .. } = objects[0].symbol_lookup
        else { panic!("fixture uses SysV"); };
    objects[1].canonical_libc_identity = None;
    // The only main bucket contains a valid undefined symbol, so it is
    // eligible for pruning. A missing provider follows an admitted RELATIVE.
    main.word(0x218, 1 | (0x11u64 << 32));
    main.word(0x220, 0);
    main.word(0x228, 0);
    main.word(0x300, u64::from_le_bytes(*b"\0missing"));
    main.word(0x308, 0);
    main.word(0x600, 0x508);
    main.word(0x608, u64::from(R_X86_64_RELATIVE));
    main.word(0x610, 0x40);
    main.word(0x618, 0x510);
    main.word(0x620, u64::from(R_X86_64_GLOB_DAT) | (1 << 32));
    main.word(0x628, 0);
    // SAFETY: The two complete RELA records lie in the main fixture mapping.
    objects[0].rela = unsafe { main.0.add(0x600) };
    objects[0].relasz = 48;
    objects[0].relro_virtual_address = 0x500;
    objects[0].relro_byte_len = 0x100;

    // SAFETY: The debugger and all parsed records still refer to the live images.
    let result = unsafe {
        super::super::x86_64_general_relocation::relocate_initial_graph_with_debugger(
            &graph, &mut objects, &debugger)
    };
    assert!(result.is_none());
    assert!(matches!(objects[0].symbol_lookup, SymbolLookupTable::Sysv { buckets, .. } if buckets == original));
    // SAFETY: Both destinations lie inside the main fixture mapping.
    assert_eq!(unsafe { read_u64(main.0.add(0x508)) }, 0);
    assert_eq!(unsafe { read_u64(main.0.add(0x510)) }, 0);

    // SAFETY: The two owned mappings have distinct, live 16-byte strings.
    unsafe { core::ptr::copy_nonoverlapping(libc.0.add(0x300), main.0.add(0x300), 16); }
    // SAFETY: The retry uses the same admitted graph with the provider's name.
    let result = unsafe {
        super::super::x86_64_general_relocation::relocate_initial_graph_with_debugger(
            &graph, &mut objects, &debugger)
    };
    assert!(result.is_some());
    assert!(matches!(objects[0].symbol_lookup, SymbolLookupTable::Sysv { buckets, .. } if buckets == original));
    // SAFETY: Both destinations lie inside the main fixture mapping.
    assert_eq!(unsafe { read_u64(main.0.add(0x508)) }, main.0 as u64 + 0x40);
    assert_eq!(unsafe { read_u64(main.0.add(0x510)) }, libc.0 as u64 + 0x500);
}
