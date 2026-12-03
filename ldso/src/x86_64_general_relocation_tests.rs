extern crate std;
use super::*;

unsafe fn word_value(
    scope: &SymbolScope<'_>, objects: &[Object], owner: usize,
    kind: u32, index: usize, addend: i64,
) -> Option<u64> {
    // SAFETY: The fixture supplies its own readable mappings and scope.
    unsafe { word_resolution(scope, objects, owner, 0, kind, index, addend, false, None,
        #[cfg(feature = "x86_64-owned-dynamic-runtime")]
        None,
    ) }?
}

unsafe fn preflight_object(scope: &SymbolScope<'_>, objects: &[Object], owner: usize) -> Option<()> {
    // SAFETY: The fixture supplies its own readable mappings and scope.
    unsafe { preflight_object_words(scope, objects, owner, false,
        #[cfg(feature = "x86_64-owned-dynamic-runtime")]
        None,
        |_| Some(())
    ) }
}
use core::ops::{Deref, DerefMut};
use super::super::x86_64_initial_graph_state::{ObjectAdmission, ObjectIdentity};

// Relocation tests build small fixed graphs in local arrays.
const TEST_OBJECTS: usize = 32;
const IMAGE_BYTES: usize = 0x2000;
const IMAGE_SYMTAB: usize = 0x200;
const IMAGE_STRTAB: usize = 0x300;
const IMAGE_HASH: usize = 0x380;
const IMAGE_RELA: usize = 0x400;
const IMAGE_DATA: usize = 0x1000;
const IMAGE_METADATA_BYTES: usize = 0x800;
const IMAGE_DATA_BYTES: usize = 512;

#[test]
fn binding_slots_require_relro_in_hardened_profile() {
    for kind in [R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT] {
        let mut image = Image::new();
        image.symbol(1, 1, 2, 0, 0, 0, 0);
        image.rela(IMAGE_DATA as u64, kind, 1, 0);
        let mut object = image.object(false);
        object.relro_byte_len = 0;
        let scope = SymbolScope { indices: &[0], module_count: 0, static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
        let without = unsafe { preflight_object(&scope, &[object], 0) };
        assert_eq!(without.is_some(), !cfg!(crabc_hardened));
        object.relro_virtual_address = IMAGE_DATA as u64;
        object.relro_byte_len = IMAGE_DATA_BYTES as u64;
        assert!(unsafe { preflight_object(&scope, &[object], 0) }.is_some());
        object.relro_virtual_address = (IMAGE_DATA + 4096) as u64;
        assert_eq!(unsafe { preflight_object(&scope, &[object], 0) }.is_some(), !cfg!(crabc_hardened));
    }
}

#[test]
fn symbol_address_slots_require_relro_in_hardened_profile() {
    for kind in [R_64, R_X86_64_PC32] {
        if cfg!(target_arch = "aarch64") && kind == R_X86_64_PC32 { continue; }
        let mut image = Image::new();
        image.symbol(1, 1, 2, 0, 1, IMAGE_DATA as u64, 8);
        image.rela(IMAGE_DATA as u64, kind, 1, 0);
        let mut object = image.object(false);
        object.relro_byte_len = 0;
        let scope = SymbolScope { indices: &[0], module_count: 0, static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
        assert_eq!(unsafe { preflight_object(&scope, &[object], 0) }.is_some(), !cfg!(crabc_hardened));
        object.relro_virtual_address = IMAGE_DATA as u64;
        object.relro_byte_len = IMAGE_DATA_BYTES as u64;
        assert!(unsafe { preflight_object(&scope, &[object], 0) }.is_some());
    }
}

// The structural relocation tests mutate words and records after borrowing
// `Object`s. Keep those convenient views, but point every view into one
// declared PT_LOAD rather than putting dynsym, strings and RELA records in
// unrelated Rust allocations. That is the same physical-address invariant
// production direct indexed-symbol validation requires.
pub(super) struct ImageData(*mut [u64; 64]);
impl Deref for ImageData {
    type Target = [u64; 64];
    fn deref(&self) -> &Self::Target { unsafe { &*self.0 } }
}
impl DerefMut for ImageData {
    fn deref_mut(&mut self) -> &mut Self::Target { unsafe { &mut *self.0 } }
}

struct ImageSymbols(*mut [[u64; 3]; 5]);
impl Deref for ImageSymbols {
    type Target = [[u64; 3]; 5];
    fn deref(&self) -> &Self::Target { unsafe { &*self.0 } }
}
impl DerefMut for ImageSymbols {
    fn deref_mut(&mut self) -> &mut Self::Target { unsafe { &mut *self.0 } }
}

struct ImageRelocations(*mut [[u64; 3]; 4]);
impl Deref for ImageRelocations {
    type Target = [[u64; 3]; 4];
    fn deref(&self) -> &Self::Target { unsafe { &*self.0 } }
}
impl DerefMut for ImageRelocations {
    fn deref_mut(&mut self) -> &mut Self::Target { unsafe { &mut *self.0 } }
}

pub(super) struct Image {
    // One owned anonymous mapping backs all raw ELF views. It is an explicit
    // interior-mutability boundary: the typed views below never originate
    // from a shared whole-image reference, and Drop retires this exact map.
    // Its isolated data page also lets the deferred-RELRO test protect a
    // genuine page without involving allocator storage.
    storage: *mut u8,
    pub(super) data: ImageData,
    symbols: ImageSymbols,
    relocations: ImageRelocations,
    count: usize,
}
impl Image {
    pub(super) fn new() -> Self {
        let storage = unsafe { syscall6(SYS_MMAP, 0, IMAGE_BYTES as i64,
            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
        assert!(!is_linux_error(storage));
        let base = storage as *mut u8;
        unsafe { core::ptr::write_bytes(base, 0, IMAGE_BYTES) };
        let mut image = Self {
            data: ImageData(unsafe { base.add(IMAGE_DATA).cast() }),
            symbols: ImageSymbols(unsafe { base.add(IMAGE_SYMTAB).cast() }),
            relocations: ImageRelocations(unsafe { base.add(IMAGE_RELA).cast() }),
            storage: base, count: 0,
        };
        // The metadata and destination live in distinct declared loads, as
        // in an ELF image: parser-consumed bytes are file-backed/readable,
        // while 512 destination bytes remain the bounded writable range.
        // Tests do not execute either mapping; PF_X preserves ordinary
        // callable-address validation.
        image.put_u32(0, PT_LOAD);
        image.put_u32(4, PF_R | PF_X);
        image.put_u64(16, 0);
        image.put_u64(32, IMAGE_METADATA_BYTES as u64);
        image.put_u64(40, IMAGE_METADATA_BYTES as u64);
        image.put_u64(48, 4096);
        image.put_u32(56, PT_LOAD);
        image.put_u32(60, PF_R | PF_W | PF_X);
        image.put_u64(56 + 16, IMAGE_DATA as u64);
        image.put_u64(56 + 32, IMAGE_DATA_BYTES as u64);
        image.put_u64(56 + 40, IMAGE_DATA_BYTES as u64);
        image.put_u64(56 + 48, 4096);
        unsafe { core::ptr::copy_nonoverlapping(b"\0value\0".as_ptr(), base.add(IMAGE_STRTAB), 7) };
        // One valid SysV bucket exposes index one for the fixture's `value`
        // name. Direct relocation-indexed accesses remain independently
        // checked, just as a GNU all-zero export table can retain imports.
        image.put_u32(IMAGE_HASH, 1);
        image.put_u32(IMAGE_HASH + 4, 5);
        image.put_u32(IMAGE_HASH + 8, 1);
        image
    }
    fn put_u32(&mut self, offset: usize, value: u32) {
        unsafe { core::ptr::copy_nonoverlapping(value.to_le_bytes().as_ptr(), self.storage.cast::<u8>().add(offset), 4) };
    }
    fn put_u64(&mut self, offset: usize, value: u64) {
        unsafe { core::ptr::copy_nonoverlapping(value.to_le_bytes().as_ptr(), self.storage.cast::<u8>().add(offset), 8) };
    }
    pub(super) fn symbol(&mut self, index: usize, kind: u8, binding: u8, visibility: u8, section: u16, value: u64, size: u64) {
        self.symbols[index] = [
            1 | ((kind as u64 | (binding as u64) << 4) << 32)
                | ((visibility as u64) << 40) | ((section as u64) << 48), value, size,
        ];
    }
    pub(super) fn rela(&mut self, offset: u64, kind: u32, symbol: usize, addend: i64) {
        self.relocations[self.count] = [offset, kind as u64 | ((symbol as u64) << 32), addend as u64];
        self.count += 1;
    }
    pub(super) fn object(&self, mapped: bool) -> Object {
        Object {
            base: self.storage as u64,
            phdr: self.storage.cast(), phnum: 2,
            symtab: unsafe { self.storage.add(IMAGE_SYMTAB) }, symcount: self.symbols.len(),
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            symbol_lookup: SymbolLookupTable::Sysv {
                bucket_count: 1,
                buckets: unsafe { self.storage.add(IMAGE_HASH + 8).cast() },
                chains: unsafe { self.storage.add(IMAGE_HASH + 12).cast() },
                symbol_count: self.symbols.len(),
            },
            strtab: unsafe { self.storage.add(IMAGE_STRTAB) }, strsz: 7,
            rela: unsafe { self.storage.add(IMAGE_RELA) }, relasz: self.count * 24,
            relro_virtual_address: IMAGE_DATA as u64, relro_byte_len: IMAGE_DATA_BYTES as u64,
            role: if mapped { ObjectRole::Library } else { ObjectRole::Main }, ..EMPTY_OBJECT
        }
    }
}
impl Drop for Image {
    fn drop(&mut self) {
        unsafe { syscall2(SYS_MUNMAP, self.storage as i64, IMAGE_BYTES as i64); }
    }
}

// Private-wire cases need a compact one-load image. Like `Image`, this owns
// an explicit mapping; its raw ELF pointers are never derived from a shared
// byte-array borrow. The larger `Image` models separated metadata/data loads
// and RELRO, while this one keeps exact byte/range wire cases small.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
struct MappedImage {
    storage: *mut u8,
    count: usize,
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
impl MappedImage {
    const SYMTAB: usize = 0x100;
    const STRTAB: usize = 0x180;
    const RELA: usize = 0x200;
    const DESTINATION: usize = 0x300;
    const BYTES: usize = 1024;

    fn new() -> Self {
        let storage = unsafe { syscall6(SYS_MMAP, 0, PAGE as i64,
            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
        assert!(!is_linux_error(storage));
        let mut image = Self { storage: storage as *mut u8, count: 0 };
        unsafe { core::ptr::write_bytes(image.storage, 0, PAGE as usize) };
        // One RWX PT_LOAD covers the synthetic ELF records and relocation
        // target. The test never executes it; PF_X permits the graph's
        // ordinary code-range validation to remain faithful to production.
        image.put_u32(0, PT_LOAD);
        image.put_u32(4, PF_R | PF_W | PF_X);
        image.put_u64(16, 0);
        image.put_u64(32, Self::BYTES as u64);
        image.put_u64(40, Self::BYTES as u64);
        image.put_u64(48, 4096);
        image
    }

    fn put_u32(&mut self, offset: usize, value: u32) {
        assert!(offset.checked_add(4).is_some_and(|end| end <= Self::BYTES));
        unsafe { core::ptr::copy_nonoverlapping(value.to_le_bytes().as_ptr(), self.storage.add(offset), 4) };
    }

    fn put_u64(&mut self, offset: usize, value: u64) {
        assert!(offset.checked_add(8).is_some_and(|end| end <= Self::BYTES));
        unsafe { core::ptr::copy_nonoverlapping(value.to_le_bytes().as_ptr(), self.storage.add(offset), 8) };
    }

    fn put_bytes(&mut self, offset: usize, bytes: &[u8]) {
        assert!(offset.checked_add(bytes.len()).is_some_and(|end| end <= Self::BYTES));
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.storage.add(offset), bytes.len()) };
    }

    fn put_byte(&mut self, offset: usize, value: u8) {
        assert!(offset < Self::BYTES);
        unsafe { self.storage.add(offset).write(value) };
    }

    fn symbol(&mut self, index: usize, name: &[u8], kind: u8, binding: u8, visibility: u8, section: u16) {
        let name_offset = 1usize;
        self.put_bytes(Self::STRTAB + name_offset, name);
        self.put_byte(Self::STRTAB + name_offset + name.len(), 0);
        let offset = Self::SYMTAB.checked_add(index.checked_mul(24).expect("symbol offset"))
            .expect("symbol offset");
        assert!(offset.checked_add(24).is_some_and(|end| end <= Self::BYTES));
        self.put_u32(offset, name_offset as u32);
        self.put_byte(offset + 4, kind | binding << 4);
        self.put_byte(offset + 5, visibility);
        self.put_bytes(offset + 6, &section.to_le_bytes());
    }

    fn rela(&mut self, kind: u32, symbol: usize, addend: i64) {
        self.rela_at(Self::DESTINATION, kind, symbol, addend);
    }

    fn rela_at(&mut self, destination: usize, kind: u32, symbol: usize, addend: i64) {
        let offset = Self::RELA.checked_add(self.count.checked_mul(ELF64_RELA_SIZE).expect("RELA offset"))
            .expect("RELA offset");
        assert!(offset.checked_add(ELF64_RELA_SIZE).is_some_and(|end| end <= Self::BYTES));
        self.put_u64(offset, destination as u64);
        self.put_u64(offset + 8, kind as u64 | (symbol as u64) << 32);
        self.put_u64(offset + 16, addend as u64);
        self.count += 1;
    }

    fn exact_owned_crt_note(&mut self) {
        const NOTE: usize = 0x80;
        self.put_u32(56, PT_NOTE);
        self.put_u64(56 + 16, NOTE as u64);
        self.put_u64(56 + 32, 24);
        self.put_u32(NOTE, OWNED_CRT_NOTE_NAME.len() as u32);
        self.put_u32(NOTE + 4, 4);
        self.put_u32(NOTE + 8, OWNED_CRT_NOTE_TYPE);
        self.put_bytes(NOTE + 12, OWNED_CRT_NOTE_NAME);
        self.put_u32(NOTE + 20, OWNED_CRT_NOTE_REVISION);
    }

    fn object(&self, mapped: bool) -> Object {
        Object {
            base: self.storage as u64,
            phdr: self.storage,
            phnum: 2,
            symtab: unsafe { self.storage.add(Self::SYMTAB) },
            strtab: unsafe { self.storage.add(Self::STRTAB) },
            strsz: 128,
            rela: unsafe { self.storage.add(Self::RELA) },
            relasz: self.count * ELF64_RELA_SIZE,
            relro_virtual_address: 0, relro_byte_len: Self::BYTES as u64,
            role: if mapped { ObjectRole::Library } else { ObjectRole::Main },
            ..EMPTY_OBJECT
        }
    }

    fn destination(&self) -> u64 {
        unsafe { read_u64(self.storage.add(Self::DESTINATION)) }
    }

    fn set_destination(&mut self, value: u64) {
        self.put_u64(Self::DESTINATION, value);
    }

    fn word_at(&self, offset: usize) -> u64 {
        assert!(offset.checked_add(8).is_some_and(|end| end <= Self::BYTES));
        unsafe { read_u64(self.storage.add(offset)) }
    }

    fn base(&self) -> u64 {
        self.storage as u64
    }
}
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
impl Drop for MappedImage {
    fn drop(&mut self) {
        unsafe { syscall2(SYS_MUNMAP, self.storage as i64, PAGE as i64); }
    }
}

// Several audit-only fixtures deliberately omit unrelated relocation providers.
// Feed their existing validated records through the production audit state.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
unsafe fn validate_initial_private_imports(graph: &InitialGraphState, objects: &[Object]) -> Option<()> {
    let mut imports = InitialPrivateImports::new(graph, objects)?;
    for (owner, object) in objects[..graph.object_count()].iter().enumerate() {
        for (table, bytes) in [(object.rela, object.relasz), (object.jmprel, object.pltrelsz)] {
            for index in 0..bytes / ELF64_RELA_SIZE {
                let entry = unsafe { table.add(index * ELF64_RELA_SIZE) };
                let info = unsafe { read_u64(entry.add(8)) };
                let kind = info as u32;
                let symbol = (info >> 32) as usize;
                if kind == R_NONE || symbol == 0 { continue; }
                let record = unsafe { symbol_record(object, symbol) }?;
                let name = unsafe { symbol_name_at(object, record) }?;
                unsafe { imports.observe(owner, kind, read_i64(entry.add(16)), record, name) }?;
            }
        }
    }
    imports.complete(objects)
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn owned_crt_note_and_private_handoff_must_agree_before_relocation() {
    let mut owned = MappedImage::new();
    owned.exact_owned_crt_note();
    owned.symbol(1, b"__crabc_x86_64_owned_crt_handoff", 1, 2, 0, 0);
    owned.rela(R_X86_64_GLOB_DAT, 1, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = owned.object(false);
    objects[0].main_crt_mode = unsafe {
        owned_crt_note_mode(objects[0].phdr, objects[0].phnum, objects[0].base)
    }.expect("exact CRABC note");
    assert_eq!(objects[0].main_crt_mode, MainCrtMode::Owned);
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_some());

    // A conventional entry never gains owned lifecycle merely because an
    // arbitrary main imports the private handoff name.
    let mut import_only = MappedImage::new();
    import_only.symbol(1, b"__crabc_x86_64_owned_crt_handoff", 1, 2, 0, 0);
    import_only.rela(R_X86_64_GLOB_DAT, 1, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = import_only.object(false);
    objects[0].main_crt_mode = unsafe {
        owned_crt_note_mode(objects[0].phdr, objects[0].phnum, objects[0].base)
    }.expect("absent marker is conventional");
    assert_eq!(objects[0].main_crt_mode, MainCrtMode::Conventional);
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_none());

    // Conversely a retained owned marker cannot fall back if its exact
    // private relocation is missing or if its relocation form drifts.
    let mut note_only = MappedImage::new();
    note_only.exact_owned_crt_note();
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = note_only.object(false);
    objects[0].main_crt_mode = MainCrtMode::Owned;
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_none());

    let mut wrong_form = MappedImage::new();
    wrong_form.exact_owned_crt_note();
    wrong_form.symbol(1, b"__crabc_x86_64_owned_crt_handoff", 1, 1, 0, 0);
    wrong_form.rela(R_X86_64_GLOB_DAT, 1, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = wrong_form.object(false);
    objects[0].main_crt_mode = MainCrtMode::Owned;
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_none());

    let mut duplicate = MappedImage::new();
    duplicate.exact_owned_crt_note();
    duplicate.symbol(1, b"__crabc_x86_64_owned_crt_handoff", 1, 2, 0, 0);
    duplicate.rela(R_X86_64_GLOB_DAT, 1, 0);
    duplicate.rela_at(MappedImage::DESTINATION + 8, R_X86_64_GLOB_DAT, 1, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = duplicate.object(false);
    objects[0].main_crt_mode = MainCrtMode::Owned;
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_none());
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn foreign_conventional_requires_the_merged_interpreter_self() {
    let main = MappedImage::new();
    let libc = MappedImage::new();
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = libc.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { validate_initial_private_imports(&graph(2), &objects) }.is_none());
    objects[1].interpreter_self = true;
    assert!(unsafe { validate_initial_private_imports(&graph(2), &objects) }.is_some());
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn private_import_selectors_validate_unrelated_names_within_string_table() {
    let mut main = MappedImage::new();
    main.symbol(1, b"ordinary_import_with_a_long_name", 2, 1, 0, 0);
    main.rela(R_X86_64_GLOB_DAT, 1, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_some());

    // A short terminated name at the end of the table is valid, while an
    // offset outside it must still fail before private-name classification.
    main.put_byte(MappedImage::STRTAB + 126, b'x');
    main.put_u32(MappedImage::SYMTAB + 24, 126);
    objects[0] = main.object(false);
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_some());
    main.put_u32(MappedImage::SYMTAB + 24, 128);
    objects[0] = main.object(false);
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_none());
    main.put_u32(MappedImage::SYMTAB + 24, 1);

    // A table without a final NUL can still contain a valid earlier name.
    main.put_byte(MappedImage::STRTAB + 127, b'x');
    objects[0] = main.object(false);
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_some());

    // An in-range offset with no terminating byte remains malformed even
    // when the name differs from the private selector in its first byte.
    main.put_bytes(MappedImage::STRTAB + 1, &[b'x'; 127]);
    objects[0] = main.object(false);
    assert!(unsafe { validate_initial_private_imports(&graph(1), &objects) }.is_none());

    let mut libc = MappedImage::new();
    libc.symbol(1, b"__crabc_x86_64_loader_conventional_startup_v1", 1, 2, 0, 0);
    libc.rela(R_X86_64_GLOB_DAT, 1, 0);
    libc.put_bytes(MappedImage::STRTAB + 64, b"__crabc_x86_64_loader_other_import\0");
    libc.put_u32(MappedImage::SYMTAB + 48, 64);
    libc.rela_at(MappedImage::DESTINATION + 8, R_X86_64_GLOB_DAT, 2, 0);
    let conventional_main = MappedImage::new();
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = conventional_main.object(false);
    objects[1] = libc.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { validate_initial_private_imports(&graph(2), &objects) }.is_some());
    libc.put_bytes(MappedImage::STRTAB + 64, &[b'x'; 64]);
    objects[1] = libc.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { validate_initial_private_imports(&graph(2), &objects) }.is_none());

    // One malformed main name must fail even when it cannot match either
    // private import; both admissions precede every graph write.
    let mut malformed_main = MappedImage::new();
    malformed_main.set_destination(0xfeed);
    malformed_main.symbol(1, b"ordinary", 2, 1, 0, 0);
    malformed_main.rela(R_X86_64_GLOB_DAT, 1, 0);
    malformed_main.put_bytes(MappedImage::STRTAB + 1, &[b'x'; 127]);
    let mut canonical_libc = MappedImage::new();
    canonical_libc.set_destination(0xfeed);
    canonical_libc.symbol(1, b"__crabc_x86_64_loader_conventional_startup_v1", 1, 2, 0, 0);
    canonical_libc.rela(R_X86_64_GLOB_DAT, 1, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = malformed_main.object(false);
    objects[1] = canonical_libc.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { validate_initial_private_imports(&graph(2), &objects) }.is_none());
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none());
    assert_eq!(malformed_main.destination(), 0xfeed);
    assert_eq!(canonical_libc.destination(), 0xfeed);
}

// The installed owned main has one weak, default-visible, undefined NOTYPE
// GLOB_DAT request with a zero addend.  The descriptor address is private
// loader state, so accepting a superficially similar data relocation would
// make that address ambient symbol-resolution policy.  Keep these synthetic
// table records at the relocation transaction boundary; the installed-CRT
// receipt separately proves the corresponding supplied-product mutations.
#[cfg(all(
    feature = "x86_64-owned-dynamic-runtime",
    crabc_general_loader_libc_tls_runtime_v1
))]
#[test]
fn general_runtime_v1_descriptor_request_is_one_exact_main_data_wire() {
    const DESCRIPTOR: &[u8] = b"__crabc_x86_64_loader_tls_runtime_v1";

    let relocate = |symbol_type, binding, visibility, kind, addend, mapped| {
        let mut requestor = MappedImage::new();
        requestor.set_destination(0xfeed);
        requestor.symbol(1, DESCRIPTOR, symbol_type, binding, visibility, 0);
        requestor.rela(kind, 1, addend);
        let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
        objects[0] = requestor.object(mapped);
        objects[0].symcount = 2;
        let graph = graph(1);
        let result = unsafe { relocate_initial_graph(&graph, &objects) };
        (requestor, result)
    };

    let (accepted, result) = relocate(0, 2, 0, R_X86_64_GLOB_DAT, 0, false);
    assert!(result.is_some());
    assert_eq!(accepted.destination(), x86_64_general_initial_tls_state::loader_tls_runtime_v1_record_address());

    for (label, symbol_type, binding, visibility, kind, addend, mapped) in [
        ("symbol type", 1, 2, 0, R_X86_64_GLOB_DAT, 0, false),
        ("binding", 0, 1, 0, R_X86_64_GLOB_DAT, 0, false),
        ("visibility", 0, 2, 2, R_X86_64_GLOB_DAT, 0, false),
        ("relocation kind", 0, 2, 0, R_X86_64_JUMP_SLOT, 0, false),
        ("addend", 0, 2, 0, R_X86_64_GLOB_DAT, 1, false),
        ("DSO endpoint", 0, 2, 0, R_X86_64_GLOB_DAT, 0, true),
    ] {
        let (rejected, result) = relocate(symbol_type, binding, visibility, kind, addend, mapped);
        assert!(result.is_none(), "descriptor {label} was admitted");
        assert_eq!(rejected.destination(), 0xfeed, "descriptor {label} wrote before rejection");
    }
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn conventional_startup_import_requires_canonical_libc_and_keeps_owned_mode_null() {
    const STARTUP: &[u8] = b"__crabc_x86_64_loader_conventional_startup_v1";
    let conventional_main = || {
        let mut main = MappedImage::new();
        main.rela(R_X86_64_RELATIVE, 0, 0);
        main
    };
    let imported_libc = || {
        let mut libc = MappedImage::new();
        libc.set_destination(0xfeed);
        libc.symbol(1, STARTUP, 1, 2, 0, 0);
        libc.rela(R_X86_64_GLOB_DAT, 1, 0);
        libc
    };

    let main = conventional_main();
    let mut libc = imported_libc();
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = libc.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_some());
    assert_eq!(libc.destination(), x86_64_conventional_startup_v1::address());

    libc.set_destination(0xfeed);
    objects[1].symtab = libc.storage.wrapping_add(MappedImage::BYTES - 24);
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none());
    assert_eq!(libc.destination(), 0xfeed);

    // The same private name in the main is rejected before the canonical
    // libc's valid import can write its slot.
    let mut main = MappedImage::new();
    main.set_destination(0xfeed);
    main.symbol(1, STARTUP, 1, 2, 0, 0);
    main.rela(R_X86_64_GLOB_DAT, 1, 0);
    let libc = imported_libc();
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = libc.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none());
    assert_eq!(main.destination(), 0xfeed);
    assert_eq!(libc.destination(), 0xfeed);

    // The installed libc retains one exact request. A second otherwise valid
    // slot is rejected before either relocation write, rather than becoming a
    // second private receiver.
    let main = conventional_main();
    let mut duplicate = imported_libc();
    duplicate.rela_at(MappedImage::DESTINATION + 8, R_X86_64_GLOB_DAT, 1, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = duplicate.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none());
    assert_eq!(duplicate.destination(), 0xfeed);
    assert_eq!(duplicate.word_at(MappedImage::DESTINATION + 8), 0);

    // A matching name in an unclassified DSO cannot turn importer possession
    // into private startup authority.
    let main = conventional_main();
    let libc = imported_libc();
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = libc.object(true);
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none());
    assert_eq!(libc.destination(), 0xfeed);

    // The shared libc appears in an owned product too. Its exact weak import
    // remains a null slot; only the note-plus-handoff path owns lifecycle.
    let mut owned_main = MappedImage::new();
    owned_main.exact_owned_crt_note();
    owned_main.symbol(1, b"__crabc_x86_64_owned_crt_handoff", 1, 2, 0, 0);
    owned_main.rela(R_X86_64_GLOB_DAT, 1, 0);
    let libc = imported_libc();
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = owned_main.object(false);
    objects[0].main_crt_mode = unsafe {
        owned_crt_note_mode(objects[0].phdr, objects[0].phnum, objects[0].base)
    }.unwrap();
    objects[1] = libc.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_some());
    assert_eq!(libc.destination(), 0);

    let main = conventional_main();
    let mut wrong_form = imported_libc();
    wrong_form.symbol(1, STARTUP, 1, 1, 0, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = wrong_form.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none());
    assert_eq!(wrong_form.destination(), 0xfeed);
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn relocation_of_a_later_private_import_record_cannot_change_its_admission() {
    const STARTUP: &[u8] = b"__crabc_x86_64_loader_conventional_startup_v1";
    let mut main = MappedImage::new();
    main.rela(R_X86_64_RELATIVE, 0, 0);
    let mut libc = MappedImage::new();
    libc.set_destination(0xfeed);
    libc.symbol(1, STARTUP, 1, 2, 0, 0);
    // The first relocation targets symbol 1's metadata. The second uses that
    // same record for the exact private import. Like musl, the loader does
    // not audit relocation targets against its own tables, but preflight
    // admits every import from the records as they were before any write, so
    // the later write cannot change what was admitted.
    libc.rela_at(MappedImage::SYMTAB + 24, R_64, 0, 0);
    libc.rela(R_X86_64_GLOB_DAT, 1, 0);
    let symbol_before = libc.word_at(MappedImage::SYMTAB + 24);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = libc.object(true);
    objects[1].canonical_libc_identity = Some(ObjectIdentity { device: 7, inode: 9 });
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_some());
    assert_ne!(libc.word_at(MappedImage::SYMTAB + 24), symbol_before);
    // The conventional-startup import was admitted and written even though
    // the relocation before it rewrote its record.
    assert_ne!(libc.destination(), 0xfeed);
}

fn graph(count: usize) -> InitialGraphState {
    let mut graph = InitialGraphState::new(ObjectIdentity { device: 1, inode: 0 });
    for index in 1..count {
        assert!(matches!(graph.admit_mapped(ObjectIdentity { device: 1, inode: index as u64 }), Ok(ObjectAdmission::New { .. })));
        graph.attach_needed(0, index).unwrap();
        graph.finish_discovery(index).unwrap();
    }
    graph.finish_discovery(0).unwrap();
    graph
}

// musl applies every relocation record in table order without auditing the
// write set: a large table relocates completely, and two records naming one
// word both apply.
#[test]
fn general_relocation_applies_every_record_like_musl() {
    let count = 1025;
    let mut data = self::std::vec![0xfeedu64; count];
    let mut relocations: self::std::vec::Vec<[u64; 3]> = (0..count)
        .map(|index| [0x1000 + index as u64 * 8, R_X86_64_RELATIVE as u64, 0x1000])
        .collect();
    let phdr = [1u64 | (7 << 32), 0, 0x1000, 0, count as u64 * 8, count as u64 * 8, 4096];
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = Object { base: data.as_ptr() as u64 - 0x1000,
        phdr: phdr.as_ptr().cast(), phnum: 1,
        rela: relocations.as_ptr().cast(), relasz: relocations.len() * 24, ..EMPTY_OBJECT };
    assert!(unsafe { relocate_initial_graph(&graph(1), &objects) }.is_some());
    assert!(data.iter().all(|word| *word == data.as_ptr() as u64));
    data.fill(0xfeed);
    relocations[count - 1][0] = 0x1000;
    assert!(unsafe { relocate_initial_graph(&graph(1), &objects) }.is_some());
    assert_eq!(data[0], data.as_ptr() as u64);
    assert_eq!(data[count - 1], 0xfeed);
}

// Packed RELR has no fixed table or target limit, and like musl each record
// adds the load base to its word, so a repeated target is relocated twice.
#[test]
fn general_relr_exceeds_legacy_table_and_target_limits_like_musl() {
    let count = 600;
    let mut data = self::std::vec![0u64; count];
    let mut relr: self::std::vec::Vec<u64> = (0..count).map(|index| 0x1000 + index as u64 * 8).collect();
    let phdr = [1u64 | (7 << 32), 0, 0x1000, 0, count as u64 * 8, count as u64 * 8, 4096];
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = Object { base: data.as_ptr() as u64 - 0x1000,
        phdr: phdr.as_ptr().cast(), phnum: 1,
        relr: relr.as_ptr().cast(), relrsz: relr.len() * 8, ..EMPTY_OBJECT };
    assert!(unsafe { relocate_initial_graph(&graph(1), &objects) }.is_some());
    assert!(data.iter().all(|word| *word == objects[0].base));
    data.fill(0);
    relr[count - 1] = 0x1000;
    assert!(unsafe { relocate_initial_graph(&graph(1), &objects) }.is_some());
    assert_eq!(data[0], objects[0].base.wrapping_mul(2));
    assert_eq!(data[count - 1], 0);
}

#[test]
#[cfg(all(feature = "x86_64-owned-dynamic-runtime", target_arch = "aarch64"))]
fn interpreter_relative_relocations_preserve_bootstrap_state() {
    let mut image = Image::new();
    image.rela(0x1000, R_X86_64_RELATIVE, 0, 0x1000);
    image.rela(0x1008, R_64, 0, 0);
    image.data[0] = 0xfeed;
    image.data[1] = 0;
    image.data[2] = 0xbeef;
    let relr = [0x1010u64];
    let mut object = image.object(true);
    object.interpreter_self = true;
    object.relr = relr.as_ptr().cast();
    object.relrsz = 8;
    assert!(unsafe { apply_resolved_word_relocations(&object, &[123, 456]) }.is_some());
    assert_eq!(image.data[0], 0xfeed);
    assert_eq!(image.data[1], 456);
    assert_eq!(image.data[2], 0xbeef);
}

unsafe fn relocate_runtime(
    objects: &[Object], indices: &[usize], first_new: usize, static_tls_count: usize,
) -> Option<deferred::PendingRelocations> {
    // SAFETY: These fixtures own their new mappings and use no dynamic TLS descriptors.
    unsafe { deferred::relocate_new(
        objects, indices, first_new, static_tls_count, false,
        #[cfg(all(target_arch = "aarch64", crabc_general_initial_tls_materialization_v1))]
        &mut [],
    ) }
}

#[test]
fn runtime_relocation_scope_grows_past_initial_capacity_and_never_rewrites_retained_objects() {
    let mut images: self::std::vec::Vec<Image> = (0..40).map(|_| Image::new()).collect();
    for (index, image) in images.iter_mut().enumerate() {
        image.data[0] = 0xfeed;
        image.rela(0x1000, if index < 32 { 65535 } else { R_X86_64_RELATIVE }, 0, 0x1000);
    }
    let objects: self::std::vec::Vec<Object> = images.iter().enumerate().map(|(index, image)| image.object(index != 0)).collect();
    let order: self::std::vec::Vec<usize> = (0..objects.len()).collect();
    assert!(unsafe { relocate_runtime(&objects, &order, 32, 0) }.is_some());
    for (index, image) in images.iter().enumerate() {
        assert_eq!(image.data[0], if index < 32 { 0xfeed } else { image.data.as_ptr() as u64 });
    }
}

#[test]
#[cfg(crabc_general_initial_tls_materialization_v1)]
fn runtime_new_tls_supports_gd_but_rejects_ie_before_any_new_object_write() {
    let mut main = Image::new();
    let mut first = Image::new();
    let mut provider = Image::new();
    main.data[0] = 0xfeed;
    first.data[0] = 0xbeef;
    provider.data[0] = 0xcafe;
    first.rela(0x1000, R_X86_64_RELATIVE, 0, 0x1000);
    provider.rela(0x1000, R_X86_64_TPOFF64, 0, 0);
    let mut objects = [main.object(false), first.object(true), provider.object(true)];
    objects[0].tls_module_id = 1;
    objects[0].tls_memsz = 16;
    objects[0].tls_offset_below_tp = 16;
    objects[2].tls_module_id = 2;
    objects[2].tls_memsz = 32;
    assert!(unsafe { relocate_runtime(&objects, &[0, 1, 2], 1, 1) }.is_none());
    assert_eq!(main.data[0], 0xfeed);
    assert_eq!(first.data[0], 0xbeef);
    assert_eq!(provider.data[0], 0xcafe);
    provider.relocations[0][1] = R_X86_64_DTPMOD64 as u64;
    assert!(unsafe { relocate_runtime(&objects, &[0, 1, 2], 1, 1) }.is_some());
    assert_eq!(provider.data[0], 2);
    assert_eq!(main.data[0], 0xfeed);
    provider.relocations[0][1] = R_X86_64_DTPOFF64 as u64;
    provider.relocations[0][2] = 31;
    assert!(unsafe { relocate_runtime(&objects, &[0, 1, 2], 2, 1) }.is_some());
    assert_eq!(provider.data[0], 31);
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn installed_runtime_function_imports_validate_shape_before_any_graph_write() {
    for name in [
        b"\0__crabc_x86_64_initial_tls_allocate\0".as_slice(),
        b"\0__crabc_x86_64_initial_tls_release\0".as_slice(),
        b"\0__crabc_x86_64_resolve_initial_tls\0".as_slice(),
        b"\0__crabc_x86_64_reset_current_tls_v1\0".as_slice(),
        b"\0__crabc_x86_64_runtime_open\0".as_slice(),
        b"\0__crabc_x86_64_runtime_symbol\0".as_slice(),
        b"\0__crabc_x86_64_runtime_close\0".as_slice(),
        b"\0__crabc_x86_64_runtime_address\0".as_slice(),
        b"\0__crabc_x86_64_runtime_publish_initial_tid\0".as_slice(),
        b"\0__crabc_x86_64_runtime_fork_prepare\0".as_slice(),
        b"\0__crabc_x86_64_runtime_fork_complete\0".as_slice(),
        b"\0__crabc_x86_64_runtime_information\0".as_slice(),
        b"\0__crabc_x86_64_runtime_iterate\0".as_slice(),
    ] {
        for (relocation, kind, binding, visibility, section, addend, admitted) in [
            (R_X86_64_GLOB_DAT, 2, 1, 0, 0, 0, true),
            (R_X86_64_JUMP_SLOT, 0, 1, 0, 0, 0, true),
            (R_X86_64_GLOB_DAT, 2, 2, 0, 0, 0, false),
            (R_X86_64_GLOB_DAT, 1, 1, 0, 0, 0, false),
            (R_X86_64_GLOB_DAT, 2, 1, 3, 0, 0, false),
            (R_X86_64_GLOB_DAT, 2, 1, 0, 1, 0, false),
            (R_64, 2, 1, 0, 0, 0, false),
            (R_X86_64_GLOB_DAT, 2, 1, 0, 0, 1, false),
        ] {
            let mut main = MappedImage::new();
            let mut library = MappedImage::new();
            main.set_destination(0xfeed);
            library.set_destination(0xbeef);
            main.rela(R_X86_64_RELATIVE, 0, 0);
            library.symbol(1, &name[1..name.len() - 1], kind, binding, visibility, section);
            library.rela(relocation, 1, addend);
            let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
            objects[0] = main.object(false);
            objects[1] = library.object(true);
            assert_eq!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_some(), admitted);
            if admitted {
                assert_eq!(main.destination(), main.base());
                assert_eq!(library.destination(), x86_64_initial_worker_tls::runtime_function(&name[1..name.len()-1]).unwrap());
            } else {
                assert_eq!(main.destination(), 0xfeed);
                assert_eq!(library.destination(), 0xbeef);
            }
        }
    }
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn ordinary_imports_across_private_prefix_boundary_keep_bounded_lookup() {
    for name in [b"value".as_slice(), b"_value", b"__ordinary_value"] {
        let mut main = Image::new();
        let mut provider = Image::new();
        for image in [&mut main, &mut provider] {
            unsafe { core::ptr::write_bytes(image.storage.add(IMAGE_STRTAB), 0, name.len() + 2) };
            unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), image.storage.add(IMAGE_STRTAB + 1), name.len()) };
        }
        main.symbol(1, 1, 1, 0, 0, 0, 8);
        provider.symbol(1, 1, 1, 0, 1, 0x1000, 8);
        let mut objects = [main.object(false), provider.object(true)];
        objects[0].strsz = name.len() + 2;
        objects[1].strsz = name.len() + 2;
        let scope = SymbolScope { indices: &[0, 1], module_count: 0,
            static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
        assert_eq!(unsafe { word_value(&scope, &objects, 0, R_X86_64_GLOB_DAT, 1, 0) },
                   Some(provider.data.as_ptr() as u64));
        objects[0].strsz -= 1;
        assert!(unsafe { word_value(&scope, &objects, 0, R_X86_64_GLOB_DAT, 1, 0) }.is_none());
    }
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn long_sysv_name_routes_to_its_first_bucket_and_keeps_malformed_rejection() {
    let name = b"ordinary_long_symbol_name_0123456789";
    let mut main = Image::new();
    let mut provider = Image::new();
    for image in [&mut main, &mut provider] {
        unsafe { core::ptr::write_bytes(image.storage.add(IMAGE_STRTAB), 0, name.len() + 2) };
        unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), image.storage.add(IMAGE_STRTAB + 1), name.len()) };
    }
    main.symbol(1, 1, 1, 0, 0, 0, 8);
    provider.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    // This name's System V hash selects bucket five of seven.
    provider.put_u32(IMAGE_HASH + 8, 0);
    provider.put_u32(IMAGE_HASH + 8 + 5 * 4, 1);
    let mut objects = [main.object(false), provider.object(true)];
    for object in &mut objects { object.strsz = name.len() + 2; }
    objects[1].symbol_lookup = SymbolLookupTable::Sysv {
        bucket_count: 7, buckets: unsafe { provider.storage.add(IMAGE_HASH + 8).cast() },
        chains: unsafe { provider.storage.add(IMAGE_HASH + 36).cast() }, symbol_count: 5,
    };
    let scope = SymbolScope { indices: &[0, 1], module_count: 0,
        static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
    assert_eq!(unsafe { word_value(&scope, &objects, 0, R_X86_64_GLOB_DAT, 1, 0) },
               Some(provider.data.as_ptr() as u64));
    objects[0].strsz -= 1;
    assert!(unsafe { word_value(&scope, &objects, 0, R_X86_64_GLOB_DAT, 1, 0) }.is_none());
}

#[test]
fn copy_runs_after_provider_fixups_and_preserves_main_interposition_addresses() {
    let mut main = Image::new();
    let mut provider = Image::new();
    main.symbol(1, 1, 1, 0, 1, 0x1000, 16);
    provider.symbol(1, 1, 1, 0, 1, 0x1000, 16);
    main.rela(0x1000, R_COPY, 1, 0);
    provider.rela(0x1000, R_64, 1, 0);
    provider.data[1] = 0xface;
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = provider.object(true);
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_some());
    assert_eq!(main.data[0], main.data.as_ptr() as u64);
    assert_eq!(provider.data[0], main.data.as_ptr() as u64);
    assert_eq!(main.data[1], 0xface);
}

#[test]
fn copy_uses_executable_size_with_byte_alignment_and_readable_extent_not_provider_size() {
    for length in [1, 7, 16, 24] {
        let mut main = Image::new();
        let mut provider = Image::new();
        main.data.fill(0xa5a5_a5a5_a5a5_a5a5);
        provider.data.fill(0x1234_5678_9abc_def0);
        main.symbol(1, 1, 1, 0, 1, 0x1003, length);
        provider.symbol(1, 1, 1, 0, 1, 0x1000, 16);
        main.rela(0x1003, R_COPY, 1, 0);
        let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
        objects[0] = main.object(false); objects[1] = provider.object(true);
        assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_some());
        let actual = unsafe { core::slice::from_raw_parts(main.data.as_ptr().cast::<u8>(), 512) };
        let source = unsafe { core::slice::from_raw_parts(provider.data.as_ptr().cast::<u8>(), 512) };
        assert_eq!(&actual[3..3 + length as usize], &source[..length as usize]);
        assert_eq!(actual[2], 0xa5); assert_eq!(actual[3 + length as usize], 0xa5);
    }
}

#[test]
fn malformed_copy_ranges_scope_and_metadata_fail_before_any_graph_write() {
    for case in 0..11 {
        let mut main = Image::new(); let mut provider = Image::new();
        main.data.fill(0xaaaa); provider.data.fill(0xbbbb);
        main.symbol(1, 1, 1, 0, 1, 0x1000, 24);
        provider.symbol(1, 1, 1, 0, 1, 0x1000, 24);
        main.rela(0x1000, R_COPY, 1, 0);
        provider.rela(0x1080, R_X86_64_RELATIVE, 0, 0x1000);
        match case {
            0 => main.symbols[1][1] += 8,
            1 => main.symbols[1][2] = 513,
            2 => provider.symbols[1][1] = 0x11f8,
            3 => provider.symbols[1][2] = 513,
            4 => provider.symbol(1, 1, 1, 2, 1, 0x1000, 24),
            5 => provider.symbol(1, 1, 1, 3, 1, 0x1000, 24),
            6 => provider.symbol(1, 1, 0, 0, 1, 0x1000, 24),
            7 => provider.symbol(1, 6, 1, 0, 1, 0x1000, 24),
            8 => main.relocations[0][2] = 1,
            9 => main.symbol(1, 1, 1, 3, 1, 0x1000, 24),
            10 => {},
            _ => unreachable!(),
        }
        let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
        objects[0] = main.object(false); objects[1] = provider.object(true);
        if case == 10 { objects[0].role = ObjectRole::Library; }
        let before_main = *main.data; let before_provider = *provider.data;
        assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none(), "case {case}");
        assert_eq!(*main.data, before_main, "case {case}");
        assert_eq!(*provider.data, before_provider, "case {case}");
    }
}

#[test]
fn invalid_later_object_relocation_cannot_commit_earlier_main_or_dependency_writes() {
    let mut main = Image::new(); let mut provider = Image::new();
    main.data[0] = 0xaaaa; provider.data[0] = 0xbbbb;
    main.rela(0x1000, R_X86_64_RELATIVE, 0, 0x1010);
    provider.rela(0x1000, R_X86_64_RELATIVE, 0, 0x1010);
    provider.rela(0x1010, 0xffff, 0, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false); objects[1] = provider.object(true);
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none());
    assert_eq!(main.data[0], 0xaaaa); assert_eq!(provider.data[0], 0xbbbb);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn pc32_relocation_writes_four_bytes_and_preflights_the_whole_graph() {
    let mut main = Image::new(); let mut provider = Image::new();
    main.data[0] = 0x1122334455667788;
    main.symbol(1, 1, 1, 0, 0, 0, 4);
    provider.symbol(1, 1, 1, 0, 1, 0x1000, 4);
    main.rela(0x1002, R_X86_64_PC32, 1, 7);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false); objects[1] = provider.object(true);
    assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_some());
    let displacement = (provider.object(true).base + 0x1000).wrapping_add(7)
        .wrapping_sub(main.object(false).base + 0x1002) as u32;
    let mut expected = 0x1122334455667788u64.to_le_bytes();
    expected[2..6].copy_from_slice(&displacement.to_le_bytes());
    assert_eq!(main.data[0], u64::from_le_bytes(expected));

    let mut late = Image::new();
    late.rela(0x1000 + IMAGE_DATA_BYTES as u64 - 3, R_X86_64_PC32, 0, 0);
    objects[0] = main.object(false); objects[2] = late.object(true);
    let before = main.data[0];
    main.rela(0x1008, R_X86_64_RELATIVE, 0, 0x1000);
    objects[0] = main.object(false);
    assert!(unsafe { relocate_initial_graph(&graph(3), &objects) }.is_none());
    assert_eq!(main.data[0], before);
    assert_eq!(main.data[1], 0);
}

#[cfg(all(target_arch = "x86_64", feature = "x86_64-owned-dynamic-runtime"))]
#[test]
fn runtime_pc32_relocation_commits_four_bytes_only_after_all_new_objects_preflight() {
    let mut main = Image::new(); let mut first = Image::new(); let mut late = Image::new();
    main.symbol(1, 1, 1, 0, 1, 0x1000, 4);
    first.symbol(1, 1, 1, 0, 0, 0, 4);
    first.data[0] = 0xaabbccdd11223344;
    first.rela(0x1001, R_X86_64_PC32, 1, -4);
    late.rela(0x1000 + IMAGE_DATA_BYTES as u64 - 2, R_X86_64_PC32, 0, 0);
    let objects = [main.object(false), first.object(true), late.object(true)];
    assert!(unsafe { deferred::relocate_new(&objects, &[0, 1, 2], 1, 0, false, #[cfg(all(target_arch = "aarch64", crabc_general_initial_tls_materialization_v1))] &mut []) }.is_none());
    assert_eq!(first.data[0], 0xaabbccdd11223344);

    assert!(unsafe { deferred::relocate_new(&objects[..2], &[0, 1], 1, 0, false, #[cfg(all(target_arch = "aarch64", crabc_general_initial_tls_materialization_v1))] &mut []) }.is_some());
    let displacement = (main.object(false).base + 0x1000).wrapping_sub(4)
        .wrapping_sub(first.object(true).base + 0x1001) as u32;
    let mut expected = 0xaabbccdd11223344u64.to_le_bytes();
    expected[1..5].copy_from_slice(&displacement.to_le_bytes());
    assert_eq!(first.data[0], u64::from_le_bytes(expected));
}

#[test]
fn none_relocation_has_no_destination_or_symbol_access() {
    let mut main = Image::new();
    main.data[0] = 0xaaaa;
    main.rela(u64::MAX, R_NONE, u32::MAX as usize, i64::MIN);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS]; objects[0] = main.object(false);
    assert!(unsafe { relocate_initial_graph(&graph(1), &objects) }.is_some());
    assert_eq!(main.data[0], 0xaaaa);
}

#[test]
fn ordinary_symbol_type_and_full_definition_extent_are_checked_before_write() {
    let mut main = Image::new(); let mut provider = Image::new();
    main.data[0] = 0xaaaa;
    main.symbol(1, 1, 1, 0, 0, 0, 8);
    main.rela(0x1000, R_64, 1, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false); objects[1] = provider.object(true);
    for (kind, address, size) in [(2, 0x1000, 8), (1, 0x11f8, 16), (1, 0x1000, u64::MAX)] {
        provider.symbol(1, kind, 1, 0, 1, address, size);
        assert!(unsafe { relocate_initial_graph(&graph(2), &objects) }.is_none());
        assert_eq!(main.data[0], 0xaaaa);
    }
}

#[test]
fn function_definition_extent_keeps_load_order_and_executable_admission() {
    let mut provider = Image::new();
    let objects = [provider.object(true)];
    let function = Definition {
        owner: 0, value: 0x1000, size: 8, kind: 2,
        binding: 1, visibility: 0, section: 1,
    };
    assert_eq!(unsafe { ordinary_address(&objects, function, None) },
               Some(provider.data.as_ptr() as u64));
    provider.put_u32(56 + 4, PF_R | PF_W);
    assert!(unsafe { ordinary_address(&objects, function, None) }.is_none());
    assert_eq!(unsafe { ordinary_address(&objects, Definition { kind: 1, ..function }, None) },
               Some(provider.data.as_ptr() as u64));
    provider.put_u32(56 + 4, PF_R | PF_W | PF_X);
    provider.put_u32(4, PF_R);
    provider.put_u64(16, u64::MAX - 4);
    provider.put_u64(40, 16);
    assert!(unsafe { ordinary_address(&objects, function, None) }.is_none());

    // A later malformed non-executable load is irrelevant after an ordinary
    // load has matched; a malformed executable load still blocks resolution.
    let mut overlap = Image::new();
    overlap.put_u32(4, PF_R);
    overlap.put_u64(16, 0x1000);
    overlap.put_u64(40, 8);
    overlap.put_u32(56 + 4, PF_R);
    overlap.put_u64(56 + 16, u64::MAX - 4);
    overlap.put_u64(56 + 40, 16);
    overlap.put_u32(112, PT_LOAD);
    overlap.put_u32(112 + 4, PF_R | PF_X);
    overlap.put_u64(112 + 16, 0x1000);
    overlap.put_u64(112 + 40, 8);
    let mut object = overlap.object(true);
    object.phnum = 3;
    assert_eq!(unsafe { ordinary_address(&[object], function, None) },
               Some(overlap.data.as_ptr() as u64));
    overlap.put_u32(56 + 4, PF_R | PF_X);
    assert!(unsafe { ordinary_address(&[object], function, None) }.is_none());
}

#[test]
fn function_load_cache_checks_the_extent_and_defining_object() {
    let executable = Image::new();
    let mut data_only = Image::new();
    data_only.put_u32(56 + 4, PF_R | PF_W);
    let objects = [executable.object(true), data_only.object(true)];
    let function = Definition {
        owner: 0, value: 0x1000, size: 8, kind: 2,
        binding: 1, visibility: 0, section: 1,
    };
    let mut cache = FunctionLoadCache::default();
    assert_eq!(unsafe { ordinary_address(&objects, function, Some(&mut cache)) },
               Some(objects[0].base + 0x1000));
    let adjacent = Definition { value: 0x1008, ..function };
    assert_eq!(unsafe { ordinary_address(&objects, adjacent, Some(&mut cache)) },
               Some(objects[0].base + 0x1008));
    let crosses_load = Definition { value: 0x11f8, size: 16, ..function };
    assert!(unsafe { ordinary_address(&objects, crosses_load, Some(&mut cache)) }.is_none());
    let foreign = Definition { owner: 1, ..function };
    assert!(unsafe { ordinary_address(&objects, foreign, Some(&mut cache)) }.is_none());
    let data = Definition { kind: 1, ..foreign };
    assert_eq!(unsafe { ordinary_address(&objects, data, Some(&mut cache)) },
               Some(objects[1].base + 0x1000));
}

#[test]
fn allocated_common_symbols_resolve_as_data_and_supply_copy_storage() {
    let mut main = Image::new();
    let mut provider = Image::new();
    main.symbol(1, 1, 1, 0, 0, 0, 8);
    provider.symbol(1, 5, 1, 0, 1, 0x1000, 8);
    let objects = [main.object(false), provider.object(true)];
    let scope = SymbolScope { indices: &[0, 1], module_count: 0,
        static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
    assert!(matches!(unsafe { find_runtime_symbol(objects.iter().map(Some), b"value") },
        Some(RuntimeSymbol::Address(address)) if address == provider.data.as_ptr() as u64));
    for kind in [R_64, R_X86_64_GLOB_DAT] {
        assert_eq!(unsafe { word_value(&scope, &objects, 0, kind, 1, 0) },
            Some(provider.data.as_ptr() as u64));
    }
    for destination_kind in [1, 5] {
        main.symbol(1, destination_kind, 1, 0, 1, 0x1000, 8);
        let copy = unsafe { copy_relocation(&scope, &objects, 0, 0x1000, 1, 0) }.unwrap();
        assert_eq!(copy.source, provider.data.as_ptr() as u64);
        assert_eq!(copy.destination, main.data.as_ptr() as u64);
        assert_eq!(copy.length, 8);
    }
    provider.symbol(1, 5, 1, 0, 0xfff2, 8, 8);
    assert!(unsafe { find_runtime_symbol([Some(&objects[1])], b"value") }.is_none());
    assert!(unsafe { copy_relocation(&scope, &objects, 0, 0x1000, 1, 0) }.is_none());
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn canonical_plt_address_preserves_pointer_identity_without_self_binding() {
    let mut main = Image::new();
    let mut provider = Image::new();
    main.symbol(1, 2, 1, 0, 0, 0x600, 0);
    provider.symbol(1, 2, 1, 0, 1, 0x1000, 8);
    let objects = [main.object(false), provider.object(true)];
    let scope = SymbolScope { indices: &[0, 1], module_count: 0,
        static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
    let canonical = objects[0].base + 0x600;
    let definition = objects[1].base + 0x1000;
    assert!(matches!(unsafe { find_runtime_symbol(objects.iter().map(Some), b"value") },
        Some(RuntimeSymbol::Address(address)) if address == canonical));
    for owner in 0..2 {
        for kind in [R_64, R_X86_64_GLOB_DAT] {
            assert_eq!(unsafe { word_value(&scope, &objects, owner, kind, 1, 0) }, Some(canonical));
        }
        assert_eq!(unsafe { word_value(&scope, &objects, owner, R_X86_64_JUMP_SLOT, 1, 0) },
            Some(definition));
    }
    let scope = SymbolScope { indices: &[0], ..scope };
    assert_eq!(unsafe { word_resolution(&scope, &objects, 0, 0x1000,
        R_X86_64_JUMP_SLOT, 1, 0, true, None,
        #[cfg(feature = "x86_64-owned-dynamic-runtime")]
        None,
    ) }, Some(None));
    assert!(unsafe { word_value(&scope, &objects, 0, R_X86_64_JUMP_SLOT, 1, 0) }.is_none());
    for (kind, value) in [(2, 0), (1, 0x600), (6, 0x600)] {
        main.symbol(1, kind, 1, 0, 0, value, 0);
        assert!(matches!(unsafe { find_runtime_symbol(objects.iter().map(Some), b"value") },
            Some(RuntimeSymbol::Address(address)) if address == definition));
    }
    main.symbol(1, 2, 1, 0, 0, 0x600, 0);
    main.put_u32(4, PF_R);
    assert!(unsafe { find_runtime_symbol([Some(&objects[0])], b"value") }.is_none());
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn ordered_lookup_reuses_name_across_sysv_and_gnu_tables() {
    let mut main = Image::new();
    let mut sysv = Image::new();
    let mut gnu = Image::new();
    main.symbol(1, 1, 1, 0, 0, 0, 8);
    sysv.put_u32(IMAGE_HASH + 8, 0);
    gnu.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    let hash = gnu_hash(b"value");
    let shift = 5;
    let bloom = (1u64 << (hash & 63)) | (1u64 << ((hash >> shift) & 63));
    gnu.put_u64(IMAGE_HASH + 16, bloom);
    gnu.put_u32(IMAGE_HASH + 24, 1);
    gnu.put_u32(IMAGE_HASH + 28, hash | 1);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = sysv.object(true);
    objects[2] = gnu.object(true);
    objects[2].symbol_lookup = SymbolLookupTable::Gnu {
        bucket_count: 1, symbol_offset: 1, bloom_count: 1, bloom_shift: shift,
        bloom: unsafe { gnu.storage.add(IMAGE_HASH + 16).cast() },
        buckets: unsafe { gnu.storage.add(IMAGE_HASH + 24).cast() },
        chains: unsafe { gnu.storage.add(IMAGE_HASH + 28).cast() }, symbol_count: 5,
    };
    let scope = SymbolScope { indices: &[0, 1, 2], module_count: 0,
        static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
    assert_eq!(unsafe { lookup(&scope, &objects, 0, 1, false, false) }.unwrap().unwrap().owner, 2);
    assert!(matches!(unsafe { find_runtime_symbol([Some(&objects[1]), Some(&objects[2])], b"value") },
        Some(RuntimeSymbol::Address(address)) if address == gnu.data.as_ptr() as u64));
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn gnu_lookup_checks_reached_name_and_version_without_rejecting_bloom_miss() {
    let mut gnu = Image::new();
    gnu.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    let hash = gnu_hash(b"value");
    let shift = 5;
    let bloom = (1u64 << (hash & 63)) | (1u64 << ((hash >> shift) & 63));
    gnu.put_u64(IMAGE_HASH + 16, bloom);
    gnu.put_u32(IMAGE_HASH + 24, 1);
    gnu.put_u32(IMAGE_HASH + 28, hash | 1);
    let mut object = gnu.object(true);
    object.symbol_lookup = SymbolLookupTable::Gnu {
        bucket_count: 1, symbol_offset: 1, bloom_count: 1, bloom_shift: shift,
        bloom: unsafe { gnu.storage.add(IMAGE_HASH + 16).cast() },
        buckets: unsafe { gnu.storage.add(IMAGE_HASH + 24).cast() },
        chains: unsafe { gnu.storage.add(IMAGE_HASH + 28).cast() }, symbol_count: 5,
    };

    // A reached name without a terminator is malformed; a bloom miss never
    // reads that name. A valid earlier name survives unrelated trailing junk.
    object.strsz = 6;
    assert_eq!(unsafe { exported_index(&object, b"value") }, None);
    gnu.put_u64(IMAGE_HASH + 16, 0);
    assert_eq!(unsafe { exported_index(&object, b"value") }, Some(None));
    gnu.put_u64(IMAGE_HASH + 16, bloom);
    object.strsz = 0;
    assert_eq!(unsafe { exported_index(&object, b"value") }, None);
    object.strsz = 8;
    unsafe { gnu.storage.add(IMAGE_STRTAB + 7).write(b'X') };
    assert_eq!(unsafe { exported_index(&object, b"value") }, Some(Some(1)));
    gnu.put_u32(IMAGE_SYMTAB + 24, 8);
    assert_eq!(unsafe { exported_index(&object, b"value") }, None);
    gnu.put_u32(IMAGE_SYMTAB + 24, 1);
    object.versym = unsafe { gnu.storage.add(IMAGE_HASH + 64) };
    gnu.put_u32(IMAGE_HASH + 64, 0x8000_0000);
    assert_eq!(unsafe { exported_index(&object, b"value") }, Some(None));
    gnu.put_u32(IMAGE_HASH + 64, 0x0001_0000);
    assert_eq!(unsafe { exported_index(&object, b"value") }, Some(Some(1)));
    object.versym = unsafe { gnu.storage.add(IMAGE_METADATA_BYTES - 1) };
    assert_eq!(unsafe { exported_index(&object, b"value") }, None);
    gnu.put_u64(IMAGE_HASH + 16, 0);
    assert_eq!(unsafe { exported_index(&object, b"value") }, Some(None));
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn gnu_single_and_multiple_buckets_keep_scope_order_and_malformed_failure() {
    let mut first = Image::new();
    let mut second = Image::new();
    first.symbol(1, 1, 2, 0, 1, 0x1000, 8);
    second.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    let hash = gnu_hash(b"value");
    let shift = 5;
    let bloom = (1u64 << (hash & 63)) | (1u64 << ((hash >> shift) & 63));
    first.put_u64(IMAGE_HASH + 16, bloom);
    first.put_u32(IMAGE_HASH + 24, 1);
    first.put_u32(IMAGE_HASH + 28, hash | 1);
    second.put_u64(IMAGE_HASH + 16, bloom);
    second.put_u32(IMAGE_HASH + 24 + ((hash as usize % 3) * 4), 1);
    second.put_u32(IMAGE_HASH + 36, hash | 1);
    let mut first_object = first.object(true);
    first_object.symbol_lookup = SymbolLookupTable::Gnu {
        bucket_count: 1, symbol_offset: 1, bloom_count: 1, bloom_shift: shift,
        bloom: unsafe { first.storage.add(IMAGE_HASH + 16).cast() },
        buckets: unsafe { first.storage.add(IMAGE_HASH + 24).cast() },
        chains: unsafe { first.storage.add(IMAGE_HASH + 28).cast() }, symbol_count: 5,
    };
    let mut second_object = second.object(true);
    second_object.symbol_lookup = SymbolLookupTable::Gnu {
        bucket_count: 3, symbol_offset: 1, bloom_count: 1, bloom_shift: shift,
        bloom: unsafe { second.storage.add(IMAGE_HASH + 16).cast() },
        buckets: unsafe { second.storage.add(IMAGE_HASH + 24).cast() },
        chains: unsafe { second.storage.add(IMAGE_HASH + 36).cast() }, symbol_count: 5,
    };
    assert!(matches!(unsafe { find_runtime_symbol([Some(&first_object), Some(&second_object)], b"value") },
        Some(RuntimeSymbol::Address(address)) if address == first.data.as_ptr() as u64));
    assert!(matches!(unsafe { find_runtime_symbol([Some(&second_object), Some(&first_object)], b"value") },
        Some(RuntimeSymbol::Address(address)) if address == second.data.as_ptr() as u64));

    first.put_u32(IMAGE_HASH + 24, 5);
    assert!(unsafe { find_runtime_symbol([Some(&first_object), Some(&second_object)], b"value") }.is_none());
    first.put_u32(IMAGE_HASH + 24, 1);
    second.put_u32(IMAGE_HASH + 24 + ((hash as usize % 3) * 4), 5);
    assert!(unsafe { exported_index(&second_object, b"value") }.is_none());
    second.put_u32(IMAGE_HASH + 24 + ((hash as usize % 3) * 4), 1);
    assert_eq!(unsafe { exported_index(&second_object, b"missing") }, Some(None));
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn sysv_hash_matches_elf_name_vectors() {
    assert_eq!(sysv_hash(b""), 0);
    assert_eq!(sysv_hash(b"malloc"), 0x0738_3353);
    assert_eq!(sysv_hash(b"__libc_start_main"), 0x0177_ff8e);
    assert_eq!(sysv_hash(&[0xff; 32]), 0x10ef);
    assert_eq!(sysv_hash(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), 0x0126_0639);
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn initial_main_name_mask_keeps_hidden_duplicates_and_custom_chain_order() {
    let bucket = IMAGE_HASH + 8;
    let chains = IMAGE_HASH + 12;
    let mut main = Image::new();
    main.symbol(1, 1, 2, 0, 1, IMAGE_DATA as u64, 8);
    main.symbol(2, 1, 2, 2, 1, IMAGE_DATA as u64 + 8, 8);
    let mut library = Image::new();
    library.symbol(1, 1, 1, 0, 1, IMAGE_DATA as u64, 8);

    // Both records spell "value". The hidden first record retains the
    // exact lookup's ordering, so the library supplies the definition.
    main.put_u32(bucket, 2);
    main.put_u32(chains + 2 * 4, 1);
    let objects = [main.object(false), library.object(true)];
    // SAFETY: The test owns complete, readable lookup tables in both images.
    let mask = unsafe { initial_main_definition_mask(&objects[0]) }.unwrap();
    assert_eq!(mask, definition_name_bit(b"value"));
    let scope = SymbolScope {
        indices: &[0, 1], module_count: 0, static_tls_count: 0, initial: true,
        main_definition_mask: mask,
    };
    // SAFETY: Both scope entries refer to the live test images.
    let definition = unsafe { lookup(&scope, &objects, 1, 1, false, false) }.unwrap().unwrap();
    assert_eq!(definition.owner, 1);

    // A valid ascending chain puts the weak main definition first. The
    // certificate leaves this ordering to the original SysV walker.
    main.put_u32(bucket, 1);
    main.put_u32(chains + 2 * 4, 0);
    main.put_u32(chains + 4, 2);
    let objects = [main.object(false), library.object(true)];
    // SAFETY: Both scope entries still refer to complete test images.
    let mask = unsafe { initial_main_definition_mask(&objects[0]) };
    assert_eq!(mask, None);
    let scope = SymbolScope { main_definition_mask: mask.unwrap_or(u64::MAX), ..scope };
    // SAFETY: The parsed records in both test images remain live.
    let definition = unsafe { lookup(&scope, &objects, 1, 1, false, false) }.unwrap().unwrap();
    assert_eq!(definition.owner, 0);
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn exported_lookup_keeps_first_chain_record_and_rejects_its_bad_name() {
    let mut image = Image::new();
    image.symbol(1, 1, 2, 0, 1, 0x1000, 8);
    image.symbol(2, 1, 1, 0, 1, 0x1008, 16);
    image.put_u32(IMAGE_HASH + 16, 2);
    let object = image.object(true);
    let scope = SymbolScope {
        indices: &[0], module_count: 0, static_tls_count: 0, initial: false, main_definition_mask: u64::MAX,
    };
    let first = unsafe { lookup_exported(&[object], 0, b"value", &mut SymbolHashes::default(), &scope) }
        .unwrap().unwrap();
    assert_eq!((first.value, first.size, first.binding), (0x1000, 8, 2));

    // A malformed first hash candidate cannot fall through to a later one.
    image.put_u32(IMAGE_SYMTAB + 24, object.strsz as u32);
    assert!(unsafe { lookup_exported(&[object], 0, b"value", &mut SymbolHashes::default(), &scope) }.is_none());
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn ordinary_word_resolution_keeps_requestor_validation_and_mixed_hash_scope() {
    let mut main = Image::new();
    let mut sysv = Image::new();
    let mut gnu = Image::new();
    main.symbol(1, 1, 2, 0, 0, 0, 8);
    sysv.symbol(1, 1, 2, 0, 1, 0x1000, 8);
    gnu.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    let hash = gnu_hash(b"value");
    let shift = 5;
    let bloom = (1u64 << (hash & 63)) | (1u64 << ((hash >> shift) & 63));
    gnu.put_u64(IMAGE_HASH + 16, bloom);
    gnu.put_u32(IMAGE_HASH + 24, 1);
    gnu.put_u32(IMAGE_HASH + 28, hash | 1);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false);
    objects[1] = sysv.object(true);
    objects[2] = gnu.object(true);
    objects[2].symbol_lookup = SymbolLookupTable::Gnu {
        bucket_count: 1, symbol_offset: 1, bloom_count: 1, bloom_shift: shift,
        bloom: unsafe { gnu.storage.add(IMAGE_HASH + 16).cast() },
        buckets: unsafe { gnu.storage.add(IMAGE_HASH + 24).cast() },
        chains: unsafe { gnu.storage.add(IMAGE_HASH + 28).cast() }, symbol_count: 5,
    };
    let scope = SymbolScope { indices: &[0, 1, 2], module_count: 0,
        static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
    // The first weak definition wins, even with a later strong GNU export.
    assert_eq!(unsafe { word_value(&scope, &objects, 0, R_X86_64_GLOB_DAT, 1, 0) },
               Some(sysv.data.as_ptr() as u64));
    sysv.symbol(1, 1, 2, 2, 1, 0x1000, 8);
    assert_eq!(unsafe { word_value(&scope, &objects, 0, R_X86_64_GLOB_DAT, 1, 0) },
               Some(gnu.data.as_ptr() as u64));
    // A local hidden definition binds in the requestor, but its dynsym name
    // must still be bounded before the relocation can write anything.
    main.symbol(1, 1, 0, 2, 1, 0x1000, 8);
    assert_eq!(unsafe { word_value(&scope, &objects, 0, R_X86_64_GLOB_DAT, 1, 0) },
               Some(main.data.as_ptr() as u64));
    main.put_u32(IMAGE_SYMTAB + 24, 7);
    assert!(unsafe { word_value(&scope, &objects, 0, R_X86_64_GLOB_DAT, 1, 0) }.is_none());
    assert!(unsafe { lookup(&scope, &objects[..3], 3, 1, false, false) }.is_none());
}

#[test]
fn symbol_scope_is_breadth_first_and_first_weak_definition_wins() {
    let mut graph = InitialGraphState::new(ObjectIdentity { device: 1, inode: 0 });
    for index in 1..4 {
        graph.admit_mapped(ObjectIdentity { device: 1, inode: index }).unwrap();
        graph.finish_discovery(index as usize).unwrap();
    }
    graph.attach_needed(0, 1).unwrap(); graph.attach_needed(1, 2).unwrap();
    graph.attach_needed(0, 3).unwrap(); graph.finish_discovery(0).unwrap();
    let initial_scope = InitialSymbolScope::from_graph(&graph).unwrap();
    let scope = initial_scope.view();
    assert_eq!(scope.indices, &[0, 1, 3, 2]);
    let mut main = Image::new(); let mut left = Image::new();
    let mut shared = Image::new(); let mut right = Image::new();
    main.symbol(1, 1, 1, 0, 0, 0, 8);
    shared.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    right.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false); objects[1] = left.object(true);
    objects[2] = shared.object(true); objects[3] = right.object(true);
    assert_eq!(unsafe { lookup(&scope, &objects, 0, 1, false, false) }.unwrap().unwrap().owner, 3);
    left.symbol(1, 1, 2, 0, 1, 0x1000, 8);
    assert_eq!(unsafe { lookup(&scope, &objects, 0, 1, false, false) }.unwrap().unwrap().owner, 1);
}

#[test]
fn copy_lookup_skips_main_even_when_main_is_not_first_in_scope() {
    let mut main = Image::new();
    let missing = Image::new();
    let mut provider = Image::new();
    main.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    provider.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    let objects = [main.object(false), missing.object(true), provider.object(true)];
    let scope = SymbolScope { indices: &[1, 0, 2], module_count: 0,
        static_tls_count: 0, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
    assert_eq!(unsafe { lookup(&scope, &objects, 0, 1, false, true) }.unwrap().unwrap().owner, 2);
    assert_eq!(unsafe { lookup(&scope, &objects, 0, 1, false, false) }.unwrap().unwrap().owner, 0);
    let malformed = SymbolScope { indices: &[usize::MAX, 0], ..scope };
    assert!(unsafe { lookup(&malformed, &objects, 0, 1, false, false) }.is_none());
}

#[test]
fn local_protected_hidden_and_undefined_weak_references_keep_distinct_scopes() {
    let mut main = Image::new(); let mut provider = Image::new();
    main.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    let initial_scope = InitialSymbolScope::from_graph(&graph(2)).unwrap();
    let scope = initial_scope.view();
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false); objects[1] = provider.object(true);
    for (binding, visibility) in [(0, 0), (1, 2), (1, 3)] {
        provider.symbol(1, 1, binding, visibility, 1, 0x1000, 8);
        assert_eq!(unsafe { lookup(&scope, &objects, 1, 1, false, false) }.unwrap().unwrap().owner, 1);
    }
    provider.symbol(1, 1, 1, 0, 1, 0x1000, 8);
    assert_eq!(unsafe { lookup(&scope, &objects, 1, 1, false, false) }.unwrap().unwrap().owner, 0);
    main.symbol(1, 1, 2, 0, 0, 0, 8);
    provider.symbol(1, 1, 1, 2, 1, 0x1000, 8);
    assert!(unsafe { lookup(&scope, &objects, 0, 1, false, false) }.unwrap().is_none());
    assert_eq!(unsafe { word_value(&scope, &objects, 0, R_64, 1, 7) }, Some(7));
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[test]
fn same_address_symbol_name_still_requires_a_bounded_terminator() {
    let name = b"symbol\0";
    let shared = &name[..6];
    assert!(unsafe { terminated_name_equals(name.as_ptr(), name.len(), shared) });
    assert!(!unsafe { terminated_name_equals(name.as_ptr(), shared.len(), shared) });
    let unterminated = b"symbolx";
    assert!(!unsafe { terminated_name_equals(unterminated.as_ptr(), unterminated.len(), &unterminated[..6]) });
    assert!(unsafe { terminated_name_equals(name.as_ptr(), name.len(), b"symbol") });
    assert!(!unsafe { terminated_name_equals(name.as_ptr(), name.len(), b"symboL") });
}

#[test]
fn symbol_name_scan_stops_at_the_string_table_page_boundary() {
    let bytes = (PAGE * 2) as usize;
    let mapping = unsafe { syscall6(SYS_MMAP, 0, bytes as i64,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    assert!(!is_linux_error(mapping));
    let guarded = (mapping as usize + PAGE as usize) as *mut u8;
    assert_eq!(unsafe { syscall3(SYS_MPROTECT, guarded as i64, PAGE as i64, 0) }, 0);
    let name = unsafe { guarded.sub(24) };
    for terminator in 0..24 {
        unsafe { core::ptr::write_bytes(name, 1, 24) };
        unsafe { *name.add(terminator) = 0 };
        assert_eq!(unsafe { bounded_symbol_name_len(name, 24) }, Some(terminator));
    }
    unsafe { core::ptr::write_bytes(name, 1, 24) };
    assert_eq!(unsafe { bounded_symbol_name_len(name, 24) }, None);
    assert_eq!(unsafe { syscall2(SYS_MUNMAP, mapping, bytes as i64) }, 0);
}

#[cfg(crabc_general_initial_tls_materialization_v1)]
#[test]
fn initial_exec_and_dynamic_offsets_share_retained_module_coordinates_and_checked_addends() {
    let mut main = Image::new(); let mut provider = Image::new();
    main.symbol(1, 6, 1, 0, 0, 0, 8);
    provider.symbol(1, 6, 1, 0, 1, 8, 8);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = main.object(false); objects[1] = provider.object(true);
    objects[1].tls_module_id = 2; objects[1].tls_memsz = 64;
    objects[1].tls_offset_below_tp = 8192; objects[1].tls_align = 4096;
    let initial_scope = InitialSymbolScope::from_graph(&graph(2)).unwrap();
    let scope = initial_scope.view();
    for addend in [-8, 0, 4, 56] {
        let offset = 8 + addend;
        assert_eq!(unsafe { word_value(&scope, &objects, 0, R_X86_64_DTPOFF64, 1, addend) }, Some(offset as u64));
        assert_eq!(unsafe { word_value(&scope, &objects, 0, R_X86_64_TPOFF64, 1, addend) }, Some((if cfg!(target_arch = "aarch64") { offset + 8192 } else { offset - 8192 }) as u64));
    }
    assert_eq!(unsafe { word_value(&scope, &objects, 0, R_X86_64_DTPMOD64, 1, 0) }, Some(2));
    assert_eq!(unsafe { word_value(&scope, &objects, 1, R_X86_64_TPOFF64, 0, 8) }, Some((if cfg!(target_arch = "aarch64") { 8200i64 } else { -8184i64 }) as u64));
    for addend in [-9, 57, i64::MAX, i64::MIN] {
        assert!(unsafe { word_value(&scope, &objects, 0, R_X86_64_TPOFF64, 1, addend) }.is_none());
    }
    provider.symbol(1, 6, 1, 0, 1, 60, 8);
    assert!(unsafe { word_value(&scope, &objects, 0, R_X86_64_TPOFF64, 1, 0) }.is_none());
    provider.symbol(1, 6, 1, 0, 1, 8, 8);
    objects[1].tls_offset_below_tp = if cfg!(target_arch = "aarch64") { 8 } else { 32 };
    assert!(unsafe { word_value(&scope, &objects, 0, R_X86_64_TPOFF64, 1, 0) }.is_none());
    objects[1].tls_offset_below_tp = 8192; objects[1].tls_module_id = 0;
    assert!(unsafe { word_value(&scope, &objects, 0, R_X86_64_TPOFF64, 1, 0) }.is_none());
}

#[cfg(all(target_arch = "aarch64", crabc_general_initial_tls_materialization_v1))]
#[test]
fn tlsdesc_static_checks_both_words_and_returns_tp_offset() {
    let mut image = Image::new();
    image.rela(IMAGE_DATA as u64, R_X86_64_TLSDESC, 0, 4);
    let mut object = image.object(false);
    object.tls_module_id = 1;
    object.tls_memsz = 16;
    object.tls_offset_below_tp = 32;
    let scope = SymbolScope { indices: &[0], module_count: 1, static_tls_count: 1, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
    // SAFETY: The fixture owns its ELF metadata, writable target and TLS coordinates.
    unsafe {
        relocate_initial_graph(&graph(1), &[object]).unwrap();
        let descriptor = (object.base as usize + IMAGE_DATA) as *const usize;
        let resolver: unsafe extern "C" fn(*const usize) -> usize = core::mem::transmute(*descriptor);
        assert_eq!(resolver(descriptor), 36);
        image.relocations[0][0] = (IMAGE_DATA + IMAGE_DATA_BYTES - 8) as u64;
        assert!(preflight_object(&scope, &[object], 0).is_none());
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn runtime_tlsdesc_uses_dynamic_descriptor() {
    let mut image = Image::new();
    image.rela(IMAGE_DATA as u64, R_X86_64_TLSDESC, 0, 4);
    let mut object = image.object(true);
    object.tls_module_id = 1;
    object.tls_memsz = 16;
    let objects = [EMPTY_OBJECT, object];
    let mut record = [0; 2];
    let mut descriptors = [core::ptr::null_mut(), &raw mut record];
    // SAFETY: The fixture retains the one descriptor record and owns the new mapping.
    unsafe { deferred::relocate_new(&objects, &[0, 1], 1, 0, false, &mut descriptors) }.unwrap();
    assert_eq!(image.data[0], tlsdesc_dynamic as *const () as u64);
    assert_eq!(image.data[1], &record as *const [usize; 2] as u64);
    assert_eq!(record, [1, 4]);
}

#[cfg(target_arch = "aarch64")]
#[test]
fn tlsdesc_is_not_an_unsupported_dlopen_relocation() {
    let mut image = Image::new();
    image.rela(IMAGE_DATA as u64, R_X86_64_TLSDESC, 0, 0);
    let objects = [EMPTY_OBJECT, image.object(false)];
    assert!(unsafe { deferred::diagnose_new(&objects, &[0, 1], 1, 0, false) }.is_none());

    let mut provider = Image::new();
    provider.symbol(1, 1, 1, 0, 1, IMAGE_DATA as u64, 8);
    let mut consumer = Image::new();
    consumer.symbol(1, 6, 1, 0, 0, 0, 0);
    consumer.rela(IMAGE_DATA as u64, R_X86_64_TLSDESC, 1, 0);
    let objects = [provider.object(false), consumer.object(true)];
    assert!(matches!(unsafe { deferred::diagnose_new(&objects, &[0, 1], 1, 0, false) },
        Some(deferred::RelocationFailure::MissingSymbol { owner: 1, symbol: b"value" })));
}

#[cfg(target_arch = "aarch64")]
#[test]
fn x86_pc32_relocation_is_rejected_before_writes() {
    let mut image = Image::new();
    image.data[0] = 0x1122334455667788;
    image.rela(0x1000, R_X86_64_PC32, 0, 0);
    let mut objects = [EMPTY_OBJECT; TEST_OBJECTS];
    objects[0] = image.object(false);
    assert!(unsafe { relocate_initial_graph(&graph(1), &objects) }.is_none());
    assert_eq!(image.data[0], 0x1122334455667788);
}

#[cfg(all(target_arch = "aarch64", feature = "x86_64-owned-dynamic-runtime"))]
#[test]
fn runtime_relative_relocation_commits_only_after_all_new_objects_preflight() {
    let mut first = Image::new(); let mut late = Image::new();
    first.data[0] = 0xaabbccdd11223344;
    first.rela(0x1000, R_X86_64_RELATIVE, 0, 0x1010);
    late.rela(0x1000 + IMAGE_DATA_BYTES as u64 - 4, R_X86_64_RELATIVE, 0, 0);
    let objects = [EMPTY_OBJECT, first.object(true), late.object(true)];
    assert!(unsafe { deferred::relocate_new(&objects, &[0, 1, 2], 1, 0, false, #[cfg(crabc_general_initial_tls_materialization_v1)] &mut []) }.is_none());
    assert_eq!(first.data[0], 0xaabbccdd11223344);
    assert!(unsafe { deferred::relocate_new(&objects[..2], &[0, 1], 1, 0, false, #[cfg(crabc_general_initial_tls_materialization_v1)] &mut []) }.is_some());
    assert_eq!(first.data[0], first.object(true).base + 0x1010);
}

#[cfg(target_arch = "aarch64")]
#[test]
fn tlsdesc_requires_complete_relro_in_hardened_profile() {
    let mut image = Image::new();
    image.rela(IMAGE_DATA as u64, R_X86_64_TLSDESC, 0, 4);
    let mut object = image.object(false);
    object.tls_module_id = 1; object.tls_memsz = 16; object.tls_offset_below_tp = 32;
    let scope = SymbolScope { indices: &[0], module_count: 1, static_tls_count: 1, initial: true,
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            main_definition_mask: u64::MAX,
        };
    object.relro_virtual_address = (IMAGE_DATA + 4096) as u64;
    object.relro_byte_len = 16;
    assert_eq!(unsafe { preflight_object(&scope, &[object], 0) }.is_some(), !cfg!(crabc_hardened));
    object.relro_virtual_address = IMAGE_DATA as u64;
    assert!(unsafe { preflight_object(&scope, &[object], 0) }.is_some());
    assert!(relro_covers(&object, IMAGE_DATA as u64 + PAGE - 8, 8));
    assert!(!relro_covers(&object, IMAGE_DATA as u64 + PAGE - 8, 16));
}
