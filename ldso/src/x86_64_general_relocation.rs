//! Relocation transaction and symbol scope for the general initial graph.
//!
//! Provenance: musl 1.2.6, revision 9fa28ece75d8a2191de7c5bb53bed224c5947417,
//! MIT license: ldso/dynlink.c::{load_deps,find_sym2,do_relocs,__dls3} and
//! arch/x86_64/reloc.h. AMD64 ELF RELA uses S+A for 64/GOT/PLT,
//! module-relative S+A for DTPOFF, and S+A minus the retained Variant-II
//! module placement for TPOFF. COPY excludes the executable from lookup and
//! copies the executable symbol's size after libraries are relocated.
//!
//! The loader preflights the complete graph before any write, including
//! variable-sized COPY spans and metadata exclusion. Private startup imports
//! bind only at their selected endpoints.

use super::*;
use super::x86_64_runtime_memory::LoaderVec;
use super::x86_64_initial_graph_state::{InitialGraphState, ObjectState};

#[cfg(test)]
#[path = "x86_64_general_relocation_tests.rs"]
mod tests;

const R_NONE: u32 = 0;
const R_64: u32 = if cfg!(target_arch = "aarch64") { 257 } else { 1 };
// The x86-64 PC-relative form stores the low 32 bits of S+A-P. Its target
// occupies four bytes and may begin at a non-word-aligned address.
const R_X86_64_PC32: u32 = 2;
const R_COPY: u32 = if cfg!(target_arch = "aarch64") { 1024 } else { 5 };
const SHN_ABS: u16 = 0xfff1;
// musl dynlink.c:find_sym2 includes GNU unique alongside global and weak in
// OK_BINDS. It treats unique as an eligible definition, not a new scope rule.
pub(super) const STB_GNU_UNIQUE: u8 = 10;

/// A transient breadth-first lookup view of the canonical graph, not a
/// second object store. Mapping and TLS module identities remain unchanged.
struct InitialSymbolScope {
    indices: LoaderVec<usize>,
}

/// A borrowed lookup order over one transaction's metadata snapshot. Runtime
/// views may grow independently of the legacy initial stack-array capacity.
struct SymbolScope<'a> {
    indices: &'a [usize],
    module_count: usize,
    static_tls_count: usize,
    initial: bool,
}

impl InitialSymbolScope {
    fn view(&self) -> SymbolScope<'_> {
        // Every initial module is static TLS; planning already assigned
        // exactly consecutive IDs, so no fixed DTV size bounds them here.
        SymbolScope { indices: &self.indices, module_count: usize::MAX,
            static_tls_count: usize::MAX, initial: true }
    }
    fn from_graph(graph: &InitialGraphState) -> Option<Self> {
        let count = graph.object_count();
        let mut scope = Self { indices: LoaderVec::new() };
        let mut seen = LoaderVec::new();
        seen.reserve(count)?;
        for _ in 0..count { seen.push(false)?; }
        scope.indices.reserve(count)?;
        scope.indices.push(0)?;
        seen[0] = true;
        let mut next = 0;
        while next < scope.indices.len() {
            let index = scope.indices[next];
            if graph.state(index) != Some(ObjectState::Ready) { return None; }
            for &child in graph.edges(index)? {
                if !*seen.get(child)? {
                    seen[child] = true;
                    scope.indices.push(child)?;
                }
            }
            next += 1;
        }
        (scope.indices.len() == count).then_some(scope)
    }
}

#[derive(Clone, Copy)]
struct Definition {
    owner: usize,
    value: u64,
    size: u64,
    kind: u8,
    binding: u8,
    visibility: u8,
    section: u16,
}

enum SymbolLookup { Defined(Definition), UndefinedWeak, MissingStrong }

#[derive(Copy, Clone)]
pub(super) enum RuntimeSymbol { Address(u64), Tls { module: usize, offset: usize } }

/// Read-only dlsym lookup over an explicitly ordered scope. Binding, type,
/// and full-definition extent checks remain active. Dynamic symbol visibility
/// does not remove a named symbol from this lookup.
///
/// Each scope member is examined as its own one-object table: dlsym needs no
/// cross-object relocation context, so the caller can pass retained records
/// directly instead of copying a whole-registry snapshot per call. A `None`
/// member (an unavailable record) fails the lookup like a malformed table.
/// # Safety
/// Every record/table is retained and readable under the loader mutation lock.
/// Returned addresses borrow retained maps.
pub(super) unsafe fn find_runtime_symbol<'a>(
    scope: impl IntoIterator<Item = Option<&'a Object>>, name: &[u8],
) -> Option<RuntimeSymbol> {
    #[cfg(feature = "x86_64-owned-dynamic-runtime")]
    let mut hashes = SymbolHashes::default();
    for object in scope {
        let object = object?;
        let objects = core::slice::from_ref(object);
        #[cfg(feature = "x86_64-owned-dynamic-runtime")]
        // The scope already supplied this object, so an indexed lookup through
        // the one-element slice adds no validation to its retained record.
        let Some((_, record)) = (unsafe { exported_record_with_hashes(object, name, &mut hashes) })? else {
            continue;
        };
        #[cfg(feature = "x86_64-owned-dynamic-runtime")]
        let symbol = unsafe { definition_at(0, record) };
        // A retained dynamic symbol remains findable by name even when its
        // st_other visibility is INTERNAL or HIDDEN. The ELF hash lookup and
        // binding/type tests decide dlsym eligibility.
        if !symbol_address_candidate(symbol, false) || !matches!(symbol.binding, 1 | 2 | STB_GNU_UNIQUE)
            || !matches!(symbol.kind, 0 | 1 | 2 | 5 | 6)
        { continue; }
        if symbol.kind == 6 {
            let object = &objects[0];
            if object.tls_module_id == 0 || symbol.section >= 0xff00
                || symbol.value.checked_add(symbol.size)? > object.tls_memsz as u64
            { return None; }
            return Some(RuntimeSymbol::Tls { module: object.tls_module_id,
                offset: usize::try_from(symbol.value).ok()? });
        }
        return Some(RuntimeSymbol::Address(unsafe { ordinary_address(objects, symbol) }?));
    }
    None
}

unsafe fn definition(objects: &[Object], owner: usize, index: usize) -> Option<Definition> {
    let object = objects.get(owner)?;
    let symbol = unsafe { symbol_record(object, index) }?;
    Some(unsafe { definition_at(owner, symbol) })
}

unsafe fn symbol_record(object: &Object, index: usize) -> Option<*const u8> {
    if index == 0 { return None; }
    #[cfg(feature = "x86_64-owned-dynamic-runtime")]
    let symbol = unsafe { direct_symbol(object, index) }?;
    Some(symbol)
}

/// Decode one already-proven readable 24-byte dynsym record.
unsafe fn definition_at(owner: usize, symbol: *const u8) -> Definition {
    Definition {
        owner,
        value: unsafe { read_u64(symbol.add(8)) },
        size: unsafe { read_u64(symbol.add(16)) },
        kind: unsafe { *symbol.add(4) & 15 },
        binding: unsafe { *symbol.add(4) >> 4 },
        visibility: unsafe { *symbol.add(5) & 3 },
        section: unsafe { read_u16(symbol.add(6)) },
    }
}

/// Whether the NUL-terminated string at `string` (with `available` bytes to
/// the end of a table whose last byte is NUL) equals `name`, stopping at the
/// first difference.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
unsafe fn terminated_name_equals(string: *const u8, available: usize, name: &[u8]) -> bool {
    // Equal means `name` then a NUL; the table's final NUL bounds every
    // string, so `name.len() + 1` in-table bytes decide it in one compare.
    available > name.len()
        && unsafe { core::slice::from_raw_parts(string, name.len()) } == name
        && unsafe { string.add(name.len()).read() } == 0
}

/// Match a private import name while retaining bounded-name validation for
/// string tables that do not end in NUL. A final NUL bounds every in-range
/// offset, so unrelated names can stop at their first differing byte.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
unsafe fn checked_symbol_name_equals(
    object: &Object, symbol: *const u8, name: &[u8], terminated: bool,
) -> Option<bool> {
    let offset = unsafe { read_u32(symbol) } as usize;
    if offset >= object.strsz { return None; }
    let candidate = unsafe { object.strtab.add(offset) };
    let available = object.strsz - offset;
    if terminated {
        Some(unsafe { terminated_name_equals(candidate, available, name) })
    } else {
        let length = unsafe { bounded_symbol_name_len(candidate, available) }?;
        Some(length == name.len()
            && unsafe { core::slice::from_raw_parts(candidate, length) } == name)
    }
}

/// Both private startup imports begin with this prefix. When the string
/// table ends in NUL, every in-range name is terminated, so an unrelated
/// prefix needs no fixed-name comparison. A table without that final NUL
/// still needs the full bounded scan to reject an unterminated name.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
unsafe fn could_be_private_startup_import(
    object: &Object, symbol: *const u8, terminated: bool,
) -> Option<bool> {
    if !terminated { return Some(true); }
    let offset = unsafe { read_u32(symbol) } as usize;
    if offset >= object.strsz { return None; }
    let available = object.strsz - offset;
    if available < 8 { return Some(false); }
    let prefix = unsafe { core::ptr::read_unaligned(object.strtab.add(offset).cast::<u64>()) };
    Some(prefix == u64::from_le_bytes(*b"__crabc_"))
}

unsafe fn symbol_name(object: &Object, index: usize) -> Option<&[u8]> {
    let symbol = unsafe { symbol_record(object, index) }?;
    unsafe { symbol_name_at(object, symbol) }
}

/// Decode a name only after the relocation index has proved its dynsym
/// record readable. The same record can then supply its binding and extent.
unsafe fn symbol_name_at(object: &Object, symbol: *const u8) -> Option<&[u8]> {
    let offset = unsafe { read_u32(symbol) } as usize;
    if offset >= object.strsz { return None; }
    let name = unsafe { object.strtab.add(offset) };
    let length = unsafe { bounded_symbol_name_len(name, object.strsz - offset) }?;
    Some(unsafe { core::slice::from_raw_parts(name, length) })
}

/// Find a dynsym name's terminator without reading beyond DT_STRSZ. The
/// ordinary ELF table has many import names, so examine eight bytes at a
/// time; only the final partial word needs a byte loop.
unsafe fn bounded_symbol_name_len(name: *const u8, available: usize) -> Option<usize> {
    let mut used = 0usize;
    while available - used >= 8 {
        let word = unsafe { core::ptr::read_unaligned(name.add(used).cast::<u64>()) };
        let zero = word.wrapping_sub(0x0101_0101_0101_0101)
            & !word & 0x8080_8080_8080_8080;
        if zero != 0 {
            return Some(used + zero.trailing_zeros() as usize / 8);
        }
        used += 8;
    }
    while used < available {
        if unsafe { *name.add(used) } == 0 { return Some(used); }
        used += 1;
    }
    None
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
fn gnu_hash(name: &[u8]) -> u32 {
    name.iter().fold(5381u32, |hash, byte| {
        hash.wrapping_mul(33).wrapping_add(*byte as u32)
    })
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
fn sysv_hash(name: &[u8]) -> u32 {
    let mut hash = 0u32;
    for byte in name {
        hash = hash.wrapping_shl(4).wrapping_add(*byte as u32);
        let high = hash & 0xf000_0000;
        hash ^= high >> 24;
        // The fold changes only low bits; the top nibble is always discarded.
        hash &= 0x0fff_ffff;
    }
    hash
}

/// A name's hashes belong to the whole ordered symbol search, rather than to
/// each object visited by that search. Compute only the table format reached.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[derive(Default)]
struct SymbolHashes { gnu: Option<u32>, sysv: Option<u32> }

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
impl SymbolHashes {
    fn gnu(&mut self, name: &[u8]) -> u32 { *self.gnu.get_or_insert_with(|| gnu_hash(name)) }
    fn sysv(&mut self, name: &[u8]) -> u32 { *self.sysv.get_or_insert_with(|| sysv_hash(name)) }
}

/// Lookup one externally visible definition through the table that musl
/// selects for this object. GNU uses its bloom/bucket/chain proof; SysV uses
/// its bucket chain. Neither route linearly scans a mapped dynsym tail.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
unsafe fn lookup_exported(
    objects: &[Object], owner: usize, name: &[u8], hashes: &mut SymbolHashes,
) -> Option<Option<Definition>> {
    let object = objects.get(owner)?;
    let Some((_, symbol)) = (unsafe { exported_record_with_hashes(object, name, hashes) })? else { return Some(None); };
    Some(Some(unsafe { definition_at(owner, symbol) }))
}

/// Standalone lookup for a caller that has no ordered multi-object search.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[inline(always)]
unsafe fn exported_index(object: &Object, name: &[u8]) -> Option<Option<usize>> {
    unsafe { exported_record_with_hashes(object, name, &mut SymbolHashes::default()) }
        .map(|found| found.map(|(index, _)| index))
}

/// The dynsym index and record of `name`'s first externally visible definition
/// in `object`'s hash table, `Some(None)` when it has none, and `None` when the
/// walk meets malformed metadata. Every index is bounded by the table's
/// `symbol_count`, whose dynsym records decode proved readable and
/// file-backed, and every chain walk is bounded, so a malformed table fails
/// this lookup rather than reading out of range or looping.
// Inlined into `lookup_exported`, the dlsym and symbol-resolution hot path.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[inline(always)]
unsafe fn exported_record_with_hashes(
    object: &Object, name: &[u8], hashes: &mut SymbolHashes,
) -> Option<Option<(usize, *const u8)>> {
    let candidate_matches = |index: usize| -> Option<Option<*const u8>> {
        let symbol = unsafe { object.symtab.add(index.checked_mul(24)?) };
        // A versionless object has no VERSYM record to validate for each hit.
        if !object.versym.is_null() && !unsafe { exported_symbol_is_visible(object, index) }? {
            return Some(None);
        }
        // A bloom or empty-bucket miss has no name to validate. For a reached
        // candidate, a final NUL allows comparison through the first mismatch.
        let offset = unsafe { read_u32(symbol) } as usize;
        if offset >= object.strsz { return None; }
        let terminated = unsafe { object.strtab.add(object.strsz - 1).read() } == 0;
        if terminated {
            Some(unsafe { terminated_name_equals(object.strtab.add(offset), object.strsz - offset, name) }.then_some(symbol))
        } else {
            Some((unsafe { symbol_name(object, index) }? == name).then_some(symbol))
        }
    };
    match object.symbol_lookup {
        SymbolLookupTable::Gnu {
            bucket_count, symbol_offset, bloom_count, bloom_shift, bloom,
            buckets, chains, symbol_count,
        } => {
            if bucket_count == 0 || bloom_count == 0 { return None; }
            let hash = hashes.gnu(name);
            let bloom_index = ((hash >> 6) as usize) & (bloom_count - 1);
            let word = unsafe { read_u64(bloom.add(bloom_index).cast()) };
            let mask = (1u64 << (hash & 63)) | (1u64 << ((hash >> bloom_shift) & 63));
            if word & mask != mask { return Some(None); }
            let mut index = unsafe { read_u32(buckets.add((hash as usize) % bucket_count).cast()) } as usize;
            if index == 0 { return Some(None); }
            if index < symbol_offset || index >= symbol_count { return None; }
            loop {
                let chain = unsafe { read_u32(chains.add(index.checked_sub(symbol_offset)?).cast()) };
                if (chain | 1) == (hash | 1) {
                    if let Some(symbol) = candidate_matches(index)? { return Some(Some((index, symbol))); }
                }
                if chain & 1 != 0 { return Some(None); }
                index = index.checked_add(1)?;
                if index >= symbol_count { return None; }
            }
        }
        SymbolLookupTable::Sysv { bucket_count, buckets, chains, symbol_count } => {
            if bucket_count == 0 || symbol_count == 0 { return Some(None); }
            let mut index = unsafe { read_u32(buckets.add((hashes.sysv(name) as usize) % bucket_count).cast()) } as usize;
            for _ in 0..symbol_count {
                if index == 0 { return Some(None); }
                if index >= symbol_count { return None; }
                if let Some(symbol) = candidate_matches(index)? { return Some(Some((index, symbol))); }
                index = unsafe { read_u32(chains.add(index).cast()) } as usize;
            }
            None
        }
    }
}

/// Local and non-preemptible references bind in their own object. Global
/// scope admits exported global/weak definitions, including protected ones
/// for external references. Musl accepts the first weak definition in scope;
/// it does not search on for a later strong definition.
unsafe fn lookup(
    scope: &SymbolScope<'_>, objects: &[Object],
    requestor: usize, index: usize, tls: bool, copy: bool,
) -> Option<Option<Definition>> {
    let symbol = unsafe { symbol_record(objects.get(requestor)?, index) }?;
    match unsafe { lookup_result_at(scope, objects, requestor, symbol, None, tls, copy, false) }? {
        SymbolLookup::Defined(symbol) => Some(Some(symbol)),
        SymbolLookup::UndefinedWeak => Some(None),
        SymbolLookup::MissingStrong => None,
    }
}

/// Reuse a validated dynsym record and its bounded name after private-import
/// dispatch. Ordinary lookup still applies the requestor's binding rules.
unsafe fn lookup_with_record(
    scope: &SymbolScope<'_>, objects: &[Object],
    requestor: usize, symbol: *const u8, name: &[u8], tls: bool, copy: bool, require_definition: bool,
) -> Option<Option<Definition>> {
    match unsafe { lookup_result_at(scope, objects, requestor, symbol, Some(name), tls, copy, require_definition) }? {
        SymbolLookup::Defined(symbol) => Some(Some(symbol)),
        SymbolLookup::UndefinedWeak => Some(None),
        SymbolLookup::MissingStrong => None,
    }
}

/// Missing strong definitions are distinct from malformed symbol metadata.
/// Only the former may enter musl's deferred PLT/GOT queue.
unsafe fn lookup_result(
    scope: &SymbolScope<'_>, objects: &[Object],
    requestor: usize, index: usize, tls: bool, copy: bool, require_definition: bool,
) -> Option<SymbolLookup> {
    let symbol = unsafe { symbol_record(objects.get(requestor)?, index) }?;
    unsafe { lookup_result_at(scope, objects, requestor, symbol, None, tls, copy, require_definition) }
}

/// `symbol` is the requestor's already validated relocation-selected record.
unsafe fn lookup_result_at(
    scope: &SymbolScope<'_>, objects: &[Object],
    requestor: usize, symbol: *const u8, requested_name: Option<&[u8]>,
    tls: bool, copy: bool, require_definition: bool,
) -> Option<SymbolLookup> {
    let requested = unsafe { definition_at(requestor, symbol) };
    if !matches!(requested.binding, 0 | 1 | 2 | STB_GNU_UNIQUE)
        || (requested.binding == 0 && requested.visibility == 3)
        || (tls && requested.kind != 6)
        || (!tls && !matches!(requested.kind, 0 | 1 | 2 | 5))
    { return None; }
    if !copy && (requested.binding == 0 || requested.visibility != 0) {
        return (requested.section != 0).then_some(SymbolLookup::Defined(requested));
    }
    let name = match requested_name {
        Some(name) => name,
        None => unsafe { symbol_name_at(&objects[requestor], symbol) }?,
    };
    if name.is_empty() { return None; }
    #[cfg(feature = "x86_64-owned-dynamic-runtime")]
    let mut hashes = SymbolHashes::default();
    // COPY excludes main; an invalid ordinary owner must still fail lookup.
    let skipped_owner = if copy { 0 } else { usize::MAX };
    for &owner in scope.indices {
        if owner == skipped_owner {
            if copy { continue; }
            return None;
        }
        #[cfg(feature = "x86_64-owned-dynamic-runtime")]
        if let Some(found) = unsafe { lookup_exported(objects, owner, name, &mut hashes) }? {
            if !symbol_address_candidate(found, require_definition || tls || copy)
                || !matches!(found.binding, 1 | 2 | STB_GNU_UNIQUE)
                || !matches!(found.visibility, 0 | 3)
                || (tls && found.kind != 6)
                || (!tls && !matches!(found.kind, 0 | 1 | 2 | 5))
            { continue; }
            if (matches!(requested.kind, 1 | 5) && found.kind == 2)
                || (requested.kind == 2 && matches!(found.kind, 1 | 5))
            { return None; }
            return Some(SymbolLookup::Defined(found));
        }
    }
    // Undefined weak data/function references become null. A defined COPY
    // destination and TLS module references always require an actual owner.
    if !copy && !tls && requested.section == 0 && requested.binding == 2 {
        Some(SymbolLookup::UndefinedWeak)
    } else {
        Some(SymbolLookup::MissingStrong)
    }
}

/// Check a function's full extent in one executable PT_LOAD. Before the first
/// containing load, every malformed load rejects the definition. After that
/// match, only executable loads affect whether the function is callable.
unsafe fn function_extent_in_executable_load(
    phdr: *const u8, phnum: usize, address: u64, byte_len: u64,
) -> bool {
    let Some(end) = address.checked_add(byte_len) else { return false; };
    let mut contained = false;
    for index in 0..phnum {
        let header = unsafe { phdr.add(index * 56) };
        if unsafe { read_u32(header) } != PT_LOAD { continue; }
        let executable = unsafe { read_u32(header.add(4)) } & PF_X != 0;
        if contained && !executable { continue; }
        let start = unsafe { read_u64(header.add(16)) };
        let Some(load_end) = start.checked_add(unsafe { read_u64(header.add(40)) }) else { return false; };
        if address >= start && end <= load_end {
            if executable { return true; }
            contained = true;
        }
    }
    false
}

// An undefined function with a nonzero value publishes its canonical PLT
// address. Pointer relocations and dlsym use it; JUMP_SLOT must find the real
// definition so its PLT entry cannot bind back to itself. TLS and COPY also
// require a defining section.
fn symbol_address_candidate(symbol: Definition, require_definition: bool) -> bool {
    symbol.section != 0 || (!require_definition && symbol.kind == 2 && symbol.value != 0)
}

// Allocated STT_COMMON uses the same data-address and copy-storage rules as
// STT_OBJECT; its SHN_COMMON form is unallocated and has no loaded address.
unsafe fn ordinary_address(objects: &[Object], symbol: Definition) -> Option<u64> {
    if symbol.section == SHN_ABS && matches!(symbol.kind, 0 | 1) {
        return Some(symbol.value);
    }
    if !symbol_address_candidate(symbol, false) || symbol.section >= 0xff00 { return None; }
    let object = &objects[symbol.owner];
    let length = symbol.size.max(1);
    let admitted = if symbol.kind == 2 {
        unsafe { function_extent_in_executable_load(object.phdr, object.phnum, symbol.value, length) }
    } else {
        unsafe { virtual_range_in_load(object.phdr, object.phnum, symbol.value, length) }
    };
    if !admitted { return None; }
    runtime_address(object.base, symbol.value)
}

#[cfg(crabc_general_initial_tls_materialization_v1)]
unsafe fn tls_coordinates(
    scope: &SymbolScope<'_>, objects: &[Object], requestor: usize,
    index: usize,
) -> Option<(usize, u64)> {
    let (owner, offset, size) = if index == 0 {
        (requestor, 0, 0)
    } else {
        let symbol = unsafe { lookup(scope, objects, requestor, index, true, false) }??;
        if symbol.section == 0 || symbol.section >= 0xff00 { return None; }
        (symbol.owner, symbol.value, symbol.size)
    };
    let object = &objects[owner];
    if object.tls_module_id == 0 || object.tls_module_id > scope.module_count
        || object.tls_memsz == 0
        || (object.tls_module_id <= scope.static_tls_count
            && if cfg!(target_arch = "aarch64") { object.tls_offset_below_tp < 16 }
               else { object.tls_offset_below_tp < object.tls_memsz })
        || (object.tls_module_id > scope.static_tls_count && object.tls_offset_below_tp != 0)
        || offset.checked_add(size)? > object.tls_memsz as u64
    { return None; }
    Some((owner, offset))
}

fn is_private_runtime_symbol(name: &[u8]) -> bool {
    #[cfg(crabc_general_initial_tls_materialization_v1)]
    if name == b"__tls_get_addr" { return true; }
    #[cfg(crabc_general_loader_libc_tls_runtime_v1)]
    if name == b"__crabc_x86_64_loader_tls_runtime_v1" { return true; }
    #[cfg(crabc_dynamic_main_thread_runtime_v1)]
    if name == b"__crabc_x86_64_owned_crt_handoff" { return true; }
    #[cfg(feature = "x86_64-owned-dynamic-runtime")]
    if name == b"__crabc_x86_64_loader_conventional_startup_v1" { return true; }
    let _ = name;
    false
}

unsafe fn word_value(
    scope: &SymbolScope<'_>, objects: &[Object], owner: usize,
    kind: u32, index: usize, addend: i64,
) -> Option<u64> {
    if cfg!(target_arch = "aarch64") && kind == R_X86_64_PC32 { return None; }
    #[cfg(all(target_arch = "aarch64", crabc_general_initial_tls_materialization_v1))]
    // SAFETY: The caller provides the validated scope and relocation records.
    if kind == R_X86_64_TLSDESC
        && unsafe { dynamic_tlsdesc_coordinates(scope, objects, owner, index, addend) }?.is_some()
    {
        return Some(0);
    }
    let kind = if cfg!(target_arch = "aarch64") && kind == R_X86_64_TLSDESC {
        R_X86_64_TPOFF64
    } else { kind };
    let object = &objects[owner];
    // One validated record supplies the private selectors and ordinary lookup.
    let requested_symbol = if index != 0 { Some(unsafe { symbol_record(object, index) }?) } else { None };
    let requested_name = match requested_symbol {
        Some(symbol) => Some(unsafe { symbol_name_at(object, symbol) }?),
        None => None,
    };
    // Every loader-private selector begins with two underscores. Decode the
    // full name first so malformed ordinary imports still fail before lookup.
    let private_name = requested_name.filter(|name| name.len() >= 2 && name[..2] == *b"__");
    #[cfg(feature = "x86_64-owned-dynamic-runtime")]
    if let Some(private_name) = private_name {
        if let Some(address) = x86_64_initial_worker_tls::runtime_function(private_name) {
            let requested = unsafe { definition_at(owner, requested_symbol?) };
            return (matches!(kind, R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT)
                && addend == 0 && requested.section == 0 && requested.binding == 1
                && requested.visibility == 0 && matches!(requested.kind, 0 | 2))
                .then_some(address);
        }
    }
    if let Some(name) = private_name.filter(|name| is_private_runtime_symbol(name)) {
        let requested = unsafe { definition_at(owner, requested_symbol?) };
        #[cfg(crabc_general_initial_tls_materialization_v1)]
        if name == b"__tls_get_addr" {
            if !matches!(kind, R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT) { return None; }
            if !scope.initial && (addend != 0 || requested.section != 0 || requested.binding != 1
                || requested.visibility != 0 || !matches!(requested.kind, 0 | 2))
            {
                return None;
            }
            return add_signed(__tls_get_addr as *const () as usize as u64, addend);
        }
        if !scope.initial || kind != R_X86_64_GLOB_DAT || addend != 0
            || requested.binding != 2 || requested.visibility != 0 || requested.section != 0
        {
            return None;
        }
        let main = objects.first()?;
        let from_main = owner == 0 && object.role == ObjectRole::Main;
        match name {
            #[cfg(crabc_general_loader_libc_tls_runtime_v1)]
            b"__crabc_x86_64_loader_tls_runtime_v1" if from_main && requested.kind == 0 => {
                return Some(x86_64_general_initial_tls_state::loader_tls_runtime_v1_record_address());
            }
            #[cfg(crabc_dynamic_main_thread_runtime_v1)]
            b"__crabc_x86_64_owned_crt_handoff"
                if from_main && requested.kind == 1 && main.main_crt_mode == MainCrtMode::Owned =>
            {
                return Some(x86_64_general_initial_lifecycle::owned_crt_handoff_address());
            }
            #[cfg(feature = "x86_64-owned-dynamic-runtime")]
            b"__crabc_x86_64_loader_conventional_startup_v1"
                if requested.kind == 1 && object.role == ObjectRole::Library
                    && object.canonical_libc_identity.is_some() =>
            {
                return Some(match main.main_crt_mode {
                    MainCrtMode::Owned => 0,
                    MainCrtMode::Conventional => x86_64_conventional_startup_v1::address(),
                });
            }
            _ => return None,
        }
    }
    match kind {
        R_X86_64_RELATIVE if index == 0 => add_signed(object.base, addend),
        R_64 | R_X86_64_PC32 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT => {
            let address = if index == 0 { 0 } else {
                match unsafe { lookup_with_record(scope, objects, owner,
                    requested_symbol?, requested_name?, false, false, kind == R_X86_64_JUMP_SLOT) }? {
                    Some(symbol) => unsafe { ordinary_address(objects, symbol) }?,
                    None => 0,
                }
            };
            if kind == R_X86_64_PC32 { Some(address.wrapping_add(addend as u64)) }
            else { add_signed(address, addend) }
        }
        #[cfg(crabc_general_initial_tls_materialization_v1)]
        R_X86_64_DTPMOD64 | R_X86_64_DTPOFF64 | R_X86_64_TPOFF64 => {
            let (provider, value) = unsafe { tls_coordinates(scope, objects, owner, index) }?;
            let module = &objects[provider];
            if kind == R_X86_64_DTPMOD64 {
                return (addend == 0).then_some(module.tls_module_id as u64);
            }
            let offset = add_signed(value, addend)?;
            if offset > module.tls_memsz as u64 { return None; }
            if kind == R_X86_64_DTPOFF64 { return Some(offset); }
            if module.tls_module_id > scope.static_tls_count { return None; }
            let offset = i64::try_from(offset).ok()?;
            let placement = i64::try_from(module.tls_offset_below_tp).ok()?;
            if cfg!(target_arch = "aarch64") {
                Some(offset.checked_add(placement)? as u64)
            } else {
                Some(offset.checked_sub(placement)? as u64)
            }
        }
        _ => None,
    }
}

#[cfg(all(target_arch = "aarch64", crabc_general_initial_tls_materialization_v1))]
unsafe fn dynamic_tlsdesc_coordinates(
    scope: &SymbolScope<'_>, objects: &[Object], owner: usize, index: usize, addend: i64,
) -> Option<Option<[usize; 2]>> {
    // SAFETY: The caller supplies the validated relocation scope and object metadata.
    let (provider, value) = unsafe { tls_coordinates(scope, objects, owner, index) }?;
    let module = &objects[provider];
    let offset = add_signed(value, addend)?;
    if offset > module.tls_memsz as u64 { return None; }
    if module.tls_module_id <= scope.static_tls_count { return Some(None); }
    Some(Some([module.tls_module_id, usize::try_from(offset).ok()?]))
}

/// None is invalid relocation; Some(None) is a validated deferred strong
/// PLT/GOT reference. Weak undefined symbols still receive zero immediately.
unsafe fn word_resolution(scope: &SymbolScope<'_>, objects: &[Object], owner: usize,
    offset: u64, kind: u32, index: usize, addend: i64, lazy: bool,
) -> Option<Option<u64>> {
    if lazy && index != 0 && matches!(kind, R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT) {
        let name = unsafe { symbol_name(&objects[owner], index) }?;
        let private = is_private_runtime_symbol(name);
        #[cfg(feature = "x86_64-owned-dynamic-runtime")]
        let private = private || x86_64_initial_worker_tls::runtime_function(name).is_some();
        if !private && matches!(unsafe { lookup_result(scope, objects, owner, index, false, false, kind == R_X86_64_JUMP_SLOT) }?, SymbolLookup::MissingStrong) {
            return Some(None);
        }
    }
    let value = unsafe { word_value(scope, objects, owner, kind, index, addend) }?;
    if kind == R_X86_64_PC32 {
        // P is the relocated field's runtime address, including load bias.
        // Musl's uint32_t store truncates the modular displacement.
        let place = runtime_address(objects[owner].base, offset)?;
        return Some(Some(value.wrapping_sub(place) & u32::MAX as u64));
    }
    Some(Some(value))
}

#[derive(Clone, Copy)]
struct CopyRelocation { source: u64, destination: u64, length: u64 }

unsafe fn readable_memory(object: &Object, start: u64, length: u64) -> bool {
    let Some(end) = start.checked_add(length) else { return false; };
    for index in 0..object.phnum {
        let header = unsafe { object.phdr.add(index * 56) };
        if unsafe { read_u32(header) } != PT_LOAD || unsafe { read_u32(header.add(4)) } & PF_R == 0 {
            continue;
        }
        let base = unsafe { read_u64(header.add(16)) };
        let Some(limit) = base.checked_add(unsafe { read_u64(header.add(40)) }) else { return false; };
        if start >= base && end <= limit { return true; }
    }
    false
}

unsafe fn copy_relocation(
    scope: &SymbolScope<'_>, objects: &[Object], owner: usize,
    offset: u64, index: usize, addend: i64,
) -> Option<CopyRelocation> {
    let destination = unsafe { definition(objects, owner, index) }?;
    if owner != 0 || objects[owner].role != ObjectRole::Main || addend != 0
        || !matches!(destination.kind, 1 | 5) || !matches!(destination.binding, 1 | 2)
        || destination.visibility != 0 || destination.section == 0
        || destination.section >= 0xff00 || destination.value != offset
    { return None; }
    let source = unsafe { lookup(scope, objects, owner, index, false, true) }??;
    if !matches!(source.kind, 1 | 5) || source.visibility != 0 || source.section >= 0xff00
        || objects[source.owner].role != ObjectRole::Library
        || !unsafe { readable_memory(&objects[source.owner], source.value, source.size.max(1)) }
        || !unsafe { readable_memory(&objects[source.owner], source.value, destination.size) }
    { return None; }
    let source = runtime_address(objects[source.owner].base, source.value)?;
    let destination_address = runtime_address(objects[owner].base, offset)?;
    if ranges_overlap(source, destination.size, destination_address, destination.size)? { return None; }
    Some(CopyRelocation { source, destination: destination_address, length: destination.size })
}

/// Admit one relocation or loader-publication target: 8-byte aligned when
/// `word`, inside one writable PT_LOAD, with a representable runtime address.
/// Like musl's `do_relocs`, the loader does not audit targets against the
/// object's ELF tables or against each other; this cached containment test is
/// the only per-target work, and it keeps a relocation from writing into a
/// read-only mapping.
unsafe fn admitted_target(
    object: &Object, writable: &mut WritableLoadCache, start: u64, length: u64, word: bool,
) -> Option<u64> {
    if (word && start & 7 != 0) || !unsafe { writable.contains(object.phdr, object.phnum, start, length) } {
        return None;
    }
    runtime_address(object.base, start)
}

/// [`admitted_target`] for a single target outside a relocation pass.
unsafe fn write_target(object: &Object, start: u64, length: u64, word: bool) -> Option<()> {
    unsafe { admitted_target(object, &mut WritableLoadCache::default(), start, length, word) }?;
    Some(())
}

unsafe fn preflight_object(scope: &SymbolScope<'_>, objects: &[Object], owner: usize) -> Option<()> {
    unsafe { preflight_object_binding(scope, objects, owner, false) }
}

unsafe fn preflight_object_binding(scope: &SymbolScope<'_>, objects: &[Object], owner: usize, lazy: bool) -> Option<()> {
    unsafe { preflight_object_words(scope, objects, owner, lazy, |_| Some(())) }
}

#[derive(Clone, Copy)]
struct PreparedWord {
    address: u64,
    offset: u64,
    kind: u32,
    symbol: usize,
    addend: i64,
    value: Option<u64>,
}

/// Resolve every RELA/JMPREL relocation of `objects[owner]` before any write
/// and reject what musl's `do_relocs` rejects: an unsupported relocation type
/// or a missing strong definition, plus crabc's COPY and private-runtime
/// admission rules. Record each admitted word in table order. RELR words need
/// no symbol and are applied directly.
///
/// # Safety
/// The object's parsed tables and all objects in its scope must remain readable.
unsafe fn preflight_object_words(
    scope: &SymbolScope<'_>, objects: &[Object], owner: usize, lazy: bool,
    mut record_word: impl FnMut(PreparedWord) -> Option<()>,
) -> Option<()> {
    let object = &objects[owner];
    preflight_relocation_table_layout(object)?;
    let mut writable = WritableLoadCache::default();
    for (table, bytes) in [(object.rela, object.relasz), (object.jmprel, object.pltrelsz)] {
        if bytes == 0 { continue; }
        if table.is_null() || bytes % ELF64_RELA_SIZE != 0 { return None; }
        for index in 0..bytes / ELF64_RELA_SIZE {
            let entry = unsafe { table.add(index * ELF64_RELA_SIZE) };
            let offset = unsafe { read_u64(entry) };
            let info = unsafe { read_u64(entry.add(8)) };
            let kind = info as u32;
            if kind == R_NONE { continue; }
            let symbol = (info >> 32) as usize;
            if cfg!(crabc_hardened) {
                let binding = matches!(kind, R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT
                    | R_X86_64_DTPMOD64 | R_X86_64_DTPOFF64 | R_X86_64_TPOFF64)
                    || (cfg!(target_arch = "aarch64") && kind == R_X86_64_TLSDESC)
                    || (symbol != 0 && matches!(kind, R_64 | R_X86_64_PC32));
                let width = if kind == R_X86_64_PC32 { 4 }
                    else if cfg!(target_arch = "aarch64") && kind == R_X86_64_TLSDESC { 16 }
                    else { 8 };
                if binding && !relro_covers(object, offset, width) { return None; }
            }
            // Reserved runtime wires are imports only through their exact
            // word-relocation admissions. A COPY relocation would otherwise
            // bypass that gate through generic symbol lookup. R_NONE above
            // remains inert and has no import semantics.
            // Only COPY needs the name here; any other symbolic relocation
            // reads (and fails on) the same name in word_resolution below.
            if kind == R_COPY && symbol != 0
                && is_private_runtime_symbol(unsafe { symbol_name(object, symbol) }?)
            {
                return None;
            }
            let addend = unsafe { read_i64(entry.add(16)) };
            if kind == R_COPY {
                if table != object.rela { return None; }
                let copy = unsafe { copy_relocation(scope, objects, owner, offset, symbol, addend) }?;
                unsafe { admitted_target(object, &mut writable, offset, copy.length, false) }?;
                continue;
            }
            let value = unsafe { word_resolution(scope, objects, owner, offset, kind, symbol, addend, lazy) }?;
            let length = if kind == R_X86_64_PC32 { 4 }
                else if cfg!(target_arch = "aarch64") && kind == R_X86_64_TLSDESC { 16 }
                else { 8 };
            let address = unsafe { admitted_target(object, &mut writable, offset, length, kind != R_X86_64_PC32) }?;
            record_word(PreparedWord { address, offset, kind, symbol, addend, value })?;
        }
    }
    Some(())
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn tlsdesc_static() {
    // musl 1.2.6 src/ldso/aarch64/tlsdesc.s::__tlsdesc_static.
    core::arch::naked_asm!("ldr x0, [x0, #8]", "ret");
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn tlsdesc_dynamic() {
    // musl 1.2.6 src/ldso/aarch64/tlsdesc.s::__tlsdesc_dynamic.
    core::arch::naked_asm!(
        "stp x1, x2, [sp, #-16]!", "mrs x1, tpidr_el0", "ldr x0, [x0, #8]",
        "ldp x0, x2, [x0]", "sub x2, x2, x1", "ldr x1, [x1, #-8]",
        "ldr x1, [x1, x0, lsl #3]", "add x0, x1, x2", "ldp x1, x2, [sp], #16", "ret"
    );
}

unsafe fn write_resolved_word(address: u64, kind: u32, value: u64) {
    #[cfg(target_arch = "aarch64")]
    if kind == R_X86_64_TLSDESC {
        // SAFETY: Preflight admitted both aligned descriptor words in a writable load.
        unsafe {
            core::ptr::write_unaligned(address as *mut u64, tlsdesc_static as *const () as u64);
            core::ptr::write_unaligned((address + 8) as *mut u64, value);
        }
        return;
    }
    // SAFETY: Preflight admitted the relocation destination at its ABI width.
    unsafe {
        if kind == R_X86_64_PC32 { core::ptr::write_unaligned(address as *mut u32, value as u32); }
        else { core::ptr::write_unaligned(address as *mut u64, value); }
    }
}

/// [`apply_word_relocations`] with the values preflight already resolved for
/// `object`'s word relocations, in table order.
unsafe fn apply_resolved_word_relocations(object: &Object, values: &[u64]) -> Option<()> {
    let mut values = values.iter();
    for (table, bytes) in [(object.rela, object.relasz), (object.jmprel, object.pltrelsz)] {
        for index in 0..bytes / ELF64_RELA_SIZE {
            let entry = unsafe { table.add(index * ELF64_RELA_SIZE) };
            let kind = unsafe { read_u64(entry.add(8)) } as u32;
            if kind == R_NONE || kind == R_COPY { continue; }
            let value = *values.next()?;
            if cfg!(target_arch = "aarch64") && object.interpreter_self && kind == R_X86_64_RELATIVE { continue; }
            let address = runtime_address(object.base, unsafe { read_u64(entry) })?;
            // SAFETY: The complete object was preflighted before relocation.
            unsafe { write_resolved_word(address, kind, value); }
        }
    }
    if values.next().is_some() { return None; }
    if cfg!(target_arch = "aarch64") && object.interpreter_self { Some(()) } else { unsafe { apply_relr_table(object) } }
}

unsafe fn apply_word_relocations(scope: &SymbolScope<'_>, objects: &[Object], owner: usize) -> Option<()> {
    let object = &objects[owner];
    for (table, bytes) in [(object.rela, object.relasz), (object.jmprel, object.pltrelsz)] {
        for index in 0..bytes / ELF64_RELA_SIZE {
            let entry = unsafe { table.add(index * ELF64_RELA_SIZE) };
            let info = unsafe { read_u64(entry.add(8)) };
            let kind = info as u32;
            if kind == R_NONE || kind == R_COPY { continue; }
            let offset = unsafe { read_u64(entry) };
            let value = unsafe { word_resolution(scope, objects, owner, offset, kind,
                (info >> 32) as usize, read_i64(entry.add(16)), false) }??;
            let address = runtime_address(object.base, offset)?;
            // SAFETY: The complete object was preflighted before relocation.
            unsafe { write_resolved_word(address, kind, value); }
        }
    }
    unsafe { apply_relr_table(object) }
}

/// Relocate one admitted initial graph before protection, TLS copying, or callbacks.
///
/// # Safety
/// Objects and graph must be the same sealed-discovery transaction. All ELF
/// table ranges were validated by parsing, destinations remain writable, and
/// the caller exclusively owns mappings and metadata until this returns.
pub(super) unsafe fn relocate_initial_graph(graph: &InitialGraphState, objects: &[Object]) -> Option<()> {
    unsafe { relocate_initial_graph_inner(graph, objects, #[cfg(feature = "x86_64-owned-dynamic-runtime")] None) }
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
pub(super) unsafe fn relocate_initial_graph_with_debugger(
    graph: &InitialGraphState, objects: &[Object],
    debugger: &super::x86_64_debugger::PreparedInitialDebugger,
) -> Option<()> {
    unsafe { relocate_initial_graph_inner(graph, objects, Some(debugger)) }
}

unsafe fn relocate_initial_graph_inner(
    graph: &InitialGraphState, objects: &[Object],
    #[cfg(feature = "x86_64-owned-dynamic-runtime")]
    debugger: Option<&super::x86_64_debugger::PreparedInitialDebugger>,
) -> Option<()> {
    #[cfg(feature = "x86_64-owned-dynamic-runtime")]
    {
        unsafe { validate_initial_private_imports(graph, objects) }?;
    }
    let initial_scope = InitialSymbolScope::from_graph(graph)?;
    let scope = initial_scope.view();
    // Every word value preflight resolves, in table order, per owner.
    let mut resolved = LoaderVec::<u64>::new();
    let mut resolved_start = LoaderVec::<usize>::new();
    for owner in 0..scope.indices.len() {
        resolved_start.push(resolved.len())?;
        unsafe { preflight_object_words(&scope, objects, owner, false, |word| resolved.push(word.value?)) }?;
    }
    resolved_start.push(resolved.len())?;
    // Libraries first, main last, matching musl. All copies form the final
    // phase so their source data includes ordinary symbol/relative fixups.
    // Word values come from preflight; a linker never points a relocation at
    // the symbol, string, or hash tables they were resolved from. The
    // debugger publication follows word relocation, so it overwrites any
    // relocation of its own slots, as musl's publication does.
    for owner in (1..scope.indices.len()).chain(core::iter::once(0)) {
        let values = &resolved[resolved_start[owner]..resolved_start[owner + 1]];
        unsafe { apply_resolved_word_relocations(&objects[owner], values) }?;
    }
    #[cfg(feature = "x86_64-owned-dynamic-runtime")]
    if let Some(debugger) = debugger { unsafe { debugger.relocate(); } }
    let main = &objects[0];
    for index in 0..main.relasz / ELF64_RELA_SIZE {
        let entry = unsafe { main.rela.add(index * ELF64_RELA_SIZE) };
        let info = unsafe { read_u64(entry.add(8)) };
        if info as u32 != R_COPY { continue; }
        let copy = unsafe { copy_relocation(&scope, objects, 0, read_u64(entry), (info >> 32) as usize, read_i64(entry.add(16))) }?;
        for index in 0..usize::try_from(copy.length).ok()? {
            unsafe { *(copy.destination as *mut u8).add(index) = *(copy.source as *const u8).add(index) };
        }
    }
    Some(())
}

/// The canonical libc identity grants this one data publication boundary.
/// Name presence alone never grants another DSO a loader-state receiver.
/// Like musl's symbol resolution, the slot is libc's hash-table definition of
/// `_dl_debug_addr`; the loader does not scan every dynsym record for a
/// second definition.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
pub(super) unsafe fn debugger_pointer_slot(object: &Object) -> Option<*mut usize> {
    if object.canonical_libc_identity.is_none() { return None; }
    let index = unsafe { exported_index(object, b"_dl_debug_addr") }??;
    let symbol = unsafe { direct_symbol(object, index) }?;
    let value = unsafe { read_u64(symbol.add(8)) };
    let size = unsafe { read_u64(symbol.add(16)) };
    let section = unsafe { read_u16(symbol.add(6)) };
    if unsafe { *symbol.add(4) } != 0x11
        || unsafe { *symbol.add(5) } != 0 || section == 0 || section >= 0xff00
        || size != 8 || (!object.versym.is_null()
            && unsafe { read_u16(object.versym.add(index.checked_mul(2)?)) } > 1)
    { return None; }
    unsafe { write_target(object, value, 8, true) }?;
    Some(runtime_address(object.base, value)? as *mut usize)
}


/// Validate both private names in the main's one relocation-table walk. The
/// owned note and one exact handoff remain independent proofs of CRT ownership;
/// a conventional-startup import is admitted only from the canonical libc.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
unsafe fn validate_main_private_imports(objects: &[Object], canonical: Option<usize>) -> Option<usize> {
    let main = objects.first()?;
    let mut handoffs = 0usize;
    let mut startup_imports = 0usize;
    let terminated = main.strsz != 0 && unsafe { main.strtab.add(main.strsz - 1).read() } == 0;
    for (table, bytes) in [(main.rela, main.relasz), (main.jmprel, main.pltrelsz)] {
        if bytes == 0 { continue; }
        if table.is_null() || bytes % ELF64_RELA_SIZE != 0 { return None; }
        for offset in 0..bytes / ELF64_RELA_SIZE {
            let entry = unsafe { table.add(offset * ELF64_RELA_SIZE) };
            let info = unsafe { read_u64(entry.add(8)) };
            // R_NONE consumes neither destination nor dynsym. In particular,
            // its high info word is not a symbol index and must not be passed
            // to the owned-CRT selector's direct-record validator.
            if info as u32 == R_NONE { continue; }
            let index = (info >> 32) as usize;
            if index == 0 { continue; }
            let symbol = unsafe { direct_symbol(main, index) }?;
            if !unsafe { could_be_private_startup_import(main, symbol, terminated) }? { continue; }
            if unsafe { checked_symbol_name_equals(main, symbol,
                b"__crabc_x86_64_owned_crt_handoff", terminated) }? {
                handoffs = handoffs.checked_add(1)?;
                if info as u32 != R_X86_64_GLOB_DAT || unsafe { read_i64(entry.add(16)) } != 0
                    || unsafe { *symbol.add(4) >> 4 } != 2
                    || unsafe { *symbol.add(4) & 15 } != 1
                    || unsafe { *symbol.add(5) & 3 } != 0
                    || unsafe { read_u16(symbol.add(6)) } != 0
                {
                    return None;
                }
                continue;
            }
            if canonical.is_some() && unsafe { checked_symbol_name_equals(main, symbol,
                b"__crabc_x86_64_loader_conventional_startup_v1", terminated) }? {
                if canonical != Some(0)
                    || !unsafe { conventional_startup_import_is_exact(entry, info, symbol) }
                { return None; }
                startup_imports = startup_imports.checked_add(1)?;
            }
        }
    }
    let valid_mode = match main.main_crt_mode {
        MainCrtMode::Conventional => handoffs == 0,
        MainCrtMode::Owned => handoffs == 1,
    };
    valid_mode.then_some(startup_imports)
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
unsafe fn conventional_startup_import_is_exact(entry: *const u8, info: u64, symbol: *const u8) -> bool {
    info as u32 == R_X86_64_GLOB_DAT
        && unsafe { read_i64(entry.add(16)) } == 0
        && unsafe { *symbol.add(4) >> 4 } == 2
        && unsafe { *symbol.add(4) & 15 } == 1
        && unsafe { *symbol.add(5) & 3 } == 0
        && unsafe { read_u16(symbol.add(6)) } == 0
}

/// The fixed installed libc has exactly one conventional-startup request.
/// Classification marks its opened-file identity; validating main imports in
/// the same pass as the owned handoff avoids decoding each main dynsym twice.
/// Duplicate or foreign private slots are rejected before any graph write.
#[cfg(feature = "x86_64-owned-dynamic-runtime")]
unsafe fn validate_initial_private_imports(
    graph: &InitialGraphState,
    objects: &[Object],
) -> Option<()> {
    let mut canonical = None;
    for index in 0..graph.object_count() {
        if objects.get(index)?.canonical_libc_identity.is_some() {
            if canonical.replace(index).is_some() { return None; }
        }
    }
    let mut imports = unsafe { validate_main_private_imports(objects, canonical) }?;
    // Structural unit fixtures that do not exercise installed-product
    // classification retain their independent relocation coverage. A real
    // product cannot reach this code without the selector's one mark.
    let Some(canonical) = canonical else { return Some(()); };
    for owner in 1..graph.object_count() {
        let object = objects.get(owner)?;
        let terminated = object.strsz != 0 && unsafe { object.strtab.add(object.strsz - 1).read() } == 0;
        for (table, bytes) in [(object.rela, object.relasz), (object.jmprel, object.pltrelsz)] {
            if bytes == 0 { continue; }
            if table.is_null() || bytes % ELF64_RELA_SIZE != 0 { return None; }
            for offset in 0..bytes / ELF64_RELA_SIZE {
                let entry = unsafe { table.add(offset * ELF64_RELA_SIZE) };
                let info = unsafe { read_u64(entry.add(8)) };
                let symbol_index = (info >> 32) as usize;
                if info as u32 == R_NONE || symbol_index == 0 { continue; }
                let symbol = unsafe { direct_symbol(object, symbol_index) }?;
                if !unsafe { could_be_private_startup_import(object, symbol, terminated) }? { continue; }
                if !unsafe { checked_symbol_name_equals(object, symbol,
                    b"__crabc_x86_64_loader_conventional_startup_v1", terminated) }? {
                    continue;
                }
                if owner != canonical { return None; }
                if !unsafe { conventional_startup_import_is_exact(entry, info, symbol) } { return None; }
                imports = imports.checked_add(1)?;
            }
        }
    }
    let merged_self = imports == 0
        && objects.get(canonical)?.interpreter_self
        && objects[0].main_crt_mode == MainCrtMode::Owned
        && super::x86_64_conventional_startup_v1::reserved();
    // A foreign conventional CRT has no private import; only the merged
    // interpreter self can supply the in-image conventional record. A split
    // or malformed libc that lost its import is not a conventional self.
    let foreign_conventional = imports == 0
        && objects[0].main_crt_mode == MainCrtMode::Conventional
        && objects.get(canonical)?.interpreter_self;
    (imports == 1 || merged_self || foreign_conventional).then_some(())
}

/// Relocate only this transaction's runtime-new suffix. Existing mappings
/// provide scope but are never rewritten; failure before apply leaves every
/// destination untouched. The caller rolls back only newly mapped objects.
/// # Safety
/// Snapshot records borrow loader-owned readable ELF mappings under the
/// mutation lock. `indices` contains only valid object indices and follows the
/// admitted global-plus-dependency lookup order. New mappings are writable;
/// their module IDs are monotonic, and only initial modules have IE placement.
#[cfg(not(all(target_arch = "aarch64", crabc_general_initial_tls_materialization_v1)))]
pub(super) unsafe fn relocate_runtime_objects(
    objects: &[Object], indices: &[usize], first_new: usize, static_tls_count: usize,
) -> Option<()> {
    if first_new == 0 || first_new > objects.len() || indices.iter().any(|index| *index >= objects.len()) { return None; }
    let scope = SymbolScope { indices, module_count: objects.iter().map(|object| object.tls_module_id).max().unwrap_or(0),
        static_tls_count, initial: false };
    for owner in first_new..objects.len() { unsafe { preflight_object(&scope, objects, owner) }?; }
    for owner in first_new..objects.len() {
        unsafe { apply_word_relocations(&scope, objects, owner) }?;
    }
    Some(())
}

#[cfg(all(target_arch = "aarch64", crabc_general_initial_tls_materialization_v1))]
/// # Safety
/// The returned descriptor storage must outlive every relocated object and
/// every thread that can execute its TLS descriptors.
pub(super) unsafe fn relocate_runtime_objects(
    objects: &[Object], indices: &[usize], first_new: usize, static_tls_count: usize,
) -> Option<super::x86_64_runtime_memory::LoaderBuffer<[usize; 2]>> {
    if first_new == 0 || first_new > objects.len() || indices.iter().any(|index| *index >= objects.len()) { return None; }
    let scope = SymbolScope { indices, module_count: objects.iter().map(|object| object.tls_module_id).max().unwrap_or(0),
        static_tls_count, initial: false };
    let mut capacity = 0usize;
    for owner in first_new..objects.len() {
        unsafe { preflight_object(&scope, objects, owner) }?;
        capacity = capacity.checked_add(objects[owner].relasz / ELF64_RELA_SIZE)?
            .checked_add(objects[owner].pltrelsz / ELF64_RELA_SIZE)?;
    }
    let mut records = super::x86_64_runtime_memory::LoaderBuffer::new(capacity, [0usize; 2])?;
    let mut next = 0usize;
    for owner in first_new..objects.len() {
        let object = &objects[owner];
        for (table, bytes) in [(object.rela, object.relasz), (object.jmprel, object.pltrelsz)] {
            for index in 0..bytes / ELF64_RELA_SIZE {
                let entry = unsafe { table.add(index * ELF64_RELA_SIZE) };
                let info = unsafe { read_u64(entry.add(8)) };
                let kind = info as u32;
                if kind == R_NONE || kind == R_COPY { continue; }
                let offset = unsafe { read_u64(entry) };
                let addend = unsafe { read_i64(entry.add(16)) };
                let value = unsafe { word_resolution(&scope, objects, owner, offset, kind,
                    (info >> 32) as usize, addend, false) }??;
                let address = runtime_address(object.base, offset)?;
                if kind == R_X86_64_TLSDESC {
                    if let Some(coordinates) = unsafe { dynamic_tlsdesc_coordinates(&scope, objects, owner,
                        (info >> 32) as usize, addend) }? {
                        let record = records.as_mut_slice().get_mut(next)?;
                        *record = coordinates;
                        unsafe {
                            core::ptr::write_unaligned(address as *mut u64, tlsdesc_dynamic as *const () as u64);
                            core::ptr::write_unaligned((address + 8) as *mut u64, record as *mut [usize; 2] as u64);
                        }
                        next += 1;
                        continue;
                    }
                }
                unsafe { write_resolved_word(address, kind, value); }
            }
        }
        unsafe { apply_relr_table(object) }?;
    }
    Some(records)
}

#[cfg(feature = "x86_64-owned-dynamic-runtime")]
#[path = "x86_64_deferred_relocations.rs"]
pub(super) mod deferred;
