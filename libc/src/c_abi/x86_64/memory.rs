//! Linux/x86-64 selected static C bulk-memory leaf.
//!
//! Provenance is fixed to musl 1.2.6 (`9fa28ece75d8a2191de7c5bb53bed224c5947417`),
//! under musl's MIT license recorded in its `COPYRIGHT` file. The exact source
//! mapping is deliberately narrow:
//!
//! - `src/string/x86_64/memcpy.s` maps to `memcpy` and hidden
//!   `__memcpy_fwd` below.
//! - `src/string/x86_64/memmove.s` maps to `memmove` below.
//! - `src/string/x86_64/memset.s` maps to `memset` below.
//! - `src/string/memcmp.c` maps to the fixed unsigned-byte `memcmp` loop
//!   below, and `src/string/bcmp.c` maps to its direct `bcmp` forwarding
//!   alias.
//!
//! `memset` and the hidden `__memcpy_fwd` keep musl's exact algorithms; the
//! pinned AT&T assembly is expressed through Rust `global_asm!`'s native
//! Intel syntax. `memcpy`, `memmove` and `memcmp` keep musl's contracts and
//! results but use shorter x86-64-baseline (SSE2, no CPU dispatch) forms:
//!
//! - `memcpy` copies short ranges with overlapping register loads and stores,
//!   uses up to four overlapping 16-byte blocks through 64 bytes, copies
//!   through 4096 bytes in 64-byte SSE2 blocks, and uses aligned forward
//!   string moves for larger ranges.
//! - `memmove` performs every copy of at most 64 bytes with all loads before
//!   any store, reaches `memcpy` for disjoint large ranges, takes
//!   musl's forward `__memcpy_fwd` for forward overlap, and copies backwards
//!   with 16-byte SSE2 blocks while leaving the direction flag untouched.
//! - `memcmp` scans equal large ranges 64 bytes at a time with SSE2, uses
//!   16-byte blocks to locate a difference, and uses overlapping 8-byte
//!   words below 16 bytes. It returns musl's first-differing-unsigned-byte
//!   difference.
//!
//! Every access stays inside the requested ranges; the source-only memory
//! probe checks that at guard pages for every length through 4160 bytes,
//! selected larger lengths, and each alignment and overlap class. The selected x86 static archive exposes this exact small
//! bulk-memory surface only after its freestanding artifact fixture proves
//! it. It is not a general C runtime.

#[cfg(target_arch = "aarch64")]
use core::ffi::c_void;

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"), target_endian = "little")))]
compile_error!("the x86 C memory leaf requires little-endian Linux/x86-64");

// Preserve musl's contracts, including `memcpy`'s non-overlap contract and a
// clear direction flag on return. The routines use only x86-64 baseline
// string, GPR and SSE2 instructions; there is no CPU feature dispatch or
// alternate allocator/runtime dependency.

// Each routine has its own static archive member, as musl's objects do, so an
// application may define any one of them and link against the rest.
// `memmove` reaches memcpy's hidden `__memcpy_fwd` and `bcmp` tail-calls
// `memcmp`, exactly as musl's objects do.

// Musl's `src/string/x86_64/memcpy.s` object: `memcpy` plus musl's exact
// hidden forward copy `__memcpy_fwd`, which `memmove` reaches.
static_archive_member! { memcpy_source {
    #[cfg(target_arch = "aarch64")]
    core::arch::global_asm!(include_str!("memcpy_aarch64.S"));
    #[cfg(target_arch = "x86_64")]
    core::arch::global_asm!(
        r#"
    .text

    .global memcpy
    .global __memcpy_fwd
    .hidden __memcpy_fwd
    .type memcpy,@function
memcpy:
    mov rax, rdi
    lea rcx, [rdx - 33]
    cmp rcx, 31
    jbe .Lcrabc_x86_memcpy_medium
    cmp rdx, 32
    ja .Lcrabc_x86_memcpy_large
    cmp rdx, 16
    jb .Lcrabc_x86_memcpy_below16
    /* 16..32 bytes: two overlapping 16-byte blocks, loads before stores. */
    movdqu xmm0, xmmword ptr [rsi]
    movdqu xmm1, xmmword ptr [rsi + rdx - 16]
    movdqu xmmword ptr [rdi], xmm0
    movdqu xmmword ptr [rdi + rdx - 16], xmm1
    ret
.Lcrabc_x86_memcpy_below16:
    test edx, edx
    jz .Lcrabc_x86_memcpy_done
    cmp edx, 8
    jb .Lcrabc_x86_memcpy_below8
    mov rcx, qword ptr [rsi]
    mov r8, qword ptr [rsi + rdx - 8]
    mov qword ptr [rdi], rcx
    mov qword ptr [rdi + rdx - 8], r8
    ret
.Lcrabc_x86_memcpy_below8:
    cmp edx, 4
    jb .Lcrabc_x86_memcpy_below4
    mov ecx, dword ptr [rsi]
    mov r8d, dword ptr [rsi + rdx - 4]
    mov dword ptr [rdi], ecx
    mov dword ptr [rdi + rdx - 4], r8d
    ret
.Lcrabc_x86_memcpy_below4:
    /* 1..3 bytes: first, middle (n / 2) and last byte. */
    mov r9, rdx
    shr r9, 1
    movzx ecx, byte ptr [rsi]
    movzx r8d, byte ptr [rsi + rdx - 1]
    movzx r10d, byte ptr [rsi + r9]
    mov byte ptr [rdi], cl
    mov byte ptr [rdi + rdx - 1], r8b
    mov byte ptr [rdi + r9], r10b
.Lcrabc_x86_memcpy_done:
    ret
.Lcrabc_x86_memcpy_large:
    cmp rdx, 4096
    ja .Lcrabc_x86_memcpy_string
    /* 65..4096 bytes: whole 64-byte blocks, then the last 64 bytes. */
    lea rcx, [rdx - 64]
    xor r8d, r8d
.Lcrabc_x86_memcpy_block64:
    movups xmm0, [rsi + r8]
    movups xmm1, [rsi + r8 + 16]
    movups xmm2, [rsi + r8 + 32]
    movups xmm3, [rsi + r8 + 48]
    movups [rdi + r8], xmm0
    movups [rdi + r8 + 16], xmm1
    movups [rdi + r8 + 32], xmm2
    movups [rdi + r8 + 48], xmm3
    add r8, 64
    cmp r8, rcx
    jb .Lcrabc_x86_memcpy_block64
    movups xmm0, [rsi + rcx]
    movups xmm1, [rsi + rcx + 16]
    movups xmm2, [rsi + rcx + 32]
    movups xmm3, [rsi + rcx + 48]
    movups [rdi + rcx], xmm0
    movups [rdi + rcx + 16], xmm1
    movups [rdi + rcx + 32], xmm2
    movups [rdi + rcx + 48], xmm3
    ret
.Lcrabc_x86_memcpy_string:
    test dil, 7
    jz .Lcrabc_x86_memcpy_aligned
    mov r8, qword ptr [rsi]
    mov r9, qword ptr [rsi + rdx - 8]
    lea r10, [rdi + rdx - 8]
    mov rcx, rdi
    neg rcx
    and ecx, 7
    mov qword ptr [rdi], r8
    add rdi, rcx
    add rsi, rcx
    sub rdx, rcx
    mov rcx, rdx
    shr rcx, 3
    rep movsq
    mov qword ptr [r10], r9
    ret
.Lcrabc_x86_memcpy_aligned:
    mov rcx, rdx
    rep movsb
    ret
.Lcrabc_x86_memcpy_medium:
    movups xmm0, [rsi]
    movups xmm1, [rsi + 16]
    movups xmm2, [rsi + rdx - 32]
    movups xmm3, [rsi + rdx - 16]
    movups [rdi], xmm0
    movups [rdi + 16], xmm1
    movups [rdi + rdx - 32], xmm2
    movups [rdi + rdx - 16], xmm3
    ret
    .size memcpy, .-memcpy

    .type __memcpy_fwd,@function
__memcpy_fwd:
    mov rax, rdi
    cmp rdx, 8
    jb .Lcrabc_x86_memcpy_fwd_words
    test edi, 7
    jz .Lcrabc_x86_memcpy_fwd_words
.Lcrabc_x86_memcpy_fwd_align:
    movsb
    dec rdx
    test edi, 7
    jnz .Lcrabc_x86_memcpy_fwd_align
.Lcrabc_x86_memcpy_fwd_words:
    mov rcx, rdx
    shr rcx, 3
    rep movsq
    and edx, 7
    jz .Lcrabc_x86_memcpy_fwd_done
.Lcrabc_x86_memcpy_fwd_tail:
    movsb
    dec edx
    jnz .Lcrabc_x86_memcpy_fwd_tail
.Lcrabc_x86_memcpy_fwd_done:
    ret
    .size __memcpy_fwd, .-__memcpy_fwd
"#,
    );
}}

// Musl's `src/string/memcmp.c` object: the same first-different-unsigned-byte
// result, compared 16 bytes (SSE2) or 8 bytes at a time.
static_archive_member! { memcmp_source {
    /// # Safety
    /// Both pointers must be readable for length bytes.
    #[cfg(target_arch = "aarch64")]
    #[no_mangle]
    pub unsafe extern "C" fn memcmp(left: *const c_void, right: *const c_void, length: usize) -> i32 {
        let (left, right) = (left.cast::<u8>(), right.cast::<u8>());
        for index in 0..length {
            // SAFETY: the C memcmp contract gives readable ranges of length bytes.
            let (a, b) = unsafe { (left.add(index).read_volatile(), right.add(index).read_volatile()) };
            if a != b { return i32::from(a) - i32::from(b); }
        }
        0
    }
    #[cfg(target_arch = "x86_64")]
    core::arch::global_asm!(
        r#"
    .text

    .global memcmp
    .type memcmp,@function
memcmp:
    xor eax, eax
    test rdx, rdx
    jz .Lcrabc_x86_memcmp_done
    cmp rdx, 16
    jb .Lcrabc_x86_memcmp_below16
    xor ecx, ecx
    cmp rdx, 64
    jb .Lcrabc_x86_memcmp_blocks_start
    lea r9, [rdx - 64]
.Lcrabc_x86_memcmp_fast64:
    cmp rcx, r9
    ja .Lcrabc_x86_memcmp_blocks_start
    /* Combine four equality vectors for the common equal-range case. On a
       mismatch the 16-byte path below finds the first differing byte. */
    movdqu xmm0, xmmword ptr [rdi + rcx]
    movdqu xmm1, xmmword ptr [rdi + rcx + 16]
    movdqu xmm2, xmmword ptr [rdi + rcx + 32]
    movdqu xmm3, xmmword ptr [rdi + rcx + 48]
    movdqu xmm4, xmmword ptr [rsi + rcx]
    movdqu xmm5, xmmword ptr [rsi + rcx + 16]
    movdqu xmm6, xmmword ptr [rsi + rcx + 32]
    movdqu xmm7, xmmword ptr [rsi + rcx + 48]
    pcmpeqb xmm0, xmm4
    pcmpeqb xmm1, xmm5
    pcmpeqb xmm2, xmm6
    pcmpeqb xmm3, xmm7
    pand xmm0, xmm1
    pand xmm2, xmm3
    pand xmm0, xmm2
    pmovmskb eax, xmm0
    cmp eax, 0xffff
    jne .Lcrabc_x86_memcmp_blocks_start
    add rcx, 64
    jmp .Lcrabc_x86_memcmp_fast64
.Lcrabc_x86_memcmp_blocks_start:
    lea r8, [rdx - 16]
.Lcrabc_x86_memcmp_blocks:
    cmp rcx, r8
    jae .Lcrabc_x86_memcmp_last_block
    movdqu xmm0, xmmword ptr [rdi + rcx]
    movdqu xmm1, xmmword ptr [rsi + rcx]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    xor eax, 0xffff
    jnz .Lcrabc_x86_memcmp_byte
    add rcx, 16
    jmp .Lcrabc_x86_memcmp_blocks
.Lcrabc_x86_memcmp_last_block:
    /* The final, possibly overlapping, block ends exactly at n; its lowest
       differing byte is the first difference overall. */
    mov rcx, r8
    movdqu xmm0, xmmword ptr [rdi + rcx]
    movdqu xmm1, xmmword ptr [rsi + rcx]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    xor eax, 0xffff
    jnz .Lcrabc_x86_memcmp_byte
    ret
.Lcrabc_x86_memcmp_below16:
    cmp edx, 8
    jb .Lcrabc_x86_memcmp_bytes
    xor ecx, ecx
    mov rax, qword ptr [rdi]
    xor rax, qword ptr [rsi]
    jnz .Lcrabc_x86_memcmp_word
    lea rcx, [rdx - 8]
    mov rax, qword ptr [rdi + rcx]
    xor rax, qword ptr [rsi + rcx]
    jnz .Lcrabc_x86_memcmp_word
    xor eax, eax
    ret
.Lcrabc_x86_memcmp_word:
    bsf rax, rax
    shr eax, 3
.Lcrabc_x86_memcmp_byte:
    /* eax is a nonzero difference mask (bit per byte) or, from the word
       path, already the byte index. */
    cmp rdx, 16
    jb .Lcrabc_x86_memcmp_indexed
    bsf eax, eax
.Lcrabc_x86_memcmp_indexed:
    add rcx, rax
    movzx eax, byte ptr [rdi + rcx]
    movzx edx, byte ptr [rsi + rcx]
    sub eax, edx
    ret
.Lcrabc_x86_memcmp_bytes:
.Lcrabc_x86_memcmp_loop:
    movzx eax, byte ptr [rdi]
    movzx ecx, byte ptr [rsi]
    sub eax, ecx
    jne .Lcrabc_x86_memcmp_done
    inc rdi
    inc rsi
    dec rdx
    jne .Lcrabc_x86_memcmp_loop
.Lcrabc_x86_memcmp_done:
    ret
    .size memcmp, .-memcmp
"#,
    );
}}

// Musl's `src/string/bcmp.c` object.
static_archive_member! { bcmp_source {
    #[cfg(target_arch = "aarch64")]
    core::arch::global_asm!(include_str!("bcmp_aarch64.S"));
    #[cfg(target_arch = "x86_64")]
    core::arch::global_asm!(
        r#"
    .text

    .global bcmp
    .type bcmp,@function
bcmp:
    jmp memcmp
    .size bcmp, .-bcmp
"#,
    );
}}

// Musl's `src/string/x86_64/memset.s` object.
static_archive_member! { memset_source {
    #[cfg(target_arch = "aarch64")]
    core::arch::global_asm!(include_str!("memset_aarch64.S"));
    #[cfg(target_arch = "x86_64")]
    core::arch::global_asm!(
        r#"
    .text

    .global memset
    .type memset,@function
memset:
    movzx rax, sil
    mov r8, 0x0101010101010101
    imul rax, r8

    cmp rdx, 126
    ja .Lcrabc_x86_memset_long

    test edx, edx
    jz .Lcrabc_x86_memset_done

    mov byte ptr [rdi], sil
    mov byte ptr [rdi + rdx - 1], sil
    cmp edx, 2
    jbe .Lcrabc_x86_memset_done

    mov word ptr [rdi + 1], ax
    mov word ptr [rdi + rdx - 3], ax
    cmp edx, 6
    jbe .Lcrabc_x86_memset_done

    mov dword ptr [rdi + 3], eax
    mov dword ptr [rdi + rdx - 7], eax
    cmp edx, 14
    jbe .Lcrabc_x86_memset_done

    mov qword ptr [rdi + 7], rax
    mov qword ptr [rdi + rdx - 15], rax
    cmp edx, 30
    jbe .Lcrabc_x86_memset_done

    mov qword ptr [rdi + 15], rax
    mov qword ptr [rdi + 23], rax
    mov qword ptr [rdi + rdx - 31], rax
    mov qword ptr [rdi + rdx - 23], rax
    cmp edx, 62
    jbe .Lcrabc_x86_memset_done

    mov qword ptr [rdi + 31], rax
    mov qword ptr [rdi + 39], rax
    mov qword ptr [rdi + 47], rax
    mov qword ptr [rdi + 55], rax
    mov qword ptr [rdi + rdx - 63], rax
    mov qword ptr [rdi + rdx - 55], rax
    mov qword ptr [rdi + rdx - 47], rax
    mov qword ptr [rdi + rdx - 39], rax

.Lcrabc_x86_memset_done:
    mov rax, rdi
    ret

.Lcrabc_x86_memset_long:
    test edi, 15
    mov r8, rdi
    mov qword ptr [rdi + rdx - 8], rax
    mov rcx, rdx
    jnz .Lcrabc_x86_memset_unaligned

.Lcrabc_x86_memset_words:
    shr rcx, 3
    rep stosq
    mov rax, r8
    ret

.Lcrabc_x86_memset_unaligned:
    xor edx, edx
    sub edx, edi
    and edx, 15
    mov qword ptr [rdi], rax
    mov qword ptr [rdi + 8], rax
    sub rcx, rdx
    add rdi, rdx
    jmp .Lcrabc_x86_memset_words
    .size memset, .-memset
"#,
    );
}}

// Musl's `src/string/x86_64/memmove.s` object.
static_archive_member! { memmove_source {
    /// # Safety
    /// The source and destination must be readable and writable for length bytes, respectively.
    #[cfg(target_arch = "aarch64")]
    #[no_mangle]
    pub unsafe extern "C" fn memmove(destination: *mut c_void, source: *const c_void, length: usize) -> *mut c_void {
        let (destination, source) = (destination.cast::<u8>(), source.cast::<u8>());
        if (destination as usize) <= (source as usize) {
            for index in 0..length {
                // SAFETY: memmove permits overlap and guarantees both ranges have length bytes.
                unsafe { destination.add(index).write_volatile(source.add(index).read_volatile()); }
            }
        } else {
            for index in (0..length).rev() {
                // SAFETY: backward copying preserves overlapping source bytes and both ranges are valid.
                unsafe { destination.add(index).write_volatile(source.add(index).read_volatile()); }
            }
        }
        destination.cast()
    }
    #[cfg(target_arch = "x86_64")]
    core::arch::global_asm!(
        r#"
    .text

    .global memmove
    .type memmove,@function
memmove:
    mov rax, rdi
    cmp rdx, 64
    ja .Lcrabc_x86_memmove_large
    /* At most 64 bytes: every load precedes every store, so either overlap
       direction is exact. */
    cmp rdx, 16
    jb .Lcrabc_x86_memmove_below16
    movdqu xmm0, xmmword ptr [rsi]
    movdqu xmm1, xmmword ptr [rsi + rdx - 16]
    cmp rdx, 32
    jbe .Lcrabc_x86_memmove_store2
    movdqu xmm2, xmmword ptr [rsi + 16]
    movdqu xmm3, xmmword ptr [rsi + rdx - 32]
    movdqu xmmword ptr [rdi + 16], xmm2
    movdqu xmmword ptr [rdi + rdx - 32], xmm3
.Lcrabc_x86_memmove_store2:
    movdqu xmmword ptr [rdi], xmm0
    movdqu xmmword ptr [rdi + rdx - 16], xmm1
    ret
.Lcrabc_x86_memmove_below16:
    cmp edx, 8
    jb .Lcrabc_x86_memmove_below8
    mov rcx, qword ptr [rsi]
    mov r8, qword ptr [rsi + rdx - 8]
    mov qword ptr [rdi], rcx
    mov qword ptr [rdi + rdx - 8], r8
    ret
.Lcrabc_x86_memmove_below8:
    cmp edx, 4
    jb .Lcrabc_x86_memmove_below4
    mov ecx, dword ptr [rsi]
    mov r8d, dword ptr [rsi + rdx - 4]
    mov dword ptr [rdi], ecx
    mov dword ptr [rdi + rdx - 4], r8d
    ret
.Lcrabc_x86_memmove_below4:
    test edx, edx
    jz .Lcrabc_x86_memmove_done
    mov r9, rdx
    shr r9, 1
    movzx ecx, byte ptr [rsi]
    movzx r8d, byte ptr [rsi + rdx - 1]
    movzx r10d, byte ptr [rsi + r9]
    mov byte ptr [rdi], cl
    mov byte ptr [rdi + rdx - 1], r8b
    mov byte ptr [rdi + r9], r10b
.Lcrabc_x86_memmove_done:
    ret
.Lcrabc_x86_memmove_large:
    /* The memcpy path requires disjoint ranges. A destination below an
       overlapping source must instead advance from low addresses. */
    cmp rdi, rsi
    je .Lcrabc_x86_memmove_done
    jb .Lcrabc_x86_memmove_destination_below
    mov rcx, rdi
    sub rcx, rsi
    cmp rcx, rdx
    jae memcpy
    jmp .Lcrabc_x86_memmove_backward
.Lcrabc_x86_memmove_destination_below:
    mov rcx, rsi
    sub rcx, rdi
    cmp rcx, rdx
    jae memcpy
    jmp __memcpy_fwd
.Lcrabc_x86_memmove_backward:
    /* Destination above an overlapping source: copy 16-byte blocks from the
       top down. Each block's source lies below every byte already stored,
       so it is still original; the preloaded head and tail are stored last. */
    movdqu xmm5, xmmword ptr [rsi]
    movdqu xmm4, xmmword ptr [rsi + rdx - 16]
    lea r11, [rdi + rdx - 16]
    lea r9, [rdi + rdx]
    lea rsi, [rsi + rdx]
    mov rcx, r9
    and ecx, 15
    sub r9, rcx
    sub rsi, rcx
    lea r10, [rdi + 80]
.Lcrabc_x86_memmove_back64:
    cmp r9, r10
    jb .Lcrabc_x86_memmove_back16_start
    movdqu xmm0, xmmword ptr [rsi - 16]
    movdqu xmm1, xmmword ptr [rsi - 32]
    movdqu xmm2, xmmword ptr [rsi - 48]
    movdqu xmm3, xmmword ptr [rsi - 64]
    movdqa xmmword ptr [r9 - 16], xmm0
    movdqa xmmword ptr [r9 - 32], xmm1
    movdqa xmmword ptr [r9 - 48], xmm2
    movdqa xmmword ptr [r9 - 64], xmm3
    sub rsi, 64
    sub r9, 64
    jmp .Lcrabc_x86_memmove_back64
.Lcrabc_x86_memmove_back16_start:
    lea r10, [rdi + 32]
.Lcrabc_x86_memmove_back16:
    cmp r9, r10
    jb .Lcrabc_x86_memmove_back_finish
    movdqu xmm0, xmmword ptr [rsi - 16]
    movdqa xmmword ptr [r9 - 16], xmm0
    sub rsi, 16
    sub r9, 16
    jmp .Lcrabc_x86_memmove_back16
.Lcrabc_x86_memmove_back_finish:
    /* dst + 16 <= r9 < dst + 32: one unaligned block below r9, then the
       head and tail. */
    movdqu xmm0, xmmword ptr [rsi - 16]
    movdqu xmmword ptr [r9 - 16], xmm0
    movdqu xmmword ptr [r11], xmm4
    movdqu xmmword ptr [rdi], xmm5
    ret
    .size memmove, .-memmove
"#,
    );
}}
