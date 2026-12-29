#![no_std]

core::arch::global_asm!(
    r#"
    .text
    .global page16k, page64k, invalid_page
page16k:
    mov x3, #16384
    b .Lset_pagesz
page64k:
    mov x3, #65536
    b .Lset_pagesz
invalid_page:
    mov x3, #8192
.Lset_pagesz:
    mov x0, sp
    ldr x1, [x0], #8
    add x0, x0, x1, lsl #3
    add x0, x0, #8
.Lenv:
    ldr x1, [x0], #8
    cbnz x1, .Lenv
.Lauxv:
    ldr x1, [x0], #16
    cbz x1, .Lfailed
    cmp x1, #6
    b.ne .Lauxv
    str x3, [x0, #-8]
    b _start

    .global __crabc_x86_static_tls_bootstrap, main, __libc_start_main
__crabc_x86_static_tls_bootstrap:
    mov x0, #0
    ret
main:
    brk #0
__libc_start_main:
    adr x2, .Lrelocated
    ldr x3, [x2]
    cmp x3, x0
    b.ne .Lfailed
    adr x4, .Lwritable
    str x3, [x4]
    cmp w1, #1
    b.eq .Ldone
    str xzr, [x2]
.Ldone:
    mov x8, #93
    mov x0, #0
    svc #0
.Lfailed:
    brk #0

    .section .data.rel.ro,"aw"
    .balign 65536
.Lrelocated:
    .quad main
    .space 16384
    .data
.Lwritable:
    .quad 0
"#
);
