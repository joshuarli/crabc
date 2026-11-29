/* Test-only AArch64 entry for static_c_abi_differential_memfd_probe.c.
 *
 * The selected archive, not this shim, owns Static Initial TLS v1 setup. This
 * passes the Linux entry stack to its hidden bootstrap and exits directly.
 * It is not a CRT, dynamic-TLS, or application-startup implementation.
 */
	.text
	.globl _start
	.type _start,%function
_start:
	mov x29, #0
	mov x0, sp
	bl __crabc_x86_static_tls_bootstrap
	cbnz w0, .Ltls_failure
	bl crabc_x86_64_static_c_abi_differential_probe
	mov x8, #93
	svc #0

.Ltls_failure:
	mov x0, #127
	mov x8, #93
	svc #0
	.size _start, .-_start
	.section .note.GNU-stack,"",%progbits
