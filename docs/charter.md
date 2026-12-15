# Crabc Charter

**Own the runtime our workloads need. Cut what they don't.**

Crabc is the small Unix runtime we want to trust under XSH and Laputa on Linux and the Asterinas Linux ABI. It owns the libc boundary, not kernel policy. Musl is a real compatibility control and fallback while Crabc earns the job.

- **Cut surface, not semantics.** Let the linked imports of real consumers decide what stays. Remove ambient state and unsafe-to-share interfaces once their callers are gone; keep predictable UTF-8 and numeric behavior. Don't promise broad glibc parity or return success for unimplemented behavior.
- **Give Rust and C one runtime boundary.** Co-develop with Rustix so owned workloads use Crabc when it provides the contract. Keep direct kernel paths only where the boundary calls for them. Fix lifecycle, allocator, resolver, and unwind behavior where it belongs rather than teaching each consumer a workaround.
- **Prove the linked program.** Verify the exact CRT, symbols and provider closure, then exercise the same static artifact in real consumers on the intended kernels. Match semantics before claiming speed or promoting a replacement. A Rust facade test is useful evidence; it isn't an ABI or boot proof.

The [Fleet Creed](https://github.com/laputa-systems/stuff/blob/main/docs/charter.md) gives the shared direction; the [roadmap](roadmap.md) owns qualification.
