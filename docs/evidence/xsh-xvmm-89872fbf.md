# XVMM host runtime on native x86-64 Linux, 2026-12-28

The [clock and descriptor witness](../../compat/rustix/xsh-provider-witness.xsh)
passed on Threadripper (Linux `7.3.9-0-stable`) with the XVMM build of
[XSH 89872fbf](https://github.com/laputa-systems/xsh/commit/89872fbf299b92950aa777394afd23b65504abce).
It checked advancing clocks, readable polling, a shared file offset across
a child process, binary data containing a NUL, child exit 7 and final EOF.
The witness printed `clock and descriptor handoff ok` and exited 0.

XSH pinned Crabc `d783a6435c41f0878d7556039c93f2fdb12867ba`.
The witness was byte-identical at that pin and at the Crabc checkout
`31ea7b81350ac40bdbd284832f2d7377720699bf`. The runtime changed between
them, including fork allocation and thread lookup. This result applies
only to the pinned runtime.

| Input or output | SHA-256 |
| --- | --- |
| XSH's pinned x86-64 Crabc archive | `2e611be906e0bf2ad5ba00bbcbd7ed9b4cfbbb381ad96c374dcdb9af2a6bd888` |
| Extracted `sysroot/usr/lib/libc.a`, compared byte for byte with the archive member | `f30ce1d43b1eece286dd96f7d8b52ac15221a92fd868a10fb334ddf4be7d2bae` |
| `xsh` | `4afa4b82d2d361e5c440e7b6b81c0cfc46879eba6ce560079a96707005bb4662` |
| XSH's mold link trace | `ab3353a1720abf13a304a44bcd7273d022617afbc0235cd3b75344cd5cf1b9bd` |

The executable beside the trace matched the tested binary byte for byte.
All 1,719 `libc.a` member lines came from `/opt/crabc/sysroot/usr/lib`.
The trace also showed Crabc's `rcrt1.o`, `crti.o`, `crtn.o`, builtins and
unwinder. The five `musl-*.o` entries belonged to XSH's own Rust archive.
This build used XSH's distribution linker and LLVM. It did not produce
the sealed Crabc Cargo link receipt.

## Reproduction

In the XSH checkout at the revision above, build the distribution with
its locked inputs. Keep the executable path for the second step.

```sh
env CARGO_BUILD_JOBS=6 XSH_SOURCE_REVISION=89872fbf299b92950aa777394afd23b65504abce XSH_CODEGEN=llvm cargo dev dist --docker always
export XSH="$PWD/target/x86_64-unknown-linux-musl/dist/xsh"
trace=$(rg --files --no-ignore "${XSH%/*}/build/xsh" -g xsh.crabc-link-trace)
cmp "$XSH" "${trace%.crabc-link-trace}"
sha256sum "$trace"
rg '/opt/crabc/|libc\.a\(' "$trace"
```

In this Crabc checkout, run the native witness on those bytes.

```sh
mkdir -p .work/tmp
export TMPDIR="$PWD/.work/tmp"
sha256sum "$XSH"
readelf -hldW "$XSH"
timeout 10s "$XSH" -- compat/rustix/xsh-provider-witness.xsh
```

The ELF was an x86-64 static PIE with GNU RELRO and an EH frame header,
no interpreter and no needed shared objects.

This witness does not exercise KVM or boot a guest. [Promotion](../roadmap.md#joint-guest-qualification)
still requires the sealed Forge provider pair, matched native x86-64 and
AArch64 runs and replay of identical guest bytes on Linux and Asterinas.

## Process-scoped KVM wakeups

The same witness passed on Threadripper with
[XSH 36f449da](https://github.com/laputa-systems/xsh/commit/36f449daa25588025879bb5f668b62ad1d86fc28)
and the same pinned Crabc archive. The tested XSH matched the executable
beside its link trace. Each distribution executable linked 1,719 members
from the pinned libc. The XSH trace contained no other libc archive.

| Artifact | SHA-256 |
| --- | --- |
| XSH | `62e7d9c74d9fcb696af19acd791809eb8f06e095b85989c06226db550fd23dd0` |
| XSH link trace | `8173443d31d26f160b6f5e264ee36c01d597cb25d8fa7a8e3e72ba371079e4c9` |
| XSHT | `54ccb565a9b510fa6af06cb2cebc0171b22e055abb5a2eb2d217178ae1ccd452` |

Build at this revision with `cargo dev dist --docker always` and eight Cargo
jobs. This local qualification build omitted `XSH_SOURCE_REVISION`. Identify
the tested bytes by digest. Repeat the link checks and the Crabc witness
above. In the XSH checkout, run the separate native tests with KVM available.

```sh
export XSH_TEST_XSH_BIN="$XSH"
timeout 90s strace -f -e trace=tkill,tgkill -o "$TMPDIR/kick.trace" \
  "${XSH%/*}/xsht" test --jobs 1 tests/xsh/stdlib/linux_kvm.xsh tests/xsh/stdlib/linux_device_ioctl.xsh
```

All 18 tests passed with no skips. The trace recorded four successful
`tgkill` calls with `SIGRT_31` and no `tkill`. This lets the monitor restrict
wakeups to its own Linux thread group. The sealed provider and guest
requirements above remain open.
