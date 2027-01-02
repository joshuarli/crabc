# Crabc allocator

This standalone Linux `no_std` crate owns the Bun-derived bitmap allocator
[adapted from XSH](PROVENANCE.md). The owned x86-64 static and dynamic
sysroot builders select this allocator. XSH consumer integration and native
AArch64 qualification remain open. The only package dependency is the local
`crabc-core` syscall layer. The crate has no build script or native source compilation.

## Calling contract

Use a static executable with static TLS and a nonallocating
`__errno_location`. Supply AT_PAGESZ to `initialize` and check its return
before any users start. After TLS setup a premature allocation fails with
ENOMEM. Crabc's static startup rejects a process whose TLS is not ready,
then calls `initialize` before any preinit function or constructor, so
application code cannot allocate before TLS. The owned dynamic runtime also
initializes the allocator after TLS setup and before application startup.

`abi` uses the C calling convention and Rust-mangled names. Keep each
block with its provider. Zero-size requests return freeable storage on
success. C allocation and resize guarantee at least 16-byte alignment.
The existing libc's zero-alignment extension, non-multiple sizes and
posix_memalign errno behavior are preserved. A failed resize retains
the original block. The Rust `Global` adapter uses the same heap and honors
the caller's Layout.

Call `thread_exit` after the last allocating destructor on each thread.
Calling `thread_idle` synchronously sweeps that thread. No scavenger thread
runs. Normal release checks for due purges opportunistically.
The owned bitmap libc exposes this call as `void __crabc_malloc_idle(void)`
in the archive member that provides `free`. Call it after TLS setup from
the thread about to wait. Repeat after the sweep interval if it was busy.
An optional weak reference must be checked for null. A build requiring
this allocator can link it directly.

`before_fork` precedes a serialized raw fork. `after_fork_child` follows it
in the child, and `after_fork_parent` in the parent and after a failure.
No external code may run while the allocator holds its locks. In the child,
a page of a thread that no longer exists becomes an orphan when a block in it
is freed. This crate does not provide automatic registration or child recovery for arbitrary
multithreaded programs.

## VM and hardening limits

Arenas reserve address space with MAP_NORESERVE. A successful mprotect
permits access without guaranteeing physical backing. Only a successful
MADV_DONTNEED on private anonymous memory establishes zero contents.
The donor's two 4 MiB emergency pools remain. Neither guarantees success
under memory pressure. Allocation retries once after a collection.

The allocator uses out-of-line metadata and checks invalid frees. Reuse
can hide a stale pointer, and concurrent double frees can escape detection.
Misuse panics and the release profile aborts. The optional donor cfg
`bun_hardened` shuffles and wipes blocks. The nonblocking entropy fallback
mixes clock and stack addresses and gives no cryptographic guarantee.

## Native tests

For a private static libc build run `python3 -B crabc-allocator/check_static.py`
from the repository root in the pinned Linux image for the native
architecture. On arm64 seed its Cargo cache with
`CARGO_HOME="$PWD/.work/aarch64/cargo" cargo fetch --locked --target aarch64-unknown-linux-musl`.
Use `x86_64` in both places on x86-64.
The helper builder needs registry access for its isolated source build.
Only the test clients compile C. The script reuses the repository's CRT,
compiler helpers and libc archive filter, supplies no C allocator object,
and links the existing C fixtures as ET_EXEC and static PIE.
By default all link artifacts are temporary.

To reuse the exact tested inputs in Forge, run the following in the same image.

```sh
python3 -B crabc-allocator/check_static.py --output .work/aarch64/sysroot
```

Pass `.work/aarch64/sysroot` as the sysroot. Its `usr/lib` directory contains
`libc.a`, `libcrabc-builtins.a`, and the five CRT objects. This is a private
link-only tree without headers, a compiler driver or a dynamic loader.
The runner publishes it atomically after every probe succeeds. It rejects
existing paths and symlinks, including a competing destination created
during qualification. Choose a new output name for the next build.

The private libc feature `owned-bitmap-allocator` selects the static core
by itself. The libc wrappers retain application overrides, errno and output
slot behavior. Static startup publishes the page size before constructors.
Worker teardown releases its record after TSD destructors. Full prepared
fork surrounds the raw process copy with the lock hooks. Raw `_Fork`
continues to skip allocator repair. The child of a multithreaded fork does
not get back pages in which it frees nothing, a page that a vanished thread
was moving between lists, nor the up to 32 empty slices that each vanished
thread kept.
The startup probes allocate from `preinit_array`, the first application
code to run. With a 4 KiB TLS image, a constructor grows the allocation,
a worker updates it with independent TLS, and the initial thread frees
it after joining the worker. These static tests do not establish dynamic loader
or guest behavior. See [native AArch64 proof](../docs/evidence/native-allocator-aarch64-proof.md)
for the outstanding installed-product runs and known gaps.

In the repository's pinned native Linux image with its target linker,
from this directory run the following for arm64. Use a Linux VM volume,
never a macOS bind mount. The donor tests use the hosted runtime's auxv.
The separate integration executables exercise explicit initialization.

```sh
cargo test --offline --locked --release --target aarch64-unknown-linux-musl -- --test-threads=1
RUSTFLAGS=--cfg=bun_hardened cargo test --offline --locked --release --target aarch64-unknown-linux-musl -- --test-threads=1
```

## Layout

| Name  | What it is                                                                        | File       |
| ----- | --------------------------------------------------------------------------------- | ---------- |
| arena | Reserved address space, handed out in slices of 64 KiB without a lock             | `arena.rs` |
| page  | One or more slices, with a record of 64 bytes and a bitmap                        | `page.rs`  |
| slab  | A page of one slice with equal blocks of up to 16 KiB                             | `slab.rs`  |
| runs  | A page of up to 64 units, with blocks of any number of units, up to 512 KiB       | `run.rs`   |
| huge  | A page that is one block. It can grow and shrink where it is                      | `huge.rs`  |
| heap  | A set of blocks that can be freed at once. Any thread can allocate in it          | `heap.rs`  |
| shard | The pages that one thread has of one heap                                         | `shard.rs` |
| map   | From an address to its page's record. The first 4 GiB take one shift and one mask | `map.rs`   |

## Who may change a page

`Page::list` says where a page is, and so who may change its live bits.

| `List`                    | Who                                                 |
| ------------------------- | --------------------------------------------------- |
| `CURRENT`, a shard's list | `Page::thread`, with plain stores                   |
| `LOOSE`, an orphans' list | Nobody, until a thread gets it from `orphans::hold` |
| `HELD`                    | The one thread that has it in hand                  |

Every other thread frees a block by setting its bit in a second, _remote_ bitmap, and then `has_remote`. Whoever puts a page
down publishes its list and then reads `has_remote`. Both are `SeqCst`, so one of the two sees the other. If the free changes
where the page belongs, the freeing thread moves an orphan itself, and posts any other page to its thread's inbox.

After a remote free sets its bit, the page can end and its record can become another page's. Everything the free does from
there on has to be harmless to any page, and `orphans::hold` can fail for any orphan at any time.

A page that a thread fills in one go becomes an orphan, so that it can be released while that thread sleeps. The thread
takes it back if it frees in it.

In the child of a `fork`, whoever clears `Page::thread` of a page whose thread vanished holds that page. The thread may have
stopped halfway through a change of its lists, so they are never used again. While a page has a thread, its heap, class and
bitmap are set, and every block that a caller has is live. A block that the thread was allocating or freeing at that moment
can stay allocated, and so can up to 64 remotely freed blocks whose bits it was merging. A page that it had in hand without
being `Page::thread` stays `HELD`, and the child never gets it back.
