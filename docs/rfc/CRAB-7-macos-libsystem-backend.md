# CRAB-7: macOS/AArch64 libSystem backend for `crabc-rs`

Status: done 2026-11-28. The owner admitted it on 2026-11-27 in parallel with
Linux/AArch64 feature completion
([CRAB-8](CRAB-8-linux-aarch64-feature-completion.md)) and delegated the open
questions, which take every recommendation below. D1, D2 and D3 are done
([D1 record](#d1-record), [D2 record](#d2-record), [D3 record](#d3-record));
the [final module classification](#final-module-classification) closes the
RFC. The backend's current boundary and module status live in the
[`crabc-rs` design](../design/crabc-rs.md#darwin-backend).

## Decisions

1. Admit now, in parallel with CRAB-8 and the allocator restart, before F3.
2. Hand-written libSystem declarations in `crabc-rs/src/darwin/sys.rs` with
   SDK size and alignment assertions; no `libc` crate.
3. Option (a): set `FD_CLOEXEC` immediately after creation and name the fork
   race in each affected type's docs.
4. `users` and `resolver` are absent on Darwin through D3.
5. macOS 26.6 or newer, Apple Silicon only (owner decision 2026-12-09;
   supersedes macOS 27, which superseded the proposed macOS 13).
6. Ported modules are source-compatible across both targets, enforced by
   building the facade's examples for both.
7. D3 ports `timezone` and `LocalCalendar`: every TZif file macOS ships
   parses with the existing explicit-rule parser.
8. D3 ports `shm` over `shm_open` and `shm_unlink`, with Darwin's 31-byte
   name limit.
9. SysV `ipc` stays absent: the facade's `ipc` module is POSIX message
   queues, which macOS lacks, and the facade has no SysV interface to port.

## Summary

[Scope](../scope.md) and the
[compatibility profile](../../COMPATIBILITY-PROFILE.md) reserve a future
"macOS/AArch64 libSystem backend for `crabc-rs`" and give it no further
definition. This RFC proposes that definition. On `aarch64-apple-darwin`,
`crabc-rs` would offer a selected subset of its existing safe API, implemented
over Apple's libSystem through a `darwin` backend chosen at compile time. crabc's
libc, dynamic linker, CRT, builtins, allocator and `crabc-core` are not built for
macOS, and nothing in this RFC changes the Linux product.

The recommendation is a Rust-facade backend only, scoped by module, with its
own oracle and a native macOS test host. The owner needs to decide whether to
admit it at all and, if so, settle the open questions below.

## Motivation

`crabc-rs` exposes OS mechanisms through typed descriptors, paths, flags,
errors and ownership. Programs written against it currently build only for
Linux, because `crabc-rs/src/lib.rs` rejects every other target with
`compile_error!`. Running the same program on a developer's Mac requires
rewriting the calls against `std`, `rustix` or raw `libc`. A backend for the
portable part of the facade would let these programs build and run on macOS
without a portability framework.

## Constraints

- **libSystem is the only stable kernel boundary on macOS.** Apple does not
  support raw `svc` system calls, and syscall numbers and conventions change
  between releases. Go moved to libSystem for this reason. The Linux design of
  direct syscalls through `crabc-core` cannot carry over. Every Darwin
  operation must call a libSystem function.
- **Errors arrive through thread-local `errno`.** libSystem reports failures
  through `__error()`. The [facade boundary rule](../design/crabc-rs.md#boundary)
  forbids round-tripping through TLS `errno`. That rule has to become
  Linux-specific: the Darwin backend reads `errno` immediately after each
  failing call and converts it to a typed error in the same function.
- **Constants differ.** Errno numbers, open flags, `stat` layout, socket
  options, signal numbers and `termios` fields all have different values or
  layouts on Darwin. A facade type that stores a Linux value directly, such as
  a `bitflags` type with Linux bit values, needs per-target constants.
- **Atomic close-on-exec is partial.** Darwin has `O_CLOEXEC` and
  `F_DUPFD_CLOEXEC`, but macOS 26 has no `pipe2`, `dup3`, `SOCK_CLOEXEC` or
  `accept4`. A wrapper that sets close-on-exec with `fcntl`
  after creation can race with a concurrent `fork` or `exec`. The facade must
  not hide this gap behind a fallback (see open question 3).
- **Project rules still apply.** [STYLE.md §37](../../STYLE.md) requires
  `#[cfg(target_os = "macos")] mod darwin;` instead of a runtime backend enum
  or table, and §38 keeps platform machinery out of common code. The
  invariants forbid speculative portability layers, a provider/plugin system
  and emulation. Each Darwin item must therefore be a concrete implementation
  of an existing facade API, not a new abstraction for both targets.

## Design

### Boundary

```text
Rust application
       │
   crabc-rs  (common types and API)
       │                         │
 linux backend              darwin backend
 crabc-core → kernel        libSystem (extern "C") → XNU
```

`crabc-core` stays Linux-only. Under `target_os = "macos"`, `crabc-rs` drops
its `crabc-core` dependency and compiles one `darwin` module per facade module
it supports. A facade module either:

- **ports**: the same public type and method signatures, backed by libSystem,
  with any behavioral differences listed in that module's docs; or
- **is absent**: it is not compiled on Darwin, so using it is a compile-time
  error, never a runtime `ENOSYS`.

Shared public types (`Fd`, path types, the error type, flag types) stay in
common code only where their representation really is target-neutral. A type
that holds Linux values gets a per-target constant module, not a translation
table.

### Proposed module classification

This is the proposal as admitted. The
[final module classification](#final-module-classification) records the
outcome.

| Class | Modules | Darwin notes |
| --- | --- | --- |
| Port, core | `fd`, `io`, `fs` (openat-family, `fstatat`, directories, links, permissions, times), `pipe`, `path`, `buffer`, `collections`, `numeric`, `param` subset | No `statx` (use `fstatat`); macOS 26 has no `pipe2` or `dup3`, so `pipe_with` and `dup3` set close-on-exec with `fcntl` after creation |
| Port, process and time | `process` (`posix_spawn`, wait, identity, limits), `signal`, `time` (`clock_gettime`, sleeps), `rand` (`getentropy`) | No `pidfd`, `clone` or `prctl`; `posix_spawn` with `POSIX_SPAWN_CLOEXEC_DEFAULT` covers spawning; the CRAB-2 `Child` ownership contract carries over unchanged |
| Port, networking | `net` (sockets, addresses, messages), `netdb` file snapshots | No `SOCK_CLOEXEC`/`accept4`/`mmsg`; `netdb` snapshots still parse caller bytes or `/etc` files, but `/etc/hosts` is not the authoritative macOS name service |
| Port, terminals | `termios`, `pty` (`posix_openpt`) | Different `termios` layout and control-character indices |
| Port, memory | `mm` subset (`mmap`, `mprotect`, `madvise`, `msync`, `mlock`) | No `mremap` or `memfd` |
| Decide | `users`, `resolver`, `timezone`, `shm`, SysV `ipc` | Accounts come from Open Directory, not `/etc/passwd`; DNS policy belongs to mDNSResponder; see open question 4 |
| Absent | `event` (epoll), `eventfd`, `inotify`, `mount`, `ioctl` Linux requests, POSIX message queues, `fallocate`, `readahead`, `sync_file_range`, `copy_file_range`, `splice`/`tee`, sched affinity | Linux-only mechanisms; macOS has no POSIX message queues. A future kqueue module would be a separate proposal, not an epoll translation |
| Absent | `dl`, `runtime_thread`, `cfile` (features `runtime-loader`, `runtime-thread`, `runtime-stdio`) | These bind crabc's private `RuntimeV1` table in crabc's libc, which does not exist on macOS |

The proposal put the exact per-group classification in a Darwin status column
of `compat/crabc-rs/coverage.toml`. That ledger is a frozen D25 input whose
digest its readers check, so the Darwin status lives in the
[`crabc-rs` design](../design/crabc-rs.md#darwin-backend) instead. No module
counts as ported until a native behavior test passes on macOS.

### Declarations

The recommendation is to declare libSystem functions, types and constants by
hand in `crabc-rs/src/darwin/sys.rs`, limited to what the ported modules call.
Each struct gets a compile-time size and alignment assertion against the
macOS SDK. The alternative is the `libc` crate: it is mature and already in the
build graph for `rust-std` vendoring, but it adds a large declaration surface
the facade does not need. See open question 2.

### Oracle and testing

- **Oracle:** pinned `rustix` (which supports Apple targets) and Rust `std`
  remain test oracles only, as on Linux. Behavior is checked on a real Mac.
  musl is not the oracle for this backend.
- **Host:** tests run natively on Apple Silicon, using the owner's Mac or a
  dedicated macOS runner. The project rule against emulation applies. Nothing
  runs under Rosetta, a VM or a cross-compiled Linux harness.
- **Tests:** the existing per-module behavior tests in `crabc-rs/tests/` run on
  Darwin wherever their module ports. A Linux-only assertion moves behind
  `cfg(target_os = "linux")` and gets a Darwin counterpart only where the
  behavior genuinely differs.
- The Linux qualification chain, ledgers and receipts are unchanged. The
  Darwin backend never contributes to `capability.accounting` for Linux.

### Phases

1. **D0, scope amendment (docs only):** change the target guard in `AGENTS.md`,
   `docs/scope.md`, the compatibility profile and `crabc-rs/src/lib.rs`'s
   `compile_error!` text. Record the minimum macOS version and the answers to
   the open questions.
2. **D1, compile gate (done):** `cargo check -p crabc-rs --target aarch64-apple-darwin`
   builds with the core port modules and drops `crabc-core` on Darwin.
   Behavior tests for `fd`, `io`, `fs` and `pipe` pass on a Mac.
3. **D2, process, time and networking (done):** `process`, `signal`, `time`,
   `rand` and `net`, with ownership and close-on-exec semantics documented
   per type.
4. **D3, terminals, memory and decided modules (done):** `termios`, `pty`,
   `mm`, `fs::canonicalize`, `timezone` and `LocalCalendar`, and `shm`.

Each phase is independent of the Linux campaign and changes no Linux product
source. That keeps the Linux product source digest stable, provided the shared
types do not change. If D1 restructures shared types, that is a Linux product
change and needs its own Linux qualification.

### D1 record

D1 ports `buffer`, `collections`, `ffi`, `fd`, `io`, `numeric`, `path`, `pipe`
and a subset of `fs`; every other module is absent on Darwin. `fs`'s module
documentation lists each absent item with its reason. Two findings change the
assumptions above:

- macOS 27 provides `pipe2` and `dup3`. With `O_CLOEXEC` and
  `F_DUPFD_CLOEXEC`, every descriptor the D1 modules create gets
  close-on-exec atomically, so decision 3's workaround first applies to the
  D2 socket constructors. Superseded 2026-12-09: with the macOS 26.6 floor,
  `pipe_with` and `dup3` also use decision 3(a), and `O_CLOFORK` (also
  macOS 27, silently ignored by macOS 26) is removed from the Darwin flag
  types.
- `compat/crabc-rs/coverage.toml` gets no Darwin column, because its readers
  reject any change to its pinned digest.

D1 changes the text of shared `crabc-rs` sources (compile-time gates and
aliases, documentation), not the Linux public API or behavior. Rustdoc JSON
lists the same public items with the same signatures before and after:
13,310 for both Linux targets with default features and 11,436 for
`aarch64-unknown-linux-musl` without them. Evidence that digests those source
files is regenerated at the next Linux qualification run. The gate passed
with these commands:

```sh
cargo check -p crabc-rs --target aarch64-apple-darwin
cargo check -p crabc-rs --target aarch64-apple-darwin --no-default-features
cargo test -p crabc-rs --target aarch64-apple-darwin
.work/bin/vm -- scripts/lanes/rust-check.sh cargo check -q --locked -p crabc-rs --target aarch64-unknown-linux-musl
.work/bin/vm -- scripts/lanes/rust-check.sh cargo test -q --locked -p crabc-rs --target aarch64-unknown-linux-musl
```

### D2 record

D2 ports subsets of `process`, `signal`, `time`, `rand` and `net`, the
`netdb` byte parsers, and the `fs` ownership family that waited for
`process::Uid` and `Gid`. Each module's documentation lists its Darwin
differences and absent items. The findings that shape the port:

- The macOS 27 SDK has no `SOCK_CLOEXEC`, `SOCK_NONBLOCK` or `accept4`, so
  the socket constructors set `FD_CLOEXEC` and `O_NONBLOCK` with `fcntl`
  after creation and name the fork race (decision 3(a)). XNU copies a
  listener's `O_NONBLOCK` to accepted sockets; the facade clears it unless
  `NONBLOCK` is requested, keeping Linux's contract.
- `PreparedExec::spawn` uses `posix_spawn` with
  `POSIX_SPAWN_CLOEXEC_DEFAULT`, so a child receives only its open standard
  descriptors and `Dup2` targets. `posix_spawn` reports setup and exec
  failures directly; XNU tears down the transient child of a failed spawn
  without it becoming reapable. The CRAB-2 `Child` ownership contract is
  unchanged.
- XNU rejects `SO_ACCEPTCONN` in `getsockopt`, normalizes an overflowing
  `futimens` nanosecond count, caps interval timers at 100,000,000 seconds,
  and rejects a `sigaltstack` disable request smaller than `MINSIGSTKSZ`.
  The last would make a queried disabled stack impossible to restore, so the
  wrapper passes `MINSIGSTKSZ` for disable requests, whose size POSIX
  ignores.
- macOS's stock `/etc/services` lists `ddp` and `divert` entries that the
  strict `netdb` grammar rejects, and macOS resolves names through Open
  Directory and mDNSResponder, so the `from_system` loaders are absent.

D2 changes shared `crabc-rs` sources only by compile-time gates, `os`
aliases for seams both backends provide, and documentation. The rustdoc JSON
public-API comparison against `70802121a` drops docs, spans, numeric IDs and
`#[cfg]` traces and finds 0 differing items in each of 16,235, 13,570,
16,265 and 13,578 items for `aarch64-unknown-linux-musl` and
`x86_64-unknown-linux-musl` with and without default features. Linux
`cargo check` warnings are identical to the base. The gate passed with these
commands:

```sh
cargo check -q -p crabc-rs --target aarch64-apple-darwin
cargo check -q -p crabc-rs --target aarch64-apple-darwin --no-default-features
cargo check -q -p crabc-rs --target aarch64-apple-darwin --no-default-features --features alloc
cargo test -p crabc-rs --target aarch64-apple-darwin
cargo check -p crabc-rs --target x86_64-unknown-linux-musl
scripts/lanes/vm-run.sh scripts/lanes/rust-check.sh cargo test -q --locked -p crabc-rs --target aarch64-unknown-linux-musl --no-fail-fast
```

### D3 record

D3 ports `termios`, `pty`, the `mm` subset, `shm` and `timezone`, adds
`fs::canonicalize` and `canonicalize_into` and `time::LocalCalendar`, and
settles the delegated decisions 7 to 9. Each module's documentation lists its
Darwin differences and absent items. The findings that shape the port:

- **Terminals.** Darwin's `struct termios` has 64-bit flag words, twenty
  special codes and numeric speed words, so `Termios`, `SpecialCodes`,
  `SpecialCodeIndex`, `QueueSelector` and `Action` have Darwin definitions;
  `OptionalActions` and `Winsize` share Linux's values and layout. The port
  calls libSystem's `tcgetattr` family and `ttyname_r` rather than raw
  `TIOC*` requests. `make_raw` applies the Linux transformation with Darwin
  bits, not libSystem's broader `cfmakeraw`. Darwin reports the output rate
  for a zero input rate, rejects terminal requests on a master until its
  slave has been opened once, answers terminal requests on `/dev/null` with
  `ENODEV`, and admits an unprivileged reopen of an exclusive slave.
- **Pseudoterminals.** `posix_openpt` accepts `O_CLOEXEC` on macOS 26.
  Darwin has no `TIOCGPTPEER`, so `PtyPair::open` opens the slave by its
  `ptsname_r` name while it holds the master. XNU's `TIOCSCTTY` has no steal
  form; taking another session's terminal fails with `EPERM`, whatever
  `steal` says.
- **Memory.** Apple Silicon pages are 16 KiB. XNU's `MADV_DONTNEED` keeps
  page contents, so `Advice::LinuxDontNeed` is absent; `mlockall` and
  `munlockall` always return `ENOSYS`, so they are absent rather than ported
  to a runtime failure. `mincore` rounds an unaligned range to its page span,
  so the Darwin output check counts that span with the process page size.
  `msync` rejects a zero length, libSystem's `posix_madvise` validates the
  range and reports failure through `errno`, a writable and executable
  mapping fails with `EACCES`, and a protection fault raises `SIGBUS`.
- **Canonicalization.** The algorithm is shared, with Darwin's bounds from
  the SDK: `PATH_MAX` 1024 (`sys/syslimits.h`) and `MAXSYMLINKS` 32
  (`sys/param.h`). Darwin has no `O_PATH`, so a component is classified with
  a no-follow `fstatat` and only an entered directory is opened, with
  `O_SEARCH`. Results keep the caller's spelling on a case-insensitive
  volume, as the Linux contract preserves bytes, rather than taking the
  stored names libSystem `realpath` reports. Darwin's `getcwd` reports a
  working directory beyond `PATH_MAX` as `ERANGE`; the port reports it as
  `ENAMETOOLONG`, as Linux does.
- **Time zones (decision 7).** The module makes no OS call. All 599 TZif
  files under `/var/db/timezone/zoneinfo` (tzdata 2026f, version 2 with a
  trailing POSIX rule) parse, and the offsets of `/etc/localtime` and a
  sample of zones agree with `/bin/date`.
- **Shared memory (decision 8).** `shm_open` names are opaque strings, so
  `/x` and `x` differ; the port keeps Linux's name validation and passes
  `/<name>`. `PSHMNAMLEN` (`sys/posix_shm.h`) is 31 bytes counting the slash.
  XNU sets `FD_CLOEXEC` on every descriptor, as POSIX requires, and rejects
  an explicit `O_CLOEXEC`, which the port removes; it accepts only the access
  mode, `O_CREAT` and `O_EXCL`. The object is sized once with `ftruncate`,
  is used through `mmap`, and fails `read` and `write` with `ENXIO`.
- **SysV IPC (decision 9).** There is no SysV interface in the facade, so
  porting one would add an interface rather than port it; `ipc` stays absent
  with POSIX message queues.

D3 changes shared `crabc-rs` sources by compile-time gates, `os` aliases,
per-target mechanisms under the shared `canonicalize` algorithm and `shm`
name validation, and documentation. The rustdoc JSON public-API comparison
against `53da80782` drops docs, spans, numeric IDs, link tables and `#[cfg]`
traces, merges inherent impl blocks, and finds 0 differing items in each of
13,619, 11,635, 13,616 and 11,611 items for `aarch64-unknown-linux-musl` and
`x86_64-unknown-linux-musl` with and without default features. Linux
`cargo check` diagnostics are identical to the base, apart from the
one-line shift in the three examples whose Linux-only gate was removed. The
gate passed with these commands:

```sh
cargo check -q -p crabc-rs --target aarch64-apple-darwin
cargo check -q -p crabc-rs --target aarch64-apple-darwin --no-default-features
cargo check -q -p crabc-rs --target aarch64-apple-darwin --no-default-features --features alloc
cargo test -p crabc-rs --target aarch64-apple-darwin --no-fail-fast
cargo check -p crabc-rs --target x86_64-unknown-linux-musl --all-targets
scripts/lanes/vm-run.sh scripts/lanes/rust-check.sh cargo test -q --locked -p crabc-rs --target aarch64-unknown-linux-musl --no-fail-fast
```

### Final module classification

| Module | Darwin | Reason or scope |
| --- | --- | --- |
| `buffer`, `collections`, `ffi`, `numeric`, `path` | Ported | Target-neutral |
| `fd`, `io`, `pipe` | Ported | D1 |
| `fs` | Ported subset | D1, D2 ownership, D3 canonicalization; no `statx`, `openat2`, `memfd`, `O_TMPFILE`, xattrs, `statfs`, `fallocate`, `sendfile` or `RawDir` |
| `process`, `signal`, `time`, `rand`, `net`, `netdb` | Ported subset | D2; D3 adds `LocalCalendar` to `time` |
| `termios`, `pty`, `shm`, `timezone` | Ported | D3 |
| `mm` | Ported subset | D3; no `LinuxDontNeed`, `mremap`, `mlock2`, `mlockall` or `remap_file_pages` |
| `ipc` | Absent | POSIX message queues; macOS has none, and the facade has no SysV IPC |
| `users`, `resolver` | Absent | Decision 4 |
| `event` | Absent | `eventfd` and epoll; kqueue would be a separate proposal |
| `ioctl`, `mount`, `system`, `thread`, `sync`, `param` | Absent | Linux mechanisms |
| `fenv`, `pattern`, `text` | Absent | Implemented in `crabc-core`, which macOS does not build |
| `memory`, `stdio` | Absent | Outside this classification; no Darwin behavior tests |
| `cfile`, `dl`, `runtime_thread` | Absent | Bind crabc's private `RuntimeV1` table |

## Open questions

[Decisions](#decisions) 1 to 6 answer these questions as they were put to
the owner.

1. **Admit it now, later or never?** The current direction defers this until
   F2 is accepted. F3 (performance) is also pending. The question is whether
   D0 comes before, after or in parallel with F3.
2. **Hand-written declarations or the `libc` crate?** The recommendation is
   hand-written declarations with SDK layout assertions, because the surface is
   narrow and auditable.
3. **Non-atomic close-on-exec.** For sockets, pipes and `dup`, should Darwin:
   (a) set `FD_CLOEXEC` immediately afterwards and document the fork race;
   (b) hold a process-wide fork lock, which the facade cannot enforce for
   foreign threads; or (c) remove those constructors on Darwin? The
   recommendation is (a), with the race named in each type's docs, because
   std makes the same trade-off on macOS.
4. **System databases.** Should `users` and `resolver` on Darwin call the
   libSystem lookups (`getpwnam_r`, `getaddrinfo`)? Those go through Open
   Directory and mDNSResponder, which conflicts with the Linux rule of
   conventional files only and no NSS/plugins. The alternative is leaving them
   absent. The recommendation is absent for D1–D3; revisit with a concrete
   consumer.
5. **Minimum macOS version.** The proposal is macOS 13 or newer on Apple
   Silicon only. Intel Macs are out of scope.
6. **Source compatibility.** Does a program that uses only ported modules
   promise to build unchanged on both targets? The recommendation is yes for
   ported modules, enforced by building the facade's examples for both
   targets.

## Non-goals

- crabc libc, ldso, CRT, builtins or the C mimalloc backend on macOS.
- Raw Darwin syscalls or Mach traps that libSystem does not expose.
- A kqueue/epoll abstraction, an async runtime or a portable event loop.
- Intel macOS, iOS or any other Apple target.
- Any change to the Linux qualification chain or its evidence.
