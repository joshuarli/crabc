# crabc

A small Rust `no_std` Unix runtime: a libc, a dynamic linker, owned
application CRT and compiler helpers, and `crabc-rs`, an idiomatic Rust facade
over the same OS mechanisms.

The goal is an unusually fast, small, auditable native runtime for
[XSH](https://github.com/laputa-systems/xsh) and
[Asterinas](https://github.com/laputa-systems/asterinas) userspace on modern Linux
and its compatible kernel ABI. The native ABI and consumer closure drive scope,
not blanket musl parity. The pinned musl snapshot remains a historical and
comparative reference; no ambient system libc is a production fallback.

## Current work

The [native roadmap](docs/roadmap.md#status) governs current work: narrow the consumer closure, adapt XSH's allocator and qualify the resulting runtime on Linux and Asterinas. Existing products and support below describe the pre-transition implementation, not a qualified native successor.

## Support

| Target | Status |
| --- | --- |
| Linux/AArch64, little-endian, kernel 5.10+ | Supported; converging onto the native runtime on branches |
| Linux/x86-64, little-endian, kernel 5.10+ | In development, not yet supported |

Nothing else is a target: no other architectures, no 32-bit or big-endian,
no non-Linux libc.

## What you get

- `libc.so` and `libc.a` implementing the musl-compatible C ABI for the
  selected profile, plus the dynamic loader, CRT objects and compiler helpers
  that make up an owned sysroot.
- `crabc-rs`: a `no_std`-at-core Rust crate with typed, ownership-aware access
  to the same mechanisms, independent of the C ABI. Its `std` and `alloc`
  features add standard-library integration.
- `crabc-memory`: libc's `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp` for a
  static x86-64 program that still links musl. `use crabc_memory as _;` replaces musl's.

## Runtime hardening

A separately built hardened profile (PIE, non-executable stacks, W^X, RELRO,
eager binding, explicit library search) is a completion requirement, not a
shipped feature. The [compatibility profile](COMPATIBILITY-PROFILE.md#runtime-hardening-profiles)
defines it.

## Compatibility

- [COMPATIBILITY-PROFILE.md](COMPATIBILITY-PROFILE.md) states the intentional
  limits: locales (`C`, `POSIX`, `C.UTF-8`), encodings, system databases, DNS,
  cryptography, and what is deliberately unsupported.
- [COMPATIBILITY.md](COMPATIBILITY.md) is the generated, measured ABI and
  behavior status. It is evidence, not an unconditional completeness claim.
- Experimental sysroot snapshots are commit-pinned and make no cross-version
  ABI, API, header or layout guarantee.

## Contributing

Set up a development host with [docs/development.md](docs/development.md)
(`scripts/setup-dev`). Developer documentation starts at [AGENTS.md](AGENTS.md).
[Build and install the owned products](docs/build-and-install.md).

## License

MIT OR Apache-2.0
