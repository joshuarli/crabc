# crabc

Read the [Crabc Charter](docs/charter.md) before design or priority decisions.

A small, auditable modern Unix runtime: a Rust `no_std` libc, dynamic linker,
owned CRT and compiler builtins, and an idiomatic `crabc-rs` facade. Narrow
scope must not weaken ordinary Unix semantics.

## Current direction

Read [roadmap Status](docs/roadmap.md#status) before dispatch. The owner's
2026-12-12 direction makes XSH and Asterinas the runtime scope drivers.
Forge is the shared compiler/build integration workstream: coevolve its
codegen, owned-sysroot integration and cache correctness with these consumers.
The native campaign supersedes F0–F3; preserve their evidence, not their parity
or allocator promotion obligations. The roadmap is the single active plan. Respect its N0 investment gate and bounded feasibility tranche; no full allocator adaptation, ABI change or scope deletion before the relevant evidence and go decision.
User direction governs, then the native roadmap, then retained scope and
compatibility documents only where consistent with it. See
[campaign rules](docs/lanes.md#campaign-operating-rules) for parallel integration.
This is a local, undeployed greenfield libc: crash reproduction, fault
injection, fuzzing and differential tests on repository-owned code are
defensive correctness work ([local correctness work](docs/scope.md#local-correctness-work)).

## Commands

Run focused builds and native tests in the pinned x86 images. See [check environments](docs/lanes.md#check-environments).
The test runner also runs [XSH tests](docs/lanes.md#xsh-tests) with the images' pinned XSH.

```sh
scripts/lanes/rust-check.sh cargo check -q --locked -p <non-allocator-crate>
python3 -B scripts/test_python.py --module <test.py>
python3 -B scripts/test_python.py --all
scripts/lanes/rust-check.sh python3 -B scripts/test_python.py --all
python3 compat/x86_64/validate_parity_ledger.py
python3 -B compat/x86_64/public_surface.py
./scripts/dev-x86_64.sh campaign-status
./scripts/dev-x86_64.sh qualification-candidate --work .work/x86_64/feature-complete --profile correctness
./scripts/dev-x86_64.sh --help
```

## Invariants

- Linux x86-64/AArch64 is Tier 1, Asterinas a strategic Tier 1 target and the macOS `crabc-rs` backend Tier 2 with no veto over Linux design or performance; see [platform tiers](docs/scope.md#platform-tiers).
- Modern Linux and the Asterinas userspace ABI, little-endian x86-64/AArch64 only. Audit the kernel floor against actual consumers; no speculative portability layers.
- Own the native ABI. Standards, Linux UAPI and tested consumer requirements govern retained behavior; musl, glibc and rustix are comparative test references only, never ambient runtime inputs.
- Temporarily vendor and adapt XSH's allocator as authorized by the roadmap; tune it for XSH and Asterinas userspace, not generic malloc parity. Preserve donor provenance and the current backend as a temporary baseline; require native lifecycle and workload evidence before promotion.
- Never implement cryptographic primitives locally.
- Support only `C`, `POSIX` and `C.UTF-8` locales; unsupported names fail honestly. Consume conventional system files; no NSS/PAM plugins, bundled databases or DNS beyond the selected bounded profile.
- Provide synchronous mechanisms, not frameworks, executors, provider/plugin systems or hypothetical backends. Coarse features require a real product/dependency boundary, not a proof per symbol.
- Expose OS mechanisms idiomatically in `crabc-rs`, not every C symbol; preserve its direct `crabc-core` path where appropriate.
- Document concrete caller obligations for every public unsafe API; never create references with unsupported aliasing or lifetime promises.
- Preserve retained hardening, exact upstream revisions, source mappings, licenses, raw failures and relevant behavioral coverage. Historical F0–F3 gates are not native promotion requirements; never rewrite workloads to hide a defect.
- Tests exercise behavior; validators check shared structure and actual evidence. No per-artifact validators, source-literal/prose-count tests, duplicate status files or report/receipt frameworks.
- AArch64 Linux runs only natively in its arm64 Linux VM, never emulated or on a macOS bind mount. One exception: a regression check of the `crabc-rs` tests on pull requests and `main` may run arm64 Linux binaries under the owned emulator ([how it works](docs/development.md#emulated-arm64-regression-check)). It never counts as qualification, release, parity, performance or memory-ordering evidence; all of that stays native. The macOS `crabc-rs` backend runs natively on macOS.
- Do not run `./scripts/dev-x86_64.sh image` unless a plan step says so; a rebuild must be followed by a re-pin of `compat/x86_64/core_image.py`.
- Never hand-edit generated `COMPATIBILITY.md`; old AArch64 manifests and the frozen AArch64 settlement are historical records, not gates; CRAB-8 evidence supersedes them.

## Where things are

| Topic | Owner |
| --- | --- |
| Build and installation | [docs/build-and-install.md](docs/build-and-install.md) |
| Development workflow | [docs/development.md](docs/development.md) |
| Roadmap, resume status and F0–F3 record | [docs/roadmap.md](docs/roadmap.md) |
| Native consumer/build closure and N0 evidence | [docs/evidence/native-consumer-closure.md](docs/evidence/native-consumer-closure.md), [Forge integration](docs/roadmap.md#forge-integration) |
| Scope, oracles, dependencies and safety | [docs/scope.md](docs/scope.md) |
| Selected behavior and hardening | [COMPATIBILITY-PROFILE.md](COMPATIBILITY-PROFILE.md) |
| Feature-completion exit criteria and allocator obligations | [docs/completion-requirements.md](docs/completion-requirements.md) |
| Parallel workstreams, ownership and integration | [docs/lanes.md](docs/lanes.md) |
| Runtime ownership and current wire boundary | [docs/design/architecture.md](docs/design/architecture.md), [dynamic allocator placement](docs/design/x86-dynamic-native-allocator.md) |
| AArch64 convergence; macOS backend | [CRAB-8](docs/rfc/CRAB-8-linux-aarch64-feature-completion.md), [CRAB-7](docs/rfc/CRAB-7-macos-libsystem-backend.md) |
| Rust facade | [docs/design/crabc-rs.md](docs/design/crabc-rs.md) |
| Review backlog and open child-wait decision | [work/tickets](work/tickets), [child-wait RFC](docs/rfc/CRAB-2-child-wait-ownership.md) |
| CRT, installed sysroot and target-input purity | [docs/design/crt-and-sysroot.md](docs/design/crt-and-sysroot.md) |
| Allocator design and differences | [docs/design/allocator.md](docs/design/allocator.md), [compat/allocator/known-differences.md](compat/allocator/known-differences.md) |
| Allocator provenance | [crabc-mimalloc/UPSTREAM.md](crabc-mimalloc/UPSTREAM.md) |
| Unwinder | [docs/design/unwinder.md](docs/design/unwinder.md), [unwinder/README.md](unwinder/README.md) |
| Cost contract and existing harness | [docs/design/performance.md](docs/design/performance.md), [compat/perf/README.md](compat/perf/README.md) |
| Lua source-build consumer | [docs/design/source-build.md](docs/design/source-build.md), [compat/lua/README.md](compat/lua/README.md) |
| Native harness and qualification | [compat/x86_64/README.md](compat/x86_64/README.md), [compat/x86_64/qualification-chain.md](compat/x86_64/qualification-chain.md) |
| Scoped technical arguments and Rust style | [docs/evidence/](docs/evidence/), [STYLE.md](STYLE.md) |

| Code | Location |
| --- | --- |
| Runtime and loader | `libc/`, `ldso/`, `crt/`, `builtins/` |
| Rust and allocator | `crabc-core/`, `crabc-rs/`, `crabc-mimalloc/`, `compat/allocator/` |
| Other code and evidence | `unwinder/`, `include/`, `tests/`, `compat/x86_64/` |
| Pins | `rust-toolchain.toml`, `compat/upstreams.toml`, target Dockerfiles |
