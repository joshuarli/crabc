# Development setup

This page takes a fresh Linux x86-64 host to a passing check run. Everything
except the host packages below runs in the pinned core image, which the setup
builds reproducibly from `docker/image/sources.lock.json`.

## Bootstrap

On Ubuntu 24.04 x86-64, from a clone:

```sh
scripts/setup-dev
```

The script is idempotent. It installs the host packages, checks the Docker
daemon, builds the pinned core image when it is missing, and fetches the locked
Cargo closure, oracle sources and qualification inputs. It fails with a message
on any other distribution or architecture.

The container engine must be running and reachable by your user. The native
launchers check the loaded OCI manifest digest against
`compat/x86_64/core_image.py`. With ctrs, `docker image inspect` reports this
digest in `Descriptor.Digest`.

The current toolchain is `nightly-2026-11-09`. The pinned x86 image is
`sha256:12ed386d21a2b6ce43c3209b1b4863307ec33b65768f77f4e4476b9dfb2fd243`;
the native ARM64 manifest is
`sha256:13da84ddfab62d53ce974ea4e19909525d3940b795c4654141c937bb2706508b`.
Its config digest is
`sha256:0d725910db3abbd742e8fd7fd842797061c1980ac7638a6c3ebced8f085cf0dd`.
On native Linux ARM64, load the public image before running the launchers:

```sh
CRABC_AARCH64_CORE_IMAGE=$(./scripts/dev-x86_64.sh ci-image) || exit 1
export CRABC_AARCH64_CORE_IMAGE
```

This pulls `oci.17166969.xyz/crabc/core-aarch64` by manifest digest and checks
the repository digest, Docker ID and Linux ARM64 platform. Classic Docker
reports the config ID and containerd can report the manifest ID. Keep the
verified digest reference for both stores.

The image is a fresh, non-reproducible native build of
`docker/Dockerfile.aarch64` in sentry’s `crabc` devbox on 2026-12-15, labeled
`org.opencontainers.image.revision=219b21cd28d43643b880941435ff01703c34abac`.
The same devbox retains
`/work/crabc-images/sha256-13da84ddfab62d53ce974ea4e19909525d3940b795c4654141c937bb2706508b.tar`
and the older `sha256-f5297b84…tar`. The previous `sha256:5b5a51f0…` pin
and earlier `sha256:7b7cd03d…` build are lost.
The authoritative image IDs are in `compat/x86_64/core_image.py`.

The 2026-11-21 cold-capsule setup and two-build reproduction are historical:
they used x86 image `sha256:c689abaa…`, `nightly-2026-09-15` and source
`b82313a51`. They do not establish reproducibility or setup timings for the
current pair. That cold setup downloaded about 805 MB; on a shared 2026
threadripper host the capsule took 7m50s for `scripts/setup-dev` and 14m35s
through the checks below.

## Host packages

| Package | Consumer |
| --- | --- |
| `docker.io` (Docker 29 or newer) | every build and test runs in the pinned image; `scripts/dev-x86_64.sh image` builds it |
| `python3` (3.12 or newer) | the dispatcher (`scripts/dev-x86_64.sh`), `scripts/test_python.py`, host-side harness modules |
| `git` | the source seal, worktree preparation and pinned oracle checkouts |
| `curl` | fetching the pinned XSH runtime and Buildlib modules of `bootstrap/buildlib-tasks` |
| `ca-certificates` | HTTPS fetches of the locked inputs |

Every compiler, linker, Rust toolchain and musl tree comes from the image. On
another distribution, install the same packages and run the remaining steps of
`scripts/setup-dev` by hand.

## Checks

```sh
scripts/lanes/rust-check.sh
python3 compat/x86_64/validate_parity_ledger.py
./scripts/dev-x86_64.sh owned-exit-gate
./scripts/dev-x86_64.sh owned-allocator-startup-errno
```

[AGENTS.md](../AGENTS.md#commands) lists the focused commands, and
[docs/lanes.md](lanes.md#check-environments) says which Python modules run on
the host and which in the image. The full qualification candidate
(`./scripts/dev-x86_64.sh qualification-candidate`) takes hours and is the
integration milestone, not a setup check.

## Rust profiles

Use `release` for optimized checks and `dist` for distribution artifacts. To
build the hosted facade together with std from the pinned Rust source:

```sh
scripts/lanes/rust-check.sh sh -ec '
  RUSTFLAGS="-C link-dead-code=no" cargo build --locked -p crabc-rs \
    --profile dist -Z build-std=std -Z build-std-features= \
    --target "$(rustc --print host-tuple)"
'
```

The sealed C sysroot builds its helper objects from the pinned Rust source.
Its static libc keeps separate archive members so applications can override
individual C symbols.

## AArch64

AArch64 runs only natively in arm64 Linux, never emulated or on a macOS bind
mount. On an Apple Silicon Mac, use the ctrs `crabc` devbox
([host setup](rfc/CRAB-8-linux-aarch64-feature-completion.md#host-setup-ctrs-devbox))
and keep the clone on its ext4 `/work` volume. Put the work directory (`.work/aarch64`) on an ext4
volume with at least about 40M inodes (for example a loop-mounted image made
with `mkfs.ext4 -i 8192`); btrfs reports zero free inodes, which the harness
rejects. The AArch64 core image is still built from `docker/Dockerfile.aarch64`
and is not reproducible: `./scripts/dev-x86_64.sh image` in the VM builds it,
and the result must match the `AARCH64_CORE_IMAGE_ID` pin in
`compat/x86_64/core_image.py` or be re-pinned. The native musl source oracle is
fetched as described in
[CRAB-8](rfc/CRAB-8-linux-aarch64-feature-completion.md).

### Emulated arm64 regression check

The `arm64-emulated` workflow is the one exception to native runs. It cross-builds
the `crabc-rs` tests as static arm64 binaries on x86-64 and runs them under
[arm64emu-user](https://github.com/laputa-systems/arm64emu-user), at the commit
pinned in `scripts/arm64-emulated/run.xsh`. It is a regression check only: it never
counts as qualification, release, parity, performance or memory-ordering
evidence. `scripts/arm64-emulated/expected.tsv` lists the results that are not
passes, each with its reason. The same command runs the check locally on x86-64;
on arm64 Linux it runs the same binaries natively in the same container image:

```sh
sh bootstrap/buildlib-tasks scripts/arm64-emulated/run.xsh --only=x86_64_chroot
```

When it fails:

1. An `unsupported` line or exit 70 is a gap in the emulator. Report it in
   arm64emu-user.
2. For any other difference, run the printed command on native arm64 Linux.
3. If the test fails there too, it is a crabc bug. If it passes there, it is an
   emulator defect: report it in arm64emu-user with the binary and both commits.

Do not add an emulator defect to `expected.tsv`.

## Optional

| Tool | Use | How to get it |
| --- | --- | --- |
| `stuff` CLI with publishing credentials and Tailscale | publishing image inputs after regenerating the lock | [docs/lanes.md](lanes.md#reproducible-core-image) |
| `gh` authenticated to joshuarli/crabc | uploading image inputs to the release mirror | `gh auth login` |
