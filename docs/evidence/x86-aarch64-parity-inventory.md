# x86-64 capability accounting

`validate_parity_ledger.capability_states` derives each capability of
`compat/crabc-rs/coverage.toml` from the x86 family that owns it in
`compat/x86_64/parity.toml`. The campaign report and the capability-completion
gate read these states. They are not a feature checklist and do not count
symbols as parity.

- `implemented-foundation` means only that its family is an x86 native
  foundation, not that the whole public contract is complete.
- `selected-private` means a `verified_slice` of that family cites the
  capability while the family has not reached its own foundation state.
- `missing` means the family still owes the capability. It is not an
  unsupported-platform claim.

The ledger validates the selected-record boundary: every `verified_slice`
names non-duplicate capabilities owned by that same family, verified record
IDs are unique, and every capability has exactly one owning family.

The frozen AArch64 settlement (`aarch64_frozen_baseline.json`, its transition
chain and the derived `aarch64_parity_inventory.json`) was retired as a gate on
2026-12-14; its history stays in Git.

## Public-surface contract

`compat/x86_64/public-surface.toml` is the one active contract for the
public surface of the owned product. It lists:

- `headers`: every public header the product installs. The Linux UAPI tree
  under `crabc-linux-uapi/` is installed separately and is not listed.
- `callables`: every external callable those headers declare that the
  product's `libc.a` defines.
- `[[exclusion]]`: each interface the owner removed, with an `id`, a
  `reason`, and the `headers`, `callables`, `macro_callables`,
  `declarations` (a `kind` and `name`) and `private_exports` it removes.

`compat/x86_64/public_surface.py` checks the contract. Without arguments it
reads `include/`. The owned static product build
(`scripts/build_x86_64_owned_sysroot.py`) runs it on the staged product
before publishing it, reading `usr/include` and the `llvm-nm` symbols of
`usr/lib/libc.a`. The check fails when:

- a retained header is missing, or an installed header is in neither list;
- a retained callable is no longer declared, or `libc.a` does not define it
  as a function (`T`, `W` or `i`);
- an excluded header is still installed, an excluded name is still declared,
  or an excluded callable or private export is still defined.

A removal therefore lands with its exclusion, and an exclusion cannot outlive
the interface it removes. A new header or callable is added to the lists in
the change that adds it.

The checks that compare against pinned musl 1.2.6 read the same exclusions.
The candidate and installed-header-tree closures and the public-header surface
runner subtract the excluded headers from the 183-path musl inventory. The
declaration ABI and record-layout matrices list an excluded declaration under
the row's `scope_cut` rather than counting it as a difference, and fail when
the candidate still declares it. The rustix coverage harness rejects a
capability of `compat/crabc-rs/coverage.toml` that owns an excluded symbol.

On 2026-12-14 this contract replaced `header_callable_disposition.toml` and
its scope-cut groups, the callable and declaration/macro visibility matrices,
the header-layout foundation manifest and its aggregate, the provider-linkage
audits, and the musl-baseline count pins of `validate_parity_ledger.py` and
the coverage harness. Their history stays in Git.
