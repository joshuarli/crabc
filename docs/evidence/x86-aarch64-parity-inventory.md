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

## Scope cuts

The owner directed on 2026-12-13 that N3 move from musl-parity accounting to
consumer-driven acceptance.

The scope-cut record is the `missing_reference_declaration_group` array in
`compat/x86_64/header_callable_disposition.toml`. Each group names the
pinned-musl callables (`members`) and whole public headers (`headers`) the
owner removed, the reason, and the owning parity family. The pinned-musl
public-header inventory (`public_headers.txt`, 183 paths) and the finite
baselines in `validate_parity_ledger.py` stay unchanged as the musl
reference. The callable visibility, declaration ABI, record-layout and
declaration/macro matrices keep one row per pinned or project-only header
and profile. A recorded cut header's rows become `scope-cut` rows that
carry only the reference evidence. A recorded cut callable leaves its
retained rows in a separate `scope_cut` list. The validator derives each
expected summary from the baseline: the cut rows and callables move out of
`matched` into the scope-cut counts, and every other count stays fixed. A
callable or header that leaves the tree without a group still shows up as a
reference-only difference or a missing pinned header and fails. A group whose
callables are still declared fails too. A group may also list `declarations`:
the `enum`, `macro`, `record`, `typedef` and `variable` declarations it
removes from a header the project keeps, each as a `kind` and `name`. The ABI
matrix lists a cut declaration under the row's `scope_cut` and the record-layout
matrix lists a cut record layout the same way; neither counts it as a
difference, and both fail when the candidate still declares it or when no pinned
header declares it. A declaration removed without a record is a reference-only
difference and fails. A callable-only group needs no `declarations`, and a
group that removes only declarations needs no `members`.
