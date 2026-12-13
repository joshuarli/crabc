# x86-64/AArch64 parity inventory

`compat/x86_64/aarch64_parity_inventory.json` is a checked snapshot generated
from the AArch64 semantic-capability ledger, its pinned musl ABI/header oracle,
and x86's promotion ledger plus header/export ratchets. It is deliberately not
a feature checklist and does not count symbols as parity.

The inventory classifies each AArch64 capability according to its owning x86
promotion family:

- `implemented-foundation` means only that its family is an x86 native
  foundation, not that the whole public contract is complete.
- `selected-private` means an explicitly recorded private x86 vertical owns
  that capability inside a family that has not reached its own foundation state.
- `missing` means the family still owes the capability to the promotion
  program. It is not an unsupported-platform claim.
- `unsupported_contracts` lists only x86 ledger surfaces explicitly excluded
  from the promotion program; it is not inferred from absent symbols.

The derivation validates its own selected-record boundary before it reports a
state: every `verified_slice` must name non-duplicate capabilities owned by
that same family, no capability may be selected by two slices, verified record
IDs are unique across slices and artifacts, and an artifact cannot carry a
capability claim. Every selected slice or artifact must also carry nonempty
native evidence whose records are all `verified` and have a command and scope.
Its command must be the canonical two-word invocation of a checked-in x86 or
CRT dispatcher, and its final dispatch arm must invoke a `run_*` verifier.
That excludes build-only commands such as `image`, stale subcommands, and
arbitrary shell text. A selected artifact cannot repeat the same canonical
command: repetition is not independent native corroboration. These checks keep
a malformed ledger from turning an unrelated or unproven capability into
`selected-private` when the inventory runs on its own; they do not make that
state a completion or promotion decision.

The report also checks the pinned public header paths against the AArch64
musl header oracle and records the selected x86 static-export ratchet only as
boundary evidence. Neither measure establishes C ABI or runtime parity. The
project's public header tree must equal that oracle minus the headers named by
recorded scope cuts (see below), plus the project-only headers.

`compat/x86_64/aarch64_frozen_baseline.json` is the immutable settlement
record. It binds the full frozen source commit, capability and family counts,
and SHA-256 digests of the AArch64 capability ledger, ABI manifest, and public
header oracle. Run `python3 compat/x86_64/aarch64_parity_inventory.py`; normal
validation first rejects drift from that record, then rejects drift from the
checked x86-derived inventory. It intentionally has no `--write` or snapshot
refresh path: rebaselining requires explicit user direction and a separately
recorded old-to-new baseline transition.

## Scope cuts and settlement transitions

The owner directed on 2026-12-13 that N3 move from musl-parity accounting to
consumer-driven acceptance. Two records carry that change.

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

The frozen settlement keeps its original commit, counts and digests. Each
change to `compat/crabc-rs/coverage.toml` adds an entry to its
`transitions` array. An entry gives the date, the owner direction, the
reason, the scope-cut groups it applies, and the new capability-ledger digest
and capability count. Validation requires the transitions to form a chain
with non-decreasing dates in which each entry changes the digest. The live
ledger must match the last entry, and the transitions together must name
every recorded scope cut exactly once. There is still no refresh mode: a cut
edits the record, the ledger and the transition chain together. In the
coverage ledger, a symbol named by a recorded cut may have no capability
owner. Every other measured symbol keeps exactly one. The first transition
(2026-12-13, no cuts) only points the ledger at the scope-cut record.

`promotion_ready` and
`public_support` are derived from current x86 contracts, not hard-coded false;
promotion remains governed by every gate in `plan.md` and
`compat/x86_64/parity.toml`.
