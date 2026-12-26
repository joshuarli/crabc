# Native x86-64 compiler-helper archive contract

[`x86_64-helper-contract.toml`](x86_64-helper-contract.toml) is the finite
producer contract for the one-member Rust archive `libcrabc-builtins.a`. It
selects the unversioned `FUNC GLOBAL DEFAULT` C entries in each distinct
installed archive placement: `static-builtins` and `dynamic-builtins`. Equal
archive bytes do not merge those placements.

Release builds contain only the helper object. Debug builds partially link
the reachable sections from the source-built `core` and compiler-builtins
rlibs into that same object, then localize every non-helper definition. The archive therefore
supplies its `core::ub_checks` calls to application links without exporting
Rust runtime symbols. The final debug object may retain the source libc's
`memcmp`, `memcpy`, and `memset` imports. The builder verifies that libc
defines those symbols and rejects any other unresolved symbol. The intermediate
relocatable link uses GNU ld to preserve mergeable constant references; final
native product links use mold.

The owned dynamic builder passes that exact archive to the `libc.so` link
because selected Rust libc leaves can need compiler-generated operations.
`scripts/build_x86_64_owned_dynamic_sysroot.py` uses
`--exclude-libs=libcrabc-builtins.a` for that link, leaving the extracted
definitions `FUNC LOCAL HIDDEN` in libc's `.symtab` and absent from its
`.dynsym`.

The installed dynamic driver applies the same archive-only exclusion to each
application executable and DSO. It places the archive after input objects and
before application DSOs, so an application's unresolved helper call extracts
its own archive member before a DSO can satisfy it. Extracted global helper
definitions become `FUNC LOCAL HIDDEN` entries in the output `.symtab` and are
absent from the output `.dynsym`. Static links retain the archive's `GLOBAL DEFAULT`
definitions in the installed archive. Mold's final static output records
selected archive definitions as `LOCAL DEFAULT` in `.symtab`. Strong definitions
from caller object files remain public. The installed archive itself keeps its
`GLOBAL DEFAULT` contract, and the exclusion
cannot capture another owner because the archive builder rejects every extra
external definition.

The named definitions live in [`src/lib.rs`](src/lib.rs): `Uint128` is the
`#[repr(C)]` low-word/high-word carrier for the native C `__int128` ABI;
`ComplexDouble` is the two-`f64` C complex return carrier for `__muldc3` and
`__divdc3`; and
the `divmod` and `*oti4` entries require the writable result slots documented
at their definitions. The TOML records every exact source signature and C ABI
role. [`build_x86_64.py`](build_x86_64.py) reads that contract before compiling
and rejects a source-definition or archive-roster drift.

Run the aggregate proof only inside the established pinned native x86 evidence
container, with a fresh checkout-local work directory:

```sh
CRABC_X86_COMPILER_HELPER_IMAGE=crabc-core-evidence@$(python3 -B compat/x86_64/core_image.py) \
CRABC_COMPILER_HELPER_WORK_DIR=/workspace/.work/x86_64/compiler-helper-aggregate \
  bash /workspace/builtins/run_x86_64_compiler_helper_aggregate.sh
```

The runner builds the candidate archive twice, compiles one freestanding C
object that imports every selected helper through explicit calls or emitted casts, and requires an
archive-free link to fail at those exact imports. Its archive-backed ET_EXEC
must have no interpreter, TLS, dynamic dependency, unresolved symbol, ambient
CRT, or foreign compiler-runtime input. It compares the fixed transcript with
a separate pinned-musl C object whose arithmetic, checked-overflow, and bit
operations are reference operations rather than direct helper calls. The two
compiled object identities are retained separately in `report.json`.

[`x86_64_int128_helper_cases.c`](fixtures/x86_64_int128_helper_cases.c) holds
the value cases for the 128-bit shift, bit-count, checked-arithmetic, and
division helpers, and both objects run them. They cover word boundaries,
out-of-range shift counts, both overflow directions, every sign combination,
`INT128_MIN / -1`, and 950 unsigned divisions with and without a remainder
slot. Zero divisors and invalid result pointers are outside the contract.

[`compiler_helper_evidence.py`](../compat/x86_64/compiler_helper_evidence.py)
seals the runner source before execution, records each actual command and raw
stream, retains the pinned musl compiler-wrapper bytes, and reconstructs the
aggregate receipt on host replay. Replay requires each command's exact argv
and the named archive/object/executable input relation; it does not accept an
unrelated `nm`, `readelf`, or `echo` transcript. It also rereads the retained
archive and candidate ELF on the host, rather than trusting command text for
their roster or ET_EXEC facts. Its
source-only writer/reader fixture is a schema control, not product evidence.

This component does not select the same-named `candidate-shared` rows,
complete a compiler-helper family, qualify a runtime, or promote native public
support. The private shared placement is source-owned separately from public
selection and needs a fresh installed-product proof. The single observed static
ordinary `__popcountdi2` import is attached only when fresh same-source
static/dynamic products, complete ELF facts, and the existing public-data
ordinary-link receipt are supplied.

The ABI-differential `compiler_helper_installed_links` companion uses the
existing `x86_64_compiler_helper_aggregate_probe.c` fixture. It compiles one
hosted object with the selected static driver, then links that object as
static, static PIE, dynamic PIE, and dynamic non-PIE. It runs all four outputs
and requires `compiler-helper-aggregate-ok\n`. The dynamic runs use a private
copy of the selected dynamic product under the validated chroot invocation.
The companion retains each command's argv, streams, and status with the four
driver receipts. The selection reader passes those receipts through
`retained_compiler_helper_link`, which checks every owned helper body and
resolved call. This proves the four installed link modes for the selected
cohort. It does not complete the compiler-helper family or qualify runtime
semantics.

The ordinary report seals link receipts relative to the checkout; each driver
receipt names its map and trace relative to its own directory. The helper
reader uses the ordinary reader's identity resolver for the outer receipt,
including its recorded hash and size, before reading the adjacent map and trace.
It extracts the unique C importer from the selected static archive, requires
its bytes to match the member linked into shared libc, and reads every direct
`__popcountdi2` relocation. For each retained ET_EXEC, static PIE, and shared
libc call, the reader decodes the final instruction and compares its target
with the unique helper definition. Discarded source sections remain explicit;
an unresolved final relocation, duplicate provider, or foreign target fails.

`shared_libc_archive_policy_from_product` lets the fixed-C producer reader
admit this exact helper archive rule when their inputs share a product. It
joins the source policy and single archive link argument to the authenticated
installed archive and its private libc copy. It grants no exclusion to another
archive and makes no family or public-provider selection.

Run the focused shared-placement proof inside the same pinned native Docker
environment used by the dynamic components. It is directly callable there; it
does not add a dispatcher command:

```sh
CRABC_X86_COMPILER_HELPER_IMAGE=crabc-core-evidence@$(python3 -B compat/x86_64/core_image.py) \
CRABC_COMPILER_HELPER_SHARED_WORK_DIR=/workspace/.work/x86_64/compiler-helper-shared-placement \
  bash /workspace/builtins/run_x86_64_compiler_helper_shared_placement.sh
```

It builds one private materialized product, validates its installed manifest
before and after execution, validates the installed archive and producer/link
provenance, then checks selected libc `.symtab` rows and `.dynsym` absence. The
fixture executable and application DSOs are copied only to a separate private
execution root. A direct executable, helper-using DSO, and executable linked
against that DSO must each extract `crabc-builtins.o` from the installed
archive. Each image's selected archive helpers stay out of its `.dynsym`,
including definitions its compiler-generated code does not use. A separate
executable strong-helper fixture confirms that caller object definitions remain
`GLOBAL DEFAULT` and cannot preempt a DSO's private helper call. Every selected
libc helper copy also remains local and absent from `.dynsym`.

For an admitted C allocator backend, the runner checks the direct local
`__popcountdi2` transfer in the allocator function selected by the product's
build profile. Release products check `mi_bbitmap_try_find_and_clearNC`;
debug products check `mi_popcount`, the opt0 leaf called through
`mi_bfield_popcount` by the generic bitmap search. The strong exported
`__popcountdi2` fixture must still allocate and free successfully. For
`native-shadow` and `native`, population counting may compile to inline
arithmetic without a helper transfer. The runner keeps the same private
placement, direct executable, application DSO, and strong helper fixture
checks, but does not require a C allocator caller or claim native allocator
consumption of `__popcountdi2`. Backend applicability comes from the admitted
product's allocator provenance. This is focused product evidence only; it is
not a dynamic qualification or a complete helper family.

A supplied debug product is admitted for this component proof after its
installed payload validates and its manifest source digest matches the current
checkout. This path carries no qualification claim; release products retain
the qualification product reader.

To reuse the selected dynamic product of a larger collection, pass its absolute
checkout-local path as the runner's sole argument. The owning product reader
admits it before and after execution, and fixtures still run in a separate
copy. That path omits only `product-build`; it retains every placement,
ordinary-consumer, interposition fixture, source-seal, and product-invariance
check, with the direct allocator caller witness applying to C backends.
Output paths inside the supplied physical product are rejected before creating
the evidence directory, so an invalid invocation preserves the sealed input.

At that supplied-product boundary, an aggregate receipt is optional but
meaningful only when present: the reader first replays it, then requires its
full clean product-source identity and retained archive SHA-256/size to match
both distinct installed archive paths. Without that join, placement extraction
is explicitly partial and makes no aggregate C-ABI claim for either installed
role.

The binary64/integer128 cast entries use the pinned compiler-builtins conversion
branches named in `UPSTREAM.md`. `__floattidf` and `__floatuntidf` return binary64
in XMM0 and receive low/high words in RDI/RSI. `__fixdfti` and `__fixunsdfti`
receive binary64 in XMM0 and return low/high words in RAX/RDX. Integer-to-float
conversion rounds to nearest with ties to even; float-to-integer conversion
truncates toward zero. Source overflow/infinity saturation and NaN-to-zero
branches keep the helpers total, but out-of-range C casts remain undefined.
Division tests continue to exclude zero divisors and signed minimum divided by
minus one; no defined division-error result is added.

`fixtures/x86_64_int128_casts_probe.c` uses volatile operands and ordinary C casts
so the compiler emits all four imports. The aggregate and installed direct/DSO
consumers include those cases. The freestanding assembly entry additionally
checks the actual argument/return registers, stack restoration, and all six
callee-saved integer registers. Powers of two across both words, midpoint and
sticky-bit rounding, representable range edges, fractions, and tiny values
exercise the source conversion boundaries. The physical regression runs the
same compiled importer through owned ET_EXEC and static-PIE links.

`retained_integer128_cast_link` authenticates an existing installed-driver
receipt with the retained-product reader before reading the object, installed
archive, LLD map/trace, and executable. It requires each emitted call or tail
jump to land at the unique archive provider, and the final helper body to match
its relocation-free owned source bytes. Missing extraction, a foreign map
provider, altered final helper bytes, and redirected transfers fail. The
physical static/PIE regression exercises these controls with real ELF inputs.

`retained_compiler_helper_link` projects the complete producer roster through
the same installed-driver authentication. Each complete exported code section
and every selected local code section must match owned bytes after its exact
PC-relative operands are resolved. The signed-division entries retain their
private callee; complex multiplication retains each complete immutable
binary64 constant entry. LLD can pool equal mergeable constants and omit their
original object map rows, so those data references bind exact entry bytes and
immutable final storage. Missing code contributions, altered private code or
constants, redirected internal branches, and unreviewed helper names fail.
The finite cast projection retains its existing caller interface and results.

The selected archive also owns the six binary80 compiler entries
`__floattixf`, `__floatuntixf`, `__fixxfti`, `__fixunsxfti`, `__mulxc3`, and
`__divxc3`. The `source_definition` field records each real Rust C definition or exact
assembly export declaration; Rust cannot express an fp80 C scalar type.
The ABI roles and caller obligations describe the real stack/register
boundary; no Rust declaration is used to approximate it. The same one-member
archive and private shared-libc localization policy apply. The aggregate
includes ordinary compiler-generated long-double expressions and checks
integer register pairs, sixteen-byte argument slots, and ST0/ST1 returns.
Finite representable float-to-integer operands are required. Pinned source
kernels, a local musl math closure, licenses, and reproducible assembly
translation are recorded in `UPSTREAM.md`.

The complete-provider reader also admits four-byte merge entries emitted for
binary80 recovery constants. As for eight- and sixteen-byte constants, a
relocation must select one complete immutable source entry, and the final
entry bytes must match the owned archive. The binary80 compiler-consumer test
runs this exact code/constant/call-target join for static and static-PIE links.

The float-complex entries `__mulsc3` and `__divsc3` have the exact
`complex-float` role. Four f32 arguments occupy XMM0-XMM3; the real and imaginary
result occupy the low and high binary32 words of XMM0 through `ComplexFloat`'s
two-f32 C layout. These are public definitions in the same single archive
member, with the same private shared-localization policy as other helpers.
They perform source-faithful binary32 operations, including divisor scaling
and IEEE recovery. The ordinary C fixture and aggregate register checker
exercise this ABI; the numerical oracle checks result representations and
exception flags under all four rounding modes.
