# Native scalar math conformance corrections

The native x86 math providers translate the released musl 1.2.6 source-port
authority and correct demonstrated result and exception defects in seven source
bodies. This is C ABI compatibility machinery within the mature-algorithms
policy in `AGENTS.md`, not a new math implementation or a numerical-support
limitation. The active native x86-64 oracle is a separate musl 1.2.6 snapshot;
the paused AArch64 oracle remains the release baseline. The active snapshot
passes the original `fmaf` and `nextafterl` tests and still fails the original
`fmal` and `powf` tests. Candidate success and oracle failure remain distinct
observations; matched failures do not establish conformance.

## Source and build ownership

The implementation and source-port authority is musl release commit
`9fa28ece75d8a2191de7c5bb53bed224c5947417`, archive SHA-256
`d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a`, normalized
complete source-tree SHA-256
`2ebc86943f5cdac77729695b304a08f6308e7a218f9d484cec5675006b207d88`.
The active native x86-64 oracle snapshot is commit
`7813e9119eb5fe681b6750b8a033a0490bca0941`, archive SHA-256
`8c16adf94bfd61358cf884353a4c0b71837ed792e7b7f056c86354436cf05bdb`, and
normalized complete source-tree SHA-256
`25147f955c696eba8881eb347e5a44ff47e7f91ccc30f9e6dada0188a28600cf`.
The tree digest covers all 2,661 files extracted from that archive and omits
only the generated `.crabc-oracle` manifest. Each existing generator validates
the released source tree before applying `math_scalar_corrections.py` to a
temporary source copy. Exact replacement anchors fail closed on source drift.
Pinned GCC 15.2.0 emits the checked PIC assembly; Rust builds consume that
assembly through the existing modules. No production C compiler, external
runtime object, dependency, or FMA ISA is introduced. AArch64 sources and
selection remain unchanged.

| Upstream body | Established algorithm and license | Native owner / generator suffix |
| --- | --- | --- |
| `src/math/fmaf.c` (baseline generic path of `src/math/x86_64/fmaf.c`) | David Schultz's FreeBSD binary64 product/add with residual correction; BSD-2-Clause notice | `math_scalar_completion.rs` / `scalar_completion` |
| `src/math/fmal.c`, `add_and_denormalize` | David Schultz's FreeBSD scaled Dekker double-double arithmetic and sticky-bit adjustment; BSD-2-Clause notice | `math_elementary_long_double.rs` / `elementary_long_double` |
| `src/math/{pow,powf}.c` | Arm logarithm/exponential table kernels; MIT notice | `math_pow.rs` / `pow` |
| `src/math/powl.c`, general path | Stephen Moshier's Cephes extended-precision power; notice retained in the assembly | `math_elementary_long_double.rs` / `elementary_long_double` |
| `src/math/x86_64/expl.s` | Musl's x87 `F2XM1`/`FSCALE` exponential; musl MIT license | `math_x87_extended.rs`, corrected in place |
| `src/math/nextafterl.c`, binary80 branch | Musl's representation-based adjacent-value stepping; musl MIT license | `math_special.rs` / `special` |

Owners live in `libc/src/c_abi/x86_64/`; generators are
`compat/x86_64/generate_libc_math_SUFFIX.py`. Source-specific copyright and
license notices remain in their generated assembly. The corrected bodies are
explicitly identified as deltas, not byte-identical upstream translations.
Only these four existing assembly artifacts and the `expl` entry change.

## Binary32 FMA midpoint spacing

A product of two finite binary32 values is exact in binary64: it requires at
most 48 significant bits and its exponent range fits. Musl then adds the third
operand and repairs a binary64 result exactly halfway between adjacent
binary32 values by recovering the residual and adjusting one binary64 ULP.
That established algorithm is retained.

The original fixed 29-bit midpoint mask describes normal binary32 spacing.
Subnormal binary32 spacing is always `2^-149`. A binary64 value with unbiased
exponent `E` has ULP `2^(E-52)`, so the subnormal spacing discards
`n = -97-E` binary64 significand bits. For `-150 <= E <= -127`, `n` runs from
53 through 30. Midpoint testing includes the implicit significand bit; this
covers the zero/minimum-subnormal midpoint when `n=53`. Smaller magnitudes
cannot be binary32 midpoints. The original normal test, exact-result bypass,
signed residual repair, exceptional inputs, and directed modes are retained.

For example, the released source returns the upper neighbour for
`fmaf(-0x1.001p-81f, 0x1.ffe002p-70f, 0x1.0002p-133f)` under RN. Exact dyadic
arithmetic requires `0x1.0001p-133f`, with underflow and inexact. The correction
also resolves all seven retained release-source `special/fmaf.h` result
failures. The active snapshot passes the unchanged original `fmaf` libc-test
unit, so `fmaf` has no native oracle-defect disposition.

## Binary80 FMA rounding and tininess

`add_and_denormalize` receives a high component and a sticky-encoded residual
from the original Dekker/double-double algorithm. Its `dd_add` computes the
same RN high component as the ordinary `r.hi + adj` path, plus an exact low
residual. `add_adjusted` preserves the information needed by that final
rounding through round-to-odd encoding. The earlier `r.hi == 0` branch owns
cancellation to zero. These invariants are unchanged.

Two defects occur here. First, `bits_lost` must use only the magnitude exponent:
the binary80 sign bit in `u.i.se` is not part of the exponent. Including it
misclassifies the one-bit denormalization case for negative results. Masking
it restores the original tie/sticky decision for both signs.

Second, the tie repair can make the final `scalbnl` exact even though the
original result was tiny and inexact. A nonzero exact `sum.lo` certifies that
the exact sum is not representable at working precision, hence cannot be exact
in the coarser destination subnormal lattice. Tininess must be classified
using the **original** RN `sum.hi` exponent plus `scale`, before tie/sticky
mutation. Biased exponent plus scale `<= 0` means tiny. This is x86's rounding
to destination precision with an unbounded exponent, as specified by
[Intel SDM volume 1, §§4.9.1.5 and 8.5.5](https://cdrdv2-public.intel.com/789574/253665-sdm-vol-1.pdf).
The final stored result can be minimum-normal while still requiring underflow.
The correction raises underflow and inexact when the saved tininess predicate
and nonzero residual both hold. Hardware scaling retains ordinary exact-low
cases, including half-ULP boundary ties. Existing sticky flags are preserved;
no floating comparison of a subnormal result introduces an extra operand flag.

For the original RN failing vector
`fmal(-0x1p-10000L, 0x1.0000000000001p-6445L, 0x1p-16382L)`, let
`q=2^-16445`, the binary80 subnormal spacing. Its exact result is
`LDBL_MIN - q - 2^-16497`: it rounds to maximum-subnormal and requires both
underflow and inexact. Pinned musl omits underflow.

The minimum-normal regression is
`fmal(-0x1p-10000L, 0x1.0000000000000002p-6447L, 0x1p-16382L)`.
Its exact value is slightly more than `q/4` below minimum-normal. RN at
unbounded binary80 precision rounds to the tiny half-step below minimum-normal;
final subnormal rounding returns minimum-normal. Both underflow and inexact
are required. The independent integer judge applies this rule to every FMA
vector, with no oracle-flag inheritance or case-name exceptions.

## Binary80 adjacent values and finite powers

When stepping from negative minimum-normal toward zero, `nextafterl` decrements
its stored sign/exponent word to `0x8000`. The original nonzero test mistakes
the sign for a remaining exponent, resets the significand, and then wraps it
to all ones. Masking the exponent preserves the required transition to the
canonical negative maximum-subnormal value. This also fixes directed FMA
paths that call `nextafterl`. Direct tests cover both signs and both directions
around normal/subnormal and minimum-subnormal/zero transitions.

For finite `pow(x, 1)` and `powf(x, 1)`, an exact identity path returns the original bits before
entering the unchanged approximation. It preserves negative zero and avoids
spurious overflow, underflow, and inexact. Signalling NaNs and infinities stay
on the original exceptional-input path. Because the identity performs no
floating arithmetic, subnormal inputs also no longer raise x86's non-IEEE
`denormal operand` status bit. This finite difference is separately recorded;
the standard-five-exception mask does not hide unexplained status changes.

The binary64 kernel previously returned a neighbour of `1.5` for exponent
one under directed rounding. Upward rounding turned `DBL_MAX` into infinity
with overflow; downward rounding turned `DBL_TRUE_MIN` into zero. The scalar
identity check uses only raw integer classification and returns the original
operand without evaluating the unchanged logarithm/exponential kernel. It
preserves already raised flags, both zero signs, and negative finite operands.
Infinities and NaNs remain on musl's original exceptional-input path.

Inside the pinned native environment, run
`bash compat/x86_64/run_math_pow_identity110.sh`. Its ordinary compiler-generated
C calls retain the default builtin policy, use a volatile function pointer to
reach the actual provider, and compile at `-O0 -frounding-math`. The original
pinned-musl product fails the exact finite-identity requirement; the corrected
source product passes. Both raw streams and statuses survive, and nonidentity,
infinity, quiet-NaN, and signed-zero exponent controls must remain byte equal.
The C consumer independently checks all four modes and both empty and seeded
exception flags. This focused source proof does not claim installed-product
or public-target qualification.

## Binary80 `powl` sign and `expl` range

The released `powl` applies the sign of a negative base with an odd exponent
only at the end of its general path. Its overflow and underflow exits return
before that, so `powl(-31.999L, 20943.0L)` gave `+inf` and the reciprocal gave
`+0`. Both exits now negate one factor before the product, which also keeps
directed rounding right. The integer path for small exponents was already
right.

The released `expl` decides from the exponent field which arguments need the
full computation. That window ended at magnitude 16384. Beyond it the entry
scales one by the argument, so `expl(x)` for `x` from `-16384` down to `-16445`
returned the subnormal `2^x` without underflow, not zero. The window now ends
at 65536, where scaling gives zero or infinity with the right flags.

The active snapshot also raised the lower end of the window, from `2^-32` to
`2^-31`. Crabc keeps the released `2^-32` on purpose. Below the window `expl`
returns `1 + x`, and between those two bounds `x^2 / 2` can reach one unit in
the last place above one, or two below it. Against a 128-bit reference, with
60,000 random arguments of each sign from `2^-32` to `2^-31`, the worst errors
are:

| Lower end | Positive `x` | Negative `x` |
| --- | --- | --- |
| `2^-32` (Crabc) | 0.50 ulp | 0.50 ulp |
| `2^-31` (active snapshot) | 1.49 ulp | 2.49 ulp |

So Crabc and the active snapshot differ there, and only there.
`math_scalar_corrections_probe.c` states three exact results in that range,
which the snapshot fails.

The active snapshot already has both corrections; outside that range its results
and exception flags are the reference. The edited assembly and the `powl` source anchors
agree by review, since the generator has not been rerun against the release
archive. `compat/differential/tests/foundational.c` checks both cases on the
installed static and dynamic products.

## Evidence boundaries and reproduction

`./scripts/dev-x86_64.sh math-scalar-corrections` retains its evidence directory.
The seven isolated regressions run first: a corrected candidate returns zero;
the active native musl executable returns failure bitmask 126. The stream
then checks the deterministic exact-dyadic vector stream across all four rounding
modes and both clean and pre-existing divide-by-zero/inexact flags. It covers
signed zeros, quiet/signalling NaNs, infinities, subnormals, normal boundaries,
and positive/negative FMA and `nextafterl` transitions. Native result bits,
rounding state, all six x86 status bits, exact expectations, and per-arm failures
are retained. Against the active snapshot, the exact judge observes 688 oracle
mismatches: 594 for `fmal`, 70 for `powf`, and 24 for `nextafterl`; `fmaf` has
none. The corrected candidate passes all 25,632 vectors. The original libc-test
`nextafterl` unit passes despite those separate boundary mismatches; it receives
no libc-test oracle-defect disposition. The integer judge separately rounds at bounded and unbounded
exponents; no host floating-point library supplies expected values.

The pure ABI proof compiles the actual production math/fenv modules through
`math_scalar_corrections_boundary.rs` into one `no_std` Rust object. Its native
freestanding executables have strong public providers, no unresolved symbols,
TLS, dynamic interpreter/library, AVX/FMA, or packed arithmetic instructions.
It also reruns the existing family record streams: scalar completion,
binary80 completion, pow, elementary-long-double, and special functions. The pow comparator requires exact finite identities
and preserves every other pinned record. The other four streams compare byte
for byte. This proof is separate from installed runtime integration: the whole
owned archive groups unrelated startup/regex/TLS state in some codegen units.

`run_math_scalar_corrections_libc_test.py --sysroot PATH --evidence PATH`, inside
the pinned native environment, tests the actual installed static product.
It acquires the pinned libc-test revision
`68edb8bd73dab8147ee54c8bec638f4d2b3cff37`, retains its unmodified source and
complete `fmaf`, `fmal`, `powf`, and `nextafterl` units, compiles shared application
objects with isolated installed headers, and links the candidate through the
sealed driver. Independent fixed-musl links use the same objects. Full output,
exit status, commands, and candidate link receipts remain available. A separate
installed regression seeds `errno` and verifies that the correction vectors
leave it unchanged. This is a
focused four-unit static proof, not the full native dynamic libc-test aggregate.
Global native qualification and final oracle-defect dispositions remain with
the aggregate owner. None of these checks promotes x86 public support.
