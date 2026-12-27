# Native direct interpreter entry

Direct execution of the installed interpreter is part of the native dynamic
runtime contract. The executable pathname is opened directly; it is not
searched through `PATH`. Both owned PIE (`ET_DYN`) and non-PIE (`ET_EXEC`)
consumers use the existing dependency, relocation, TLS, and CRT transaction.

The compatibility oracle is musl 1.2.6, revision
`9fa28ece75d8a2191de7c5bb53bed224c5947417`, `ldso/dynlink.c`'s `__dls3`
direct-entry branch (MIT license). Its command surface is `--list`,
`--library-path PATH`, `--preload LIST`, `--argv0 STRING`, and `--`;
value-taking options also accept `--option=value`. Repeated options use their
last value, and an invocation name ending in `ldd` selects listing. Invalid options, missing
values, and absent executable operands fail before executing application code.
Invalid command/executable admission exits 1; dependency or relocation failure
exits 127. Listing loads and validates the dependency graph but runs neither
constructors nor the application. Its lines report the interpreter followed
by the original dependency request names, resolved pathnames and load addresses.
A pathname preload or pathname `DT_NEEDED` retains its slashes on the left of
`=>`, even if later short-name lookup discovers the same inode. The owned libc is
a separate `/usr/lib/libc.so`; musl reports its combined loader/libc image.
The differential checks the application dependency and absence of callbacks
without treating those different runtime layouts as an output mismatch.

Executable role and mapping ownership are independent. A kernel-provided
main image is borrowed. A directly opened main image is owned by the admission
transaction and is rollback-eligible until commit. Both have main-image symbol,
COPY-relocation, lifecycle, and runtime-registry semantics. Non-PIE reservation
must reject address collisions rather than overwrite unrelated mappings.

Self relocation must work when Linux supplies `AT_BASE=0`. Direct entry
reconstructs the application argument vector and the executable auxiliary
vector fields before the unchanged owned CRT receives control. Main `$ORIGIN`
uses the admitted executable pathname, while ordinary `PT_INTERP` entry keeps
its existing `/proc/self/exe` discovery contract. Command-line search and preload
values override the corresponding environment values. The conventional system
path file uses the prefix derived from the second-last slash in an absolute
interpreter invocation name. Relative names use the root prefix. Listing uses
the executable's `PT_INTERP` name for this purpose, matching musl.

The path-file prefix does not require configured absolute library directories
to move. A copied interpreter at `/prefix/lib/loader` can therefore use a
configuration that selects the installed `/usr/lib/libc.so`. After discovery,
the private libc startup receiver is identified through the two declared libc
aliases under both the process root and the invocation prefix. Exact opened
file identities must match one admitted library across that complete set.
Hardlinked aliases agree; two distinct admitted canonical libraries reject
before startup publication. An alias outside the admitted graph and a libc
copy in an arbitrary search directory confer no authority. Neither root has
priority, and this check loads no additional library.
`x86_64_general_initial_graph.rs::select_canonical_initial_libc` owns this
selection; its exact private-import validation remains a separate condition
before relocation writes.

`x86_64_initial_graph.rs::_start` owns the relocation-free self-base lookup.
`x86_64_direct_entry.rs::prepare` follows `__dls3` for command parsing and
main admission, while `map_elf_for_role` extends the existing checked mapper
with musl `map_library`'s fixed-address executable requirement. Linux 5.10
`MAP_FIXED_NOREPLACE` enforces that requirement without replacing a live map.
`ObjectRole` selects executable/COPY/lifecycle semantics;
`ObjectMapProvenance` and `GeneralInitialLoaderState::rollback` own release.
The kernel-provided main remains impossible to unmap through rollback; an
owned main is released after its dependencies, once. Main admission retains
the existing reserved identity, as musl's direct-entry branch does not assign
the library-deduplication file identity to the executable.

The argv compaction removes only leading pointer slots. Environment pointers,
auxv storage, strings, random bytes, and the initial stack mapping remain
at their original addresses. `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_BASE`,
`AT_ENTRY`, and `AT_EXECFN` identify the admitted application and interpreter
before the existing owned CRT/libc startup consumes them. The candidate
checks the program-header fields against `dl_iterate_phdr`, validates the
entry against the main executable's executable LOAD, and checks the executable
pathname independently of `--argv0`.

The initial graph has no object or `DT_NEEDED` bound, and names follow
pinned musl: the program, options, `LD_LIBRARY_PATH` and `LD_PRELOAD` are
read unbounded from the initial stack; a name containing `/` is opened as
given (only the kernel's `PATH_MAX` applies); a bare name over `NAME_MAX`
fails; search candidates use musl's `2*NAME_MAX+2` buffer and skip any that
do not fit; `$ORIGIN` expansion and every admitted pathname are sized to
their bytes (`x86_64_library_search::LoadedName`). The main program is named
by its argument string. `owned-crt-dynamic-startup`'s names graph compares
these with pinned musl.

Evidence uses separate installed candidate and pinned-musl roots. Candidate
execution contains only the materialized owned runtime and explicitly built
application inputs. It never invokes musl, host libc, or a host loader as a
fallback. `run_general_dynamic_cli.sh` runs 54 process cases per arm across PIE and
non-PIE: ordinary entry, `--`, separated/equal/repeated options, command path
over environment, preloading, listing and `ldd`, relocated prefix discovery,
invalid options/operands/files, and missing or broken dependencies and missing
symbols. For these it compares the reason on stderr with musl's. The loader
names every missing library with its requester, or else every missing symbol
with its object; after a missing library musl also names each symbol that the
library would have had, and crabc doesn't. Listing comparisons
preserve both sides of `=>` for short names, pathname preloads, pathname
`DT_NEEDED`, and a preload later found by a short-name alias. The pathname
`DT_NEEDED` fixture explicitly replaces one same-length dynamic string in an
owned executable; the sealed driver's rejection of pathname dependencies is
unchanged. Every successful
application checks main and DSO constructors, main/worker TLS isolation,
COPY-visible data, `dlopen(NULL)`/`dlsym` main scope, argv and preserved
environment. Main ORIGIN resolves without a proc mount. The aggregate runs
this matrix against both installed and reproducibly extracted products.

The same catalog case then runs `run_owned_loader_libc_identity.sh` across
PIE and non-PIE. Three layouts observe successful root-libc selection,
prefix-libc selection with distinct unloaded root aliases, and hardlinked
root/prefix aliases. Two reject with exact `libcidentity` diagnostics and no
constructor or main output: distinct admitted root/prefix libc identities and
an override copy without a canonical identity. The private startup guard has
no musl equivalent; the ordinary command matrix retains its musl comparison.
Run this focused component with
`./scripts/dev-x86_64.sh owned-loader-libc-identity DYNAMIC_SYSROOT`.

The direct-main rollback test requires that the owner release main last, not
only the dependency. The relocated-prefix regression requires graph admission
to succeed before interpreter prefix selection. The source suite additionally
reserves a real mapping, attempts colliding non-PIE admission, and checks that
the original mapping and contents survived.

The listing comparison requires the original pathname request, as musl prints
it, not a basename. `initial_load_name_is_short` preserves the first
admission's name form, independently of the later mutable short-name search
alias. The focused runner
can select one case with `CRABC_GENERAL_DYNAMIC_CLI_CASE`; the aggregate always
runs the full matrix.
