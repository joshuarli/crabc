# Owned classic host and service lookup

The owned native Linux/x86-64 products provide `gethostbyname`,
`gethostbyname2`, `gethostbyaddr` and their `_r` variants, `getservbyname`,
`getservbyport` and their `_r` variants, `gethostent`, `getnetent`,
`getnetbyname`, `getnetbyaddr`, and `herror`. Owned `getaddrinfo` and
`getnameinfo` share their allocation-free name/service backends. The private
archive implementations, Rust facade snapshots and public AArch64 boundary
retain their existing contracts.

`res_send` and its callers read `/etc/resolv.conf` through the same reader for
every exchange, so a running program follows a change of network. As in musl,
they never look at the caller-visible `__res_state`, and `res_mkquery` numbers
each question from the clock.

These are conventional Unix/C ABI interfaces. Host lookup reads `/etc/hosts`
and fresh `/etc/resolv.conf` state; service lookup reads `/etc/services`.
No NSS, nscd, provider plugins, general network database, global DNS cache,
locale database, or new dependency is introduced. As in musl, the four
host/network enumeration and network-name/address entries return null without
reading arguments or changing errno/h_errno. Existing setter/terminator
providers retain their no-op behavior.

The fixed source is musl 1.2.6 release commit
`9fa28ece75d8a2191de7c5bb53bed224c5947417`, under its MIT license. Its release
archive SHA-256 is
`d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a`;
`compat/upstreams.toml` owns the repository pin and license provenance.

| Musl source/function | Owned source target |
| --- | --- |
| `src/network/lookup_ipliteral.c`: `__lookup_ipliteral` | `owned_netdb_lookup.rs::numeric` and existing inet/interface/integer owners |
| `src/network/lookup_name.c`: null, numeric, hosts, DNS/search backends and destination policy | `owned_netdb_lookup.rs::{names,hosts,dns,dns_search,sort_addresses}` |
| `src/network/dns_parse.c`: `__dns_parse`; `src/network/lookup_name.c`: `dns_parse_callback`; `src/network/getnameinfo.c`: `ptr_cb` | `owned_netdb_lookup.rs::{source_ordered_answers,source_ordered_ptr}` after the typed x86 C matched-reply boundary |
| `src/network/lookup_serv.c`: `__lookup_serv` | `owned_netdb_lookup.rs::services` |
| `src/network/resolvconf.c`: `__get_resolv_conf` | `owned_netdb_lookup.rs::configuration` |
| `src/stdio/{__fopen_rb_ca,__fclose_ca}.c` | `owned_static_stdio.rs::with_readonly_file`, existing non-canceling FILE reader |
| `src/network/gethostby{name,name2,addr}{,_r}.c` | Corresponding entries and `static_host` in `owned_classic_netdb.rs` |
| `src/network/getservby{name,port}{,_r}.c` | Corresponding entries in `owned_classic_netdb.rs` |
| `src/network/{ent,netname,herror}.c` | Empty lookup entries and `herror` in `owned_classic_netdb.rs` |
| `src/network/getnameinfo.c`: reverse files, PTR, numeric scope and output sizing | `owned_classic_netdb.rs::{getnameinfo,reverse_hosts,reverse_services,reverse_question}` |
| `src/network/getaddrinfo.c`: hints, ADDRCONFIG, lookup ordering, output assembly | `owned_classic_netdb.rs::getaddrinfo`, `numeric_netdb.rs::{append_node,set_owned_scope,freeaddrinfo}` |

Forward lookup preserves historical IPv4 literal spelling, IPv6 scope parsing,
case-sensitive hosts matching, the first valid canonical spelling even on a
wrong-family matching line, source-order addresses capped at 48, and wrong
family NO_DATA. DNS search stops on any nonzero result, including NODATA;
only NXDOMAIN permits another suffix or the bare name. Dotted names at or
above ndots do not enter search. A and AAAA outcomes are interpreted in source
family order: an earlier A NXDOMAIN wins over a later AAAA timeout, whereas an
A timeout wins over an AAAA NXDOMAIN. The fixed scalar source destination
policy orders mixed/IPv6 results through route observations. Reentrant lookup
uses caller storage and leaves h_errno untouched unless the caller explicitly
passes that slot as its error output.

Host `_r` wrappers preserve the source's conservative exact buffer thresholds,
alignment, result-null behavior, partial record writes on ERANGE, aliases,
address-list layout, and errno/error-output precedence. Forward and reverse
non-reentrant host calls have separate heap owners. Each starts allocation at
127 bytes and doubles-plus-one on ERANGE, freeing the previous owner before
the next allocation, as musl does. Callers serialize each owner and borrow its
results only until the next call, including failed calls. Independent `_r`
lookups do not use either owner.

Service lookup preserves source file order, protocol-prefix parsing and
numeric-name rejection precedence. `getservbyname_r` borrows the requested
name pointer, whereas `getservbyport_r` borrows the requested protocol pointer
and places its name in the caller buffer. Null-protocol reverse lookup tries
TCP before UDP. The non-reentrant name and port owners are separate; the
source's 32-byte port buffer can reject names that a larger `_r` buffer accepts.
Reverse host lookup compares mapped IPv4/IPv6 addresses and scope, tries PTR
when needed, then emits numeric output unless NI_NAMEREQD forbids it.

The stack FILE adapter initializes self-referential buffers only after the
record reaches its final stack frame. Its callback cannot retain, move or
publicly close the FILE. It uses usable capacities of 1024 bytes for databases
and 248 bytes for resolv.conf (source buffer length minus UNGET), bypasses
internal stream locks with the source's private lock=-1 sentinel, never
registers a stream or allocates, and closes the descriptor on normal return.
The redundant raw F_SETFD operation ignores both its result and errno; close
uses the source's errno-publishing syscall path.

The strict native transport remains separate. Selected x86 C resolver callers
use a private one/two-slot `res_msend_rc` batch with musl's total elapsed retry
clock, all-server UDP broadcast, TCP fallback, descriptor cleanup, and source
callback interpretation order.
The existing `DnsResponse::rdata_at` interface and ordinary native
`exchange` retain complete-record validation for their existing callers. The
owned x86 C paths instead receive an opaque `QuestionMatchedReply`: it proves
the response header and the echoed question (its name without ASCII case, its
type and class exactly), plus a complete UDP datagram or length-prefixed TCP
frame, but does not assert that every declared RR fits. That question
association is deliberately stronger than musl's source
reply association. It is a private C-ABI seam, not a parser or transport
policy surface. `source_ordered_answers` and `source_ordered_ptr` then walk
the complete answer prefix in the exact `__dns_parse` callback order. The
forward callback handles CNAME before the address cap, retains completed
address/canonical callbacks when a selected A/AAAA has a complete wrong
RDLENGTH, and stops before later records. The PTR callback overwrites its
output on every completed PTR and clears it on a failed expansion. A
physically incomplete late RR therefore retains the preceding callback state,
as in musl.

The contained differential sends valid-prefix A and AAAA records; owner-only
and RDATA-short answer tails; authority and additional late-RR boundaries; a
no-callback answer tail; a TC-to-complete-TCP late-RR boundary; and a PTR
prefix through modern `getaddrinfo`, classic forward/reverse lookup, and
direct `res_send`/`res_query`, all from the same installed-header object. The
no-callback case retains the received NOERROR/ANCOUNT=1 packet for the raw
calls while lookup returns source NO_DATA/EAI_NODATA. It also retains
CNAME-before/after, no-address and 48-address-cap cases. UDP
datagrams marked `MSG_TRUNC` start TCP only after the selected batch validates
their bounded copied prefix. A TCP stream must deliver its whole frame or fill
the caller's buffer. As in musl, a longer frame is accepted: lookups use the
part that fits, and `res_send` and `res_query` return the real length so that a
caller can retry with a larger buffer. As in musl, `res_mkquery` and `res_query`
set the AD bit in the question, so a validating server says in its answer
whether it checked the records; address and name lookups leave it out. The
unselected non-owned resolver-runtime lookup remains on the strict core path.
Other resolver behavior remains unqualified; this does not claim family closure.
The owned adapter distinguishes local socket-creation errno from exhausted
transport attempts without creating probe sockets. Existing native
`exchange` keeps its prior timeout behavior. Owned C callers use the
separate [resolver cancellation owner](owned-resolver-cancellation.md): real
send/receive/poll cancellation points, explicit descriptor cleanup, MASKED
state transitions, and source TCP-start ordering. Native Rust and the private
archive retain raw transport behavior. Source masks around destination sorting
and AI_ADDRCONFIG are retained; complete resolver-family source parity remains
unclaimed. Addrinfo allocation/free retains the existing opaque
page-per-node owner, including IPv6 scope; all nodes share the first node's
canonical-name pointer as in musl. It does not import musl's private aibuf
layout or replace freeaddrinfo.

Run `./scripts/dev-x86_64.sh owned-classic-netdb [DYNAMIC_SYSROOT]`. Without an
argument, pinned product preparation precedes network isolation. One ordinary
installed-header application object links to pinned musl and owned static,
static-PIE, dynamic PIE and dynamic non-PIE; both dynamic artifacts run through
kernel and direct interpreter entry. Twenty-three cases run in disposable private
chroots with fixture-owned `/etc`, in a loopback-only network namespace. They
cover numeric/local/DNS lookup, ordered DNS callback records, buffer bounds,
large host records, search and mixed-family failure precedence, reverse
files/PTR, services and pointer identity, file/read/access/socket/fcntl
errors, empty providers and herror, modern addrinfo behavior, `_r` concurrency,
fork owner isolation and heap exhaustion. Every process exit, raw stdout/stderr
comparison, ELF provider, DNS event and ordinary installed-driver receipt is
retained. Standalone
execution requires Docker network-none plus SYS_CHROOT.

The `services` case also compares the pinned musl and owned service lifecycle
calls before and after replacing `/etc/services`: `setservent` ignores both
stayopen values, `getservent` returns null, `endservent` preserves errno, and
fresh lookups observe the new file while the separate name and port result
records retain their identity. In the same installed-header object, it checks
the fixed protocol table through all 36 entries across every product arm.
`setprotoent`, `endprotoent`, name lookup, and number lookup share one cursor
and result record; misses leave the cursor exhausted. The test supplies a
conflicting `/etc/protocols` file and checks that the fixed table is
unchanged. These calls preserve a seeded errno. The existing receipt seals the
probe bytes and all seven executions of this case. The static provider has its
separate object-level proof in `run_libc_protocol_database.sh`; this matrix
adds installed static PIE and dynamic consumer observations. The protocol
result remains non-reentrant and requires callers to serialize access.

## Reconstructable component receipt

`owned_classic_netdb.py` retains `classic-netdb-products.json` beside the
matrix artifacts. Its component is `classic-netdb`, its sole scope is
`libc.resolver`, and its closed 23-case roster is exactly `CASES` in
`owned_classic_netdb_component_receipt.py`: classic host/service results,
public resolver errors, result and
owner lifetime, thread/fork isolation, exhaustion, local-file failures, and
the controlled DNS paths. It deliberately leaves `family_completion`,
`promotion_ready`, and `public_support` false. It does not select a
`network.resolver-*` Rust-foundation capability or promote the resolver family.

The receipt seals the producer, runner, installed-header probe, namespace
helper, DNS fixture, qualification/product/payload helpers, reader and pinned
image-input manifest; static and dynamic product trees and manifests; the
compiler/linker/symbol-reader identities; installed-header trace; one ET_REL
workload; every link receipt and ELF audit; each copied dynamic execution
payload; loopback and namespace identities; DNS readiness and events; and
every command argv, process status, stdout and stderr. The reader uses the
pinned `readelf` against physical retained ELF bytes for provider claims. It
does not treat a retained or rehashed symbol listing as authority.

The ordinary one-product spelling remains a development-only four-cell replay:

```sh
./scripts/dev-x86_64.sh owned-classic-netdb DYNAMIC_SYSROOT
```

It emits `dynamic-only-four-cell-development` and cannot satisfy a static
receipt requirement. Supply both existing products to replay the six-cell
development matrix without rebuilding either product:

```sh
bash compat/x86_64/run_owned_classic_netdb.sh \
  --static-sysroot STATIC_SYSROOT DYNAMIC_SYSROOT
```

Both supplied directories must be physical directories below the invoking
checkout's `.work`. Retained products may be mounted or copied as a whole
read-only checkout beneath that boundary; hard links are not an admissible
substitute. Replays outside the current source and image remain development
checks and cannot qualify current source or admit a family.

Read a retained receipt inside the current native evidence image. The reader
resolves its Rust compiler and linker paths from `rust-toolchain.toml`; the
captured executable identities and image digest are in
`owned_classic_netdb_image_inputs.json`, which must be refreshed when
`core_image.py` pins a new image.
Collection requires the dispatcher's observed immutable identity in
`CRABC_CLASSIC_NETDB_IMAGE_ID`, using the `crabc-core-evidence@sha256:...`
spelling, before source/product capture or compiler execution. The source seal
includes `core_image.py`, `rust-toolchain.toml` and `scripts/rust_toolchain.py`.
Refreshing the image-input manifest authenticates current tools; it does not
admit historical receipts from a different image or establish a new runtime pass.

Read the receipt with:

```sh
python3 -B compat/x86_64/owned_classic_netdb_component_receipt.py validate \
  --root /workspace --report /workspace/.work/PATH/classic-netdb-products.json \
  --require-static
```

Validation is read-only. The one named `dns-batch` question association
difference is retained as its own pinned musl/candidate transcript for every
candidate cell; no other output mismatch is accepted.

The `classic-netdb` dynamic qualification case accepts a supplied installed,
relocated or extracted product. Its exact command alone is prefixed with
`unshare --user --map-root-user --net`, then the fixed
`classic_netdb_namespace.py` helper brings `lo` up and execs the leaf. It
records the command, exact private TMPDIR, and live loopback/namespace proof.
Before unshare, the invoking container creates a fresh per-case scratch
directory under the prepared work; namespace root can write it without
changing the shared host-owned TMPDIR or any of its permissions. It uses the enclosing
materialization runner's existing namespace authority; no NET_ADMIN grant or
other qualification case changes. Product building and dependency fetching
never occur in that isolated supplied-product phase. This case registration
is a required evidence obligation, not a completed three-product qualification
or resolver-family/public-support claim.

Provider accounting adds the fifteen names to the owned-static feature,
records the two modern replacements, removes the deferred names, and refreshes
the callable inventory/disposition/visibility and derived ledger digest.
The frozen AArch64 source baseline is neither executed nor changed.
