#!/usr/bin/env bash
# Installed-product evidence for dependency lifecycle ordering.
set -euo pipefail
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$(dirname "${BASH_SOURCE[0]}")/native_build_environment.sh"
eval "$(python3 -B "$ROOT/compat/x86_64/native_arch.py")"
readonly PRODUCT="${1:?usage: $0 DYNAMIC-SYSROOT}"
readonly FIXTURES="$ROOT/compat/x86_64"
readonly MUSL_LOADER="/opt/musl-1.2.6/lib/ld-musl-$arch.so.1"
readonly MUSL_LIBC="/opt/musl-1.2.6/lib/libc.so"
readonly ORACLE_CC="$oracle"

[ "$(uname -s)" = Linux ]
[ -d "$PRODUCT" ] || { printf 'ERROR: installed product missing: %s\n' "$PRODUCT" >&2; exit 2; }
case "${TMPDIR:-}" in "$ROOT"/.work/*) ;; *) exit 2 ;; esac
bash "$FIXTURES/run_musl_oracle.sh" >/dev/null
work="$(mktemp -d "$TMPDIR/general-loader-lifecycle-product.XXXXXX")"
printf 'evidence: %s\n' "$work"

root="$work/root"
oracle_root="$work/oracle-root"
fixtures="$root/fixtures"
oracle_fixtures="$oracle_root/fixtures"
cp -a "$PRODUCT" "$root"
mkdir -p "$fixtures" "$oracle_root/lib" "$oracle_root/usr/lib" "$oracle_fixtures"
cp "$MUSL_LOADER" "$oracle_root/lib/ld-musl-$arch.so.1"
cp "$MUSL_LIBC" "$oracle_root/usr/lib/libc.so"
mkdir -p "$oracle_root/opt/musl-1.2.6/lib"
cp "$MUSL_LOADER" "$oracle_root/opt/musl-1.2.6/lib/ld-musl-$arch.so.1"
chmod 0755 "$oracle_root/lib/ld-musl-$arch.so.1" "$oracle_root/usr/lib/libc.so" \
    "$oracle_root/opt/musl-1.2.6/lib/ld-musl-$arch.so.1"

loader="$root/lib/ld-crabc-$arch.so.1"
readelf -hW "$loader" | grep -F 'DYN' >/dev/null
if readelf -dW "$loader" | grep -E '\(NEEDED\)|\(INTERP\)' >/dev/null \
    || readelf -lW "$loader" | grep ' INTERP ' >/dev/null \
    || readelf --dyn-syms -W "$loader" | grep 'process_finalizer' >/dev/null; then
    printf '%s\n' 'ERROR: installed loader escaped the owned bootstrap boundary' >&2
    exit 1
fi

build_node() {
    local node="$1" base="$2" anchor="$3"
    shift 3
    cc -fPIC -shared -nostdlib -Wl,--hash-style=sysv -Wl,-z,now \
        -Wl,-soname,"$node.so" -Wl,-init,legacy_init -Wl,-fini,legacy_fini \
        -Wl,-rpath,/fixtures -DTAG_BASE="$base" -DANCHOR="$anchor" \
        "$FIXTURES/general_loader_lifecycle_dso.c" "$@" -o "$fixtures/$node.so"
}
build_node shared 65 dependency_anchor
build_node left 71 left_anchor -DHAS_DEPENDENCY -L"$fixtures" -Wl,--no-as-needed -l:shared.so
build_node right 77 right_anchor -DHAS_DEPENDENCY -L"$fixtures" -Wl,--no-as-needed -l:shared.so

cc -O2 -fPIE -c "$FIXTURES/general_loader_lifecycle_main.c" -o "$work/main.o"
build_applications() {
    local first="$1" second="$2"
    local -a attach=()
    if [ "$arch" = x86_64 ]; then attach=("$PRODUCT/usr/lib/crabc-dynamic-attach.o"); fi
    cp -a "$fixtures/." "$oracle_fixtures/"
    cc -nostdlib -fPIE -pie -Wl,--hash-style=sysv -Wl,-z,now -Wl,-E \
        -Wl,--dynamic-linker,/lib/ld-crabc-$arch.so.1 -Wl,-rpath,/fixtures \
        -Wl,-rpath-link,"$fixtures" \
        "$PRODUCT/usr/lib/Scrt1.o" "$PRODUCT/usr/lib/crti.o" "$work/main.o" \
        "${attach[@]}" -L"$PRODUCT/usr/lib" -lc \
        "$PRODUCT/usr/lib/libcrabc-builtins.a" "$PRODUCT/usr/lib/crtn.o" \
        -L"$fixtures" -Wl,--no-as-needed -l:"$first.so" -l:"$second.so" \
        -o "$fixtures/candidate"
    "$ORACLE_CC" -fPIE -pie -Wl,-E -Wl,-rpath,/fixtures "$work/main.o" -L"$fixtures" \
        -Wl,--no-as-needed -l:"$first.so" -l:"$second.so" -o "$work/oracle"
    cp "$fixtures/candidate" "$oracle_fixtures/candidate"
    cp "$work/oracle" "$oracle_fixtures/oracle"
}
run_case() {
    local expected="$1" first="$2" second="$3"
    build_applications "$first" "$second"
    local actual oracle
    actual="$(chroot "$root" /fixtures/candidate)"
    oracle="$(chroot "$oracle_root" /fixtures/oracle)"
    [ "$actual" = "$expected" ] || {
        printf 'ERROR: candidate lifecycle order drifted: %s\n' "$actual" >&2
        exit 1
    }
    local expected_oracle="$expected"
    # Pinned musl aarch64 defines NO_LEGACY_INITFINI in arch/aarch64/reloc.h.
    if [ "$arch" = aarch64 ]; then
        expected_oracle="$(printf '%s' "$expected" | tr -d 'AGMFLR')"
    fi
    [ "$oracle" = "$expected_oracle" ] || {
        printf 'ERROR: candidate lifecycle order differs from musl: candidate=%s musl=%s\n' \
            "$actual" "$oracle" >&2
        exit 1
    }
    printf '%s\n' "$actual" >"$work/lifecycle-$(basename "$first")-first.txt"
}
run_case 'ABCGHIMNO!QPRKJLEDF' left right
run_case 'ABCMNOGHI!KJLQPREDF' right left

expect_rejected() {
    local status output expected matched=0
    set +e
    output="$(chroot "$root" /fixtures/candidate 2>&1)"
    status=$?
    set -e
    for expected in "$@"; do
        if grep -Fx "$expected" <<<"$output" >/dev/null; then matched=1; break; fi
    done
    [ "$status" -eq 127 ] && [ "$matched" -eq 1 ] || {
        printf 'ERROR: malformed lifecycle input did not fail closed: status=%s output=%q expected=%s\n' \
            "$status" "$output" "$*" >&2
        exit 1
    }
}
left_rejected='Error loading shared library left.so: Exec format error (needed by /fixtures/candidate)'
for malformed in ZERO DATA; do
    build_node left 71 left_anchor -DHAS_DEPENDENCY -D"BAD_FINI_$malformed" \
        -L"$fixtures" -Wl,--no-as-needed -l:shared.so
    build_applications left right
    expect_rejected ctorplan
done
build_node left 71 left_anchor -DHAS_DEPENDENCY -DBAD_LEGACY_FINI \
    -L"$fixtures" -Wl,--no-as-needed -l:shared.so
build_applications left right
expect_rejected "$left_rejected" ctorplan
build_node left 71 left_anchor -DHAS_DEPENDENCY -L"$fixtures" -Wl,--no-as-needed -l:shared.so
cp "$fixtures/left.so" "$work/left-valid.so"
for malformed in unpaired zero-size oversized unaligned outside-load unreadable; do
    python3 "$FIXTURES/general_loader_lifecycle_malformed.py" \
        "$work/left-valid.so" "$fixtures/left.so" "$malformed"
    expect_rejected "$left_rejected" ctorplan
done
# A library's constructor entry can name a function that the program provides.
# musl runs that one, for a library that was there from the start and for one
# that is opened late.
"$ORACLE_CC" -DLIBRARY -fPIC -shared "$FIXTURES/ldso_interposed_constructor.c" \
    -Wl,-soname,libinterposed.so -o "$oracle_fixtures/libinterposed.so"
cp "$oracle_fixtures/libinterposed.so" "$fixtures/"
readelf -rW "$fixtures/libinterposed.so" | grep interposed_init >/dev/null
for variant in linked opened plain; do
    flags=() libraries=()
    [ "$variant" = plain ] || flags=(-DINTERPOSE -Wl,-E)
    [ "$variant" != linked ] ||
        libraries=(-Wl,--no-as-needed -Wl,-rpath,/fixtures "$fixtures/libinterposed.so")
    "$ORACLE_CC" "${flags[@]}" -fPIE -pie "$FIXTURES/ldso_interposed_constructor.c" \
        "${libraries[@]}" -o "$oracle_fixtures/interposed-$variant"
    cp "$oracle_fixtures/interposed-$variant" "$fixtures/"
    expected="$(chroot "$oracle_root" "/fixtures/interposed-$variant")"
    [ "$(grep -c 'program init' <<<"$expected")" -eq "$([ "$variant" = plain ] && echo 0 || echo 2)" ]
    [ "$(chroot "$root" "/lib/ld-crabc-$arch.so.1" "/fixtures/interposed-$variant")" = "$expected" ]
done
# A program without a single DT_NEEDED entry still starts, with its own
# relocations and TLS image done.
cc -O2 -fPIE -ftls-model=initial-exec -c "$FIXTURES/ldso_no_library_main.c" -o "$work/no-library.o"
cc -O2 -fPIE -c "$FIXTURES/ldso_initial_graph_start.S" -o "$work/no-library-start.o"
link_no_library() {
    cc -nostdlib -fPIE -pie -Wl,--no-relax -Wl,--dynamic-linker,"$1" \
        "$work/no-library-start.o" "$work/no-library.o" -o "$2"
    if readelf -dW "$2" | grep '(NEEDED)' >/dev/null; then
        printf '%s\n' 'ERROR: the program without libraries needs one' >&2
        exit 1
    fi
}
link_no_library "/lib/ld-crabc-$arch.so.1" "$fixtures/no-library"
link_no_library "/lib/ld-musl-$arch.so.1" "$oracle_fixtures/no-library"
[ "$(chroot "$oracle_root" /fixtures/no-library x)" = 'no library' ]
[ "$(chroot "$root" /fixtures/no-library x)" = 'no library' ]
[ "$(chroot "$root" "/lib/ld-crabc-$arch.so.1" /fixtures/no-library x)" = 'no library' ]
# The list holds the interpreter alone, as musl's does.
[ "$(chroot "$oracle_root" "/lib/ld-musl-$arch.so.1" --list /fixtures/no-library | wc -l)" -eq 1 ]
[ "$(chroot "$root" "/lib/ld-crabc-$arch.so.1" --list /fixtures/no-library | wc -l)" -eq 1 ]
# A program with its own entry point never calls __libc_start_main. The loader
# makes libc ready for it, and leaves out the library's constructor, as musl's
# does.
"$ORACLE_CC" -O2 -fPIE -c "$FIXTURES/ldso_own_entry_main.c" -o "$work/own-entry.o"
link_own_entry() {
    cc -nostdlib -fPIE -pie -Wl,-E -Wl,--dynamic-linker,"$1" -Wl,-rpath,/fixtures \
        "$work/own-entry.o" -L"$fixtures" -Wl,--no-as-needed -l:shared.so \
        -L"$2" -l:libc.so -o "$3"
}
link_own_entry "/lib/ld-crabc-$arch.so.1" "$PRODUCT/usr/lib" "$fixtures/own-entry"
link_own_entry "/lib/ld-musl-$arch.so.1" "${MUSL_LIBC%/*}" "$oracle_fixtures/own-entry"
own_entry="$(OWN_ENTRY=yes chroot "$oracle_root" /fixtures/own-entry x)"
[ "$own_entry" = $'own entry\nexit handler' ]
[ "$(OWN_ENTRY=yes chroot "$oracle_root" "/lib/ld-musl-$arch.so.1" /fixtures/own-entry x)" = "$own_entry" ]
[ "$(OWN_ENTRY=yes chroot "$root" /fixtures/own-entry x)" = "$own_entry" ]
[ "$(OWN_ENTRY=yes chroot "$root" "/lib/ld-crabc-$arch.so.1" /fixtures/own-entry x)" = "$own_entry" ]
printf '%s\n' 'installed dependency lifecycle: PASS (musl differential order, malformed metadata rejection, a program without libraries, one with its own entry)'
