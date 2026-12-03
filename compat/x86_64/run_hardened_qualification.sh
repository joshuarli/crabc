#!/bin/sh
set -eu
root=$(CDPATH='' cd "$(dirname "$0")/../.." && pwd)
[ "$#" -eq 1 ] || exit 2
case "${TMPDIR:-}" in "$root"/.work/*) ;; *) exit 2;; esac
compatibility=$1
case "$compatibility" in "$root"/.work/*) ;; *) exit 2;; esac
work=$(mktemp -d "$TMPDIR/hardened-qualification.XXXXXX")
static=$work/static
dynamic=$work/dynamic
helper=$root/compat/x86_64/hardened_qualification_backend.py
architecture=$(python3 -B "$helper" architecture)
backend=$(python3 -B "$helper" select "$compatibility")

fail_with_status() {
    status=$1
    case "$status" in
        130) trap - INT; kill -INT "$$" ;;
        143) trap - TERM; kill -TERM "$$" ;;
    esac
    exit "$status"
}

build_product() {
    builder=$1
    output=$2
    log=$3
    set -- --profile release --hardening-profile hardened --output "$output"
    if [ "$architecture" = aarch64 ]; then set -- "$@" --architecture aarch64; fi
    if [ "$backend" = mallocng ]; then set -- "$@" --allocator-backend mallocng; fi
    if python3 -B "$root/scripts/$builder" "$@" >"$log" 2>&1; then
        :
    else
        status=$?
        cat "$log" >&2 || :
        fail_with_status "$status"
    fi
}

build_product build_x86_64_owned_sysroot.py "$static" "$work/static.log"
build_product build_x86_64_owned_dynamic_sysroot.py "$dynamic" "$work/dynamic.log"
verify_products() {
    python3 -B "$helper" verify "$static" "$dynamic" "$compatibility" "$backend"
}

verify_products >/dev/null
if CRABC_CRT_X86_64_EVIDENCE=native CRABC_CRT_X86_64_EVIDENCE_SLICE=static-pie python3 -B "$root/crt/tests/test_x86_64_static_pie.py" \
    X86_64StaticPieTests.test_hardened_static_pie_rejects_executable_or_missing_stack_and_wx_load \
    X86_64StaticPieTests.test_hardened_static_pie_bootstrap_executes_and_rejects_unknown_relocations \
    X86_64StaticPieTests.test_static_pie_bootstrap_executes_and_rejects_unknown_relocations \
    >"$work/static-pie-tests.log" 2>&1; then
    :
else
    status=$?
    cat "$work/static-pie-tests.log" >&2 || :
    fail_with_status "$status"
fi
"$root/compat/x86_64/run_hardened_entry.sh" "$dynamic" "$static" "$compatibility"
verify_products
printf 'hardened runtime: PASS\n'
