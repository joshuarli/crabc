#!/usr/bin/env bash
# Compare a source-built two-generation dlopen TLS workload with pinned musl.
set -euo pipefail
ulimit -c 0
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[ "$#" -eq 1 ] || { printf 'usage: %s DYNAMIC-SYSROOT\n' "$0" >&2; exit 2; }
readonly installed="$1"
python3 -B - "$ROOT" "${TMPDIR:-}" "$installed" <<'PY'
from pathlib import Path
import sys
root, temporary, installed = map(Path, sys.argv[1:])
if not temporary.is_dir() or temporary.resolve() != temporary or not temporary.is_relative_to(root / '.work'):
    raise SystemExit('runtime TLS TMPDIR must be a physical checkout .work directory')
if not installed.is_dir() or installed.resolve() != installed or not installed.is_relative_to(root / '.work'):
    raise SystemExit('runtime TLS product must be a physical checkout .work directory')
PY
work="$(mktemp -d "$TMPDIR/owned-loader-runtime-tls.XXXXXX")"
readonly work
chmod 0755 "$work"
trap 'printf "owned loader runtime TLS: FAIL; evidence: %s\n" "$work" >&2' ERR
readonly driver="$installed/bin/crabc-cc-dynamic"
eval "$(python3 -B "$ROOT/compat/x86_64/native_arch.py")"
readonly oracle_cc="$oracle"
readonly interpreter="/lib/ld-crabc-${arch}.so.1"
# Both ways a compiler can reach a thread variable: a __tls_get_addr call and a
# TLS descriptor. The driver builds with its compiler's own choice and takes no
# flag for the other.
if [ "$arch" = aarch64 ]; then
    dialects=('desc R_AARCH64_TLSDESC' 'trad R_AARCH64_(TLS_DTPMOD|TLS_DTPREL)')
else
    dialects=('gnu R_X86_64_(DTPMOD64|DTPOFF64|TLSGD)' 'gnu2 R_X86_64_TLSDESC')
fi
readonly driver_dialect="${dialects[0]%% *}"
readonly source="$ROOT/compat/x86_64"
for entry in "${dialects[@]}"; do
    read -r dialect tls_relocation <<<"$entry"
    case="$work/$dialect"
    mkdir -p "$case/oracle"
    for row in 'one 101' 'two 202'; do
        read -r name seed <<<"$row"
        # The plugin needs no library, so both loaders can take the same file.
        "$oracle_cc" -fPIC -shared -nostdlib "-mtls-dialect=$dialect" -DTLS_SEED="$seed" \
            "$source/owned_loader_runtime_tls_plugin.c" \
            -Wl,-z,now,-soname,"libowned-runtime-tls-$name.so" \
            -o "$case/oracle/libowned-runtime-tls-$name.so"
        if [ "$dialect" = "$driver_dialect" ]; then
            "$driver" --dynamic-shared-object -DTLS_SEED="$seed" \
                "$source/owned_loader_runtime_tls_plugin.c" -o "$case/libowned-runtime-tls-$name.so"
        else
            cp "$case/oracle/libowned-runtime-tls-$name.so" "$case/"
        fi
        readelf -rW "$case/libowned-runtime-tls-$name.so" >"$case/$name.relocations"
        grep -Eq "$tls_relocation" "$case/$name.relocations"
        readelf -Ws "$case/libowned-runtime-tls-$name.so" >"$case/$name.symbols"
        awk '$4 == "TLS" && $7 != "UND" && $8 == "tls_value" { found = 1 }
            END { exit !found }' "$case/$name.symbols"
        readelf -lW "$case/libowned-runtime-tls-$name.so" >"$case/$name.segments"
        grep -Eq ' TLS ' "$case/$name.segments"
    done
    # 200 libraries without a thread variable.
    printf 'int plain(void) { return 1; }\n' >"$case/plain.c"
    "$oracle_cc" -fPIC -shared -nostdlib "$case/plain.c" -Wl,-z,now -o "$case/plain.so"
    cp -a "$installed" "$case/execution-root"
    mkdir "$case/execution-root/plain"
    for ((index = 0; index < 200; index++)); do cp "$case/plain.so" "$case/execution-root/plain/$index.so"; done
    cp "$case"/libowned-runtime-tls-*.so "$case/execution-root/usr/lib/"
    for mode in --dynamic-pie --dynamic-non-pie; do
        name="consumer${mode#--dynamic}"
        case "$mode" in --dynamic-pie) oracle_flags=(-fPIE -pie) ;; *) oracle_flags=(-fno-pie -no-pie) ;; esac
        "$driver" "$mode" "$source/owned_loader_runtime_tls_main.c" -o "$case/$name"
        "$oracle_cc" "${oracle_flags[@]}" "$source/owned_loader_runtime_tls_main.c" \
            -ldl -pthread -o "$case/oracle/$name"
        readelf -lW "$case/$name" >"$case/$name.segments"
        grep -Fq "$interpreter" "$case/$name.segments"
        cp "$case/$name" "$case/execution-root/$name"
        candidate=0 oracle=0
        PLAIN_LIBRARIES=/plain timeout 30 chroot "$case/execution-root" "/$name" >"$case/$name.candidate.stdout" \
            2>"$case/$name.candidate.stderr" || candidate=$?
        PLAIN_LIBRARIES="$case/execution-root/plain" LD_LIBRARY_PATH="$case/oracle" timeout 30 "$case/oracle/$name" \
            >"$case/$name.oracle.stdout" 2>"$case/$name.oracle.stderr" || oracle=$?
        if [ "$candidate" -ne 0 ] || [ "$oracle" -ne 0 ] ||
           ! cmp -s "$case/$name.oracle.stdout" "$case/$name.candidate.stdout" ||
           [ -s "$case/$name.candidate.stderr" ]; then
            printf 'runtime TLS %s %s: candidate=%s oracle=%s\n' "$dialect" "$mode" "$candidate" "$oracle" >&2
            cat "$case/$name.candidate.stderr" "$case/$name.oracle.stderr" >&2
            diff -u "$case/$name.oracle.stdout" "$case/$name.candidate.stdout" >&2 || true
            false
        fi
    done
done
printf 'owned loader runtime TLS: PASS (musl differential, both TLS dialects, PIE and non-PIE); evidence: %s\n' "$work"
