#!/usr/bin/env bash
# Prove the owned same-image mimalloc callback preserves application errno,
# and that errno after successful libc calls matches pinned musl.
set -euo pipefail
ulimit -c 0

readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

assert_owned_lifecycle_entries() {
    local library="$1" symbols="$2"

    nm -a "$library" >"$symbols"
    for symbol in __crabc_x86_owned_mimalloc_process_initializer \
        __crabc_x86_owned_mimalloc_process_finalizer; do
        awk -v symbol="$symbol" '
            $3 == symbol { all += 1; if ($2 == "d") local_data += 1 }
            END { exit all == 1 && local_data == 1 ? 0 : 1 }
        ' "$symbols" || {
            printf 'owned mimalloc startup errno: libc lacks one local-data %s entry\n' "$symbol" >&2
            return 1
        }
    done
    if awk '$3 == "mi_process_attach" || $3 == "mi_process_detach" { found = 1 } END { exit found ? 0 : 1 }' "$symbols"; then
        printf 'owned mimalloc startup errno: libc retains a C implicit attach/detach hook\n' >&2
        return 1
    fi
}

# Check the installed bytes and both independently declared bitmap identities.
# The symbol check uses the same Rust-v0 identifier as the product builders.
assert_bitmap_allocator() {
    local dynamic="$1" static="$2" symbols="$3"
    python3 -B - "$ROOT" "$dynamic" "$static" "$symbols" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, sys.argv[1])
sys.path.insert(0, str(Path(sys.argv[1]) / "compat/x86_64"))
from native_arch import native_arch
from scripts.check_symbols import rust_bitmap_symbol

dynamic, static, output = Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
architecture = native_arch()
prefix = "aarch64" if architecture["arch"] == "aarch64" else "x86-64"

def read(path):
    return json.loads(path.read_text())

def identity(manifest, *formats):
    if (manifest.get("schema") != 1 or manifest.get("target") != architecture["target_triple"]
            or manifest.get("format") not in formats):
        raise ValueError("product manifest identity differs")

def check_hash(root, files, name):
    path = root / name
    if files.get(name) != hashlib.sha256(path.read_bytes()).hexdigest():
        raise ValueError(f"manifest does not bind {name}")

def check_symbols(library, output):
    result = subprocess.run(["nm", "-a", str(library)], check=True, capture_output=True, text=True, timeout=20)
    output.write_text(result.stdout)
    symbols = [line.split() for line in result.stdout.splitlines()]
    names = [parts[-1] for parts in symbols if len(parts) >= 2]
    if any(name.startswith(("mi_", "_mi_")) or "mimalloc" in name.lower() for name in names):
        raise ValueError(f"{library} contains a mimalloc symbol or hook")
    if not any(len(parts) >= 2 and parts[-2].upper() != "U" and rust_bitmap_symbol(parts[-1])
               for parts in symbols):
        raise ValueError(f"{library} does not define the bitmap allocator")

try:
    manifest = read(dynamic / "share/crabc/manifest.json")
    identity(manifest, f"crabc-{prefix}-owned-sysroot-v1", f"crabc-{prefix}-owned-dynamic-sysroot-v1")
    files = manifest["files"]
    for name in ("usr/lib/libc.so", "share/crabc/libc-shared.provenance.json"):
        check_hash(dynamic, files, name)
    if read(dynamic / "share/crabc/libc-shared.provenance.json").get("allocator_backend") != "bitmap":
        raise ValueError("shared allocator identity is not bitmap")
    check_symbols(dynamic / "usr/lib/libc.so", output)
    if static:
        root = Path(static)
        manifest = read(root / "share/crabc/manifest.json")
        if "files" in manifest:  # combined product contains the static manifest
            identity(manifest, f"crabc-{prefix}-owned-sysroot-v1")
            check_hash(root, manifest["files"], "share/crabc/static/manifest.json")
            manifest = read(root / "share/crabc/static/manifest.json")
        identity(manifest, f"crabc-{prefix}-owned-static-sysroot-v1")
        if manifest.get("allocator_backend") != "bitmap":
            raise ValueError("static allocator identity is not bitmap")
        for name in ("usr/lib/libc.a", "share/crabc/libc-static.provenance.json"):
            check_hash(root, manifest["installed"]["files"], name)
        provenance = read(root / "share/crabc/libc-static.provenance.json")
        if provenance.get("allocator_backend", {}).get("implementation") != "Crabc Rust bitmap allocator":
            raise ValueError("static allocator provenance is not bitmap")
        check_symbols(root / "usr/lib/libc.a", output.with_name(output.name + ".static"))
except subprocess.CalledProcessError as error:
    raise SystemExit(f"owned startup errno: bitmap identity check failed: {error}\n{error.stderr}")
except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
    raise SystemExit(f"owned startup errno: bitmap identity check failed: {error}")
PY
}

assert_allocator_provider() {
    local backend="$1" dynamic="$2" static="$3" symbols="$4"
    if [ -n "$static" ]; then
        python3 -B - "$static" "$backend" <<'PY' || return 1
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
manifest = json.loads((root / "share/crabc/manifest.json").read_text())
if "files" in manifest:
    manifest = json.loads((root / "share/crabc/static/manifest.json").read_text())
if manifest.get("allocator_backend") == "bitmap" and sys.argv[2] != "bitmap":
    raise SystemExit("owned startup errno: static and dynamic allocator identities differ")
PY
    fi
    case "$backend" in
        native-shadow) ;;
        bitmap) assert_bitmap_allocator "$dynamic" "$static" "$symbols" ;;
        accepted-c|pinned-c-evidence|native)
            assert_owned_lifecycle_entries "$dynamic/usr/lib/libc.so" "$symbols" ;;
        *) printf 'owned startup errno: unknown allocator backend: %s\n' "$backend" >&2; return 1 ;;
    esac
}

# Allow focused tests to exercise the same provider checks without running the
# privileged, full startup and errno matrix.
if [ "${BASH_SOURCE[0]}" != "$0" ]; then
    return
fi

readonly PROBE="$ROOT/compat/x86_64/owned_allocator_startup_errno_probe.c"
readonly LAZY_PROBE="$ROOT/compat/x86_64/owned_mimalloc_lazy_init_probe.c"
readonly SUCCESS_PROBE="$ROOT/compat/x86_64/owned_success_errno_probe.c"
eval "$(python3 -B "$ROOT/compat/x86_64/native_arch.py")"
readonly ORACLE_CC="$oracle"
readonly INTERPRETER=/lib/ld-crabc-${arch}.so.1
readonly CHROOT="$(command -v chroot)"

usage() {
    printf 'usage: %s [--static-sysroot STATIC_SYSROOT] [DYNAMIC_SYSROOT]\n' "$0" >&2
    exit 2
}

provided_static=''
provided_dynamic=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --static-sysroot)
            [ "$#" -ge 2 ] && [ -z "$provided_static" ] && [ -n "$2" ] || usage
            provided_static="$2"
            shift 2
            ;;
        -*) usage ;;
        *)
            [ -z "$provided_dynamic" ] && [ -n "$1" ] || usage
            provided_dynamic="$1"
            shift
            ;;
    esac
done
[ -z "$provided_static" ] || [ -n "$provided_dynamic" ] || usage
if [ -n "$provided_static" ]; then
    provided_static="$(realpath -e "$provided_static")"
fi
if [ -n "$provided_dynamic" ]; then
    provided_dynamic="$(realpath -e "$provided_dynamic")"
fi

python3 -B - "$ROOT" "${TMPDIR:-}" "$provided_static" "$provided_dynamic" <<'PY'
from pathlib import Path
import sys

root, temporary, static, dynamic = map(Path, sys.argv[1:])
if not temporary.is_dir() or temporary.resolve() != temporary or not temporary.is_relative_to(root / '.work'):
    raise SystemExit('owned mimalloc startup errno TMPDIR must be a physical checkout .work directory')
for product, description in ((static, 'static product'), (dynamic, 'dynamic product')):
    if str(product) != '.' and (not product.is_dir() or not product.is_relative_to(root / '.work')):
        raise SystemExit(f'owned mimalloc startup errno {description} must be a checkout .work directory')
PY

readonly work="$(mktemp -d "$TMPDIR/owned-mimalloc-startup-errno.XXXXXX")"
chmod a+rx "$work"
printf 'owned mimalloc startup errno evidence: %s\n' "$work"

readonly receipt_runner=owned-mimalloc-startup-errno
rm -rf "$ROOT/.work/x86_64/reports/native-shadow/$receipt_runner/latest"
receipt_cases=()
receipt_products=()
static_supplied=no
dynamic_supplied=no
[ -z "$provided_static" ] || static_supplied=yes
[ -z "$provided_dynamic" ] || dynamic_supplied=yes
static_backend=absent
dynamic_backend=absent
canonical=no

publish_receipt() {
    local status=$? entry
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        printf '%s\n' "$status" >"$work/runner.status"
        receipt_cases+=("runner=$status:runner.status")
    fi
    if [ "${#receipt_cases[@]}" -gt 0 ] && [ "${#receipt_products[@]}" -gt 0 ]; then
        local -a arguments=(--runner "$receipt_runner" --work "$work" --canonical "$canonical")
        for entry in "${receipt_cases[@]}"; do arguments+=(--case "$entry"); done
        for entry in "${receipt_products[@]}"; do arguments+=(--product "$entry"); done
        arguments+=(--parameter "STATIC_BACKEND=$static_backend"
            --parameter "DYNAMIC_BACKEND=$dynamic_backend"
            --parameter "STATIC_SUPPLIED=$static_supplied"
            --parameter "DYNAMIC_SUPPLIED=$dynamic_supplied")
        python3 -B "$ROOT/compat/x86_64/native_shadow_receipt.py" write "${arguments[@]}" || status=1
        if [ "$status" -eq 0 ] && [ "$canonical" = yes ]; then
            python3 -B "$ROOT/compat/x86_64/owned_mimalloc_startup_errno_receipt.py" || status=1
        fi
    fi
    if [ "$status" -eq 0 ]; then
        printf 'owned mimalloc startup errno: PASS (musl reference; static preinit and dynamic constructor first allocations; constructor and main errno; supplied static ET_EXEC/static-PIE when present; dynamic PIE/non-PIE through kernel and direct loader entry in isolated chroots; retained stdout/stderr/status evidence; errno after successful libc calls, first and warmed, matches the musl transcript in every mode and entry); evidence: %s\n' "$work"
    fi
    exit "$status"
}
trap publish_receipt EXIT

run_captured() {
    local label="$1" status=0
    shift

    timeout 20 "$@" >"$work/$label.stdout" 2>"$work/$label.stderr" || status=$?
    printf '%s\n' "$status" >"$work/$label.status"
    receipt_cases+=("startup-$label=$status:$label.status,$label.stdout,$label.stderr")
    [ "$status" -eq 0 ]
    [ ! -s "$work/$label.stdout" ]
    [ ! -s "$work/$label.stderr" ]
}

run_in_root() {
    local root="$1" label="$2"
    shift 2

    run_captured "$label" env -i PATH=/usr/bin:/bin "$CHROOT" "$root" "$@"
}

# The success-errno differential runs every probe case, first in a fresh
# process and after a warm-up call, inside one isolated root per link mode
# and entry. The root carries the conventional account, hosts and data files
# the cases consume; no TZ, LANG or /etc/localtime is supplied, so the
# default-zone and default-locale paths run too. The whole transcript,
# including each exit status, must equal pinned musl's for the same link
# kind.
populate_success_root() {
    local root="$1"

    mkdir -p "$root/etc" "$root/work" "$root/tmp"
    printf 'root:x:0:0:root:/root:/bin/sh\n' >"$root/etc/passwd"
    printf 'root:x:0:\n' >"$root/etc/group"
    printf '127.0.0.1 localhost\n::1 localhost\n' >"$root/etc/hosts"
    printf 'data\n' >"$root/work/data"
}

success_transcript() {
    local root="$1" label="$2" case_name position status
    shift 2

    : >"$work/success-$label.transcript"
    while IFS= read -r case_name; do
        for position in first later; do
            status=0
            timeout 20 env -i PATH=/usr/bin:/bin "$CHROOT" "$root" "$@" "$case_name" "$position" \
                >"$work/success-$label.stdout" 2>"$work/success-$label.stderr" || status=$?
            [ ! -s "$work/success-$label.stderr" ] || {
                printf 'owned success errno: %s %s %s wrote stderr\n' "$label" "$case_name" "$position" >&2
                return 1
            }
            {
                printf '%s %s status=%s\n' "$case_name" "$position" "$status"
                cat "$work/success-$label.stdout"
            } >>"$work/success-$label.transcript"
        done
    done <"$work/success-cases"
    rm -f "$work/success-$label.stdout" "$work/success-$label.stderr"
    receipt_cases+=("success-$label=0:success-$label.transcript")
}

compare_success_transcript() {
    local oracle="$1" label="$2"

    cmp -s "$work/success-$oracle.transcript" "$work/success-$label.transcript" || {
        printf 'owned success errno: %s differs from musl %s\n' "$label" "$oracle" >&2
        diff "$work/success-$oracle.transcript" "$work/success-$label.transcript" >&2 || true
        return 1
    }
}

run_static_mode() {
    local product="$1" mode="$2" candidate="$work/static-$mode" root="$work/static-$mode-root"

    (cd "$work" && "$product/bin/crabc-cc" "-$mode" \
        --link-receipt "static-$mode.crabc-link.json" "$work/workload.o" -o "$candidate")
    mkdir -p "$root/work"
    cp "$candidate" "$root/work/probe"
    run_in_root "$root" "static-$mode" /work/probe

    (cd "$work" && "$product/bin/crabc-cc" "-$mode" \
        --link-receipt "success-static-$mode.crabc-link.json" "$work/success-workload.o" \
        -o "$work/success-static-$mode")
    root="$work/success-static-$mode-root"
    populate_success_root "$root"
    cp "$work/success-static-$mode" "$root/work/probe"
    success_transcript "$root" "static-$mode" /work/probe
    compare_success_transcript oracle-static "static-$mode"
}

run_dynamic_mode() {
    local product="$1" mode="$2" candidate="$work/dynamic-$mode" entry root

    (cd "$work" && "$product/bin/crabc-cc-dynamic" "--dynamic-$mode" \
        "$work/workload-dynamic.o" -o "$candidate")
    for entry in kernel direct; do
        root="$work/dynamic-$mode-$entry-root"
        mkdir -p "$root/lib" "$root/usr/lib" "$root/work"
        cp "$product/lib/ld-crabc-${arch}.so.1" "$root/lib/ld-crabc-${arch}.so.1"
        cp "$product/usr/lib/libc.so" "$root/usr/lib/libc.so"
        cp "$candidate" "$root/work/probe"
        if [ "$entry" = direct ]; then
            run_in_root "$root" "dynamic-$mode-$entry" "$INTERPRETER" /work/probe
        else
            run_in_root "$root" "dynamic-$mode-$entry" /work/probe
        fi
    done

    (cd "$work" && "$product/bin/crabc-cc-dynamic" "--dynamic-$mode" \
        "$work/success-workload.o" -o "$work/success-dynamic-$mode")
    for entry in kernel direct; do
        root="$work/success-dynamic-$mode-$entry-root"
        populate_success_root "$root"
        mkdir -p "$root/lib" "$root/usr/lib"
        cp "$product/lib/ld-crabc-${arch}.so.1" "$root/lib/ld-crabc-${arch}.so.1"
        cp "$product/usr/lib/libc.so" "$root/usr/lib/libc.so"
        cp "$work/success-dynamic-$mode" "$root/work/probe"
        if [ "$entry" = direct ]; then
            success_transcript "$root" "dynamic-$mode-$entry" "$INTERPRETER" /work/probe
        else
            success_transcript "$root" "dynamic-$mode-$entry" /work/probe
        fi
        compare_success_transcript oracle-dynamic "dynamic-$mode-$entry"
    done
}

run_lazy_probe_matrix() {
    local static_product="$1" dynamic_product="$2" mode entry root probe_mode
    local -a probe_modes=(no-allocation malloc calloc realloc aligned_alloc posix_memalign
        memalign valloc reallocarray strdup strndup race address-space-exhausted address-space-released)

    (cd "$work" && "$dynamic_product/bin/crabc-cc-dynamic" --dynamic-pie -std=c11 -fno-builtin \
        -c "$LAZY_PROBE" -o "$work/lazy-workload.o")
    for mode in static static-pie; do
        (cd "$work" && "$static_product/bin/crabc-cc" "-$mode" \
            --link-receipt "lazy-static-$mode.crabc-link.json" "$work/lazy-workload.o" \
            -o "$work/lazy-static-$mode")
        root="$work/lazy-static-$mode-root"
        mkdir -p "$root/work"
        cp "$work/lazy-static-$mode" "$root/work/probe"
        for probe_mode in "${probe_modes[@]}"; do
            run_in_root "$root" "lazy-static-$mode-$probe_mode" /work/probe "$probe_mode"
        done
    done
    for mode in pie non-pie; do
        (cd "$work" && "$dynamic_product/bin/crabc-cc-dynamic" "--dynamic-$mode" \
            "$work/lazy-workload.o" -o "$work/lazy-dynamic-$mode")
        for entry in kernel direct; do
            root="$work/lazy-dynamic-$mode-$entry-root"
            mkdir -p "$root/lib" "$root/usr/lib" "$root/work"
            cp "$dynamic_product/lib/ld-crabc-${arch}.so.1" "$root/lib/ld-crabc-${arch}.so.1"
            cp "$dynamic_product/usr/lib/libc.so" "$root/usr/lib/libc.so"
            cp "$work/lazy-dynamic-$mode" "$root/work/probe"
            for probe_mode in "${probe_modes[@]}"; do
                if [ "$entry" = direct ]; then
                    run_in_root "$root" "lazy-dynamic-$mode-$entry-$probe_mode" \
                        "$INTERPRETER" /work/probe "$probe_mode"
                else
                    run_in_root "$root" "lazy-dynamic-$mode-$entry-$probe_mode" \
                        /work/probe "$probe_mode"
                fi
            done
        done
        receipt_products+=("program-lazy-dynamic-$mode=$work/lazy-dynamic-$mode")
    done
    receipt_products+=(
        "input-lazy-source=$LAZY_PROBE"
        "input-lazy-object=$work/lazy-workload.o"
    )
    for mode in static static-pie; do
        receipt_products+=(
            "program-lazy-static-$mode=$work/lazy-static-$mode"
            "link-lazy-static-$mode=$work/lazy-static-$mode.crabc-link.json"
        )
    done
}

"$ORACLE_CC" -DCRABC_ALLOCATOR_STARTUP_ERRNO_ORACLE \
    -DCRABC_ALLOCATOR_STARTUP_ERRNO_DYNAMIC "$PROBE" -o "$work/oracle-dynamic"
"$ORACLE_CC" -static -fno-pie -no-pie -DCRABC_ALLOCATOR_STARTUP_ERRNO_ORACLE "$PROBE" \
    -o "$work/oracle-static"
run_captured oracle-dynamic "$work/oracle-dynamic"
run_captured oracle-static "$work/oracle-static"

"$ORACLE_CC" -std=c11 -Wl,--dynamic-linker,/lib/ld-musl-${arch}.so.1 "$SUCCESS_PROBE" \
    -o "$work/success-oracle-dynamic"
"$ORACLE_CC" -std=c11 -static -fno-pie -no-pie "$SUCCESS_PROBE" -o "$work/success-oracle-static"
"$work/success-oracle-static" --list >"$work/success-cases"
[ -s "$work/success-cases" ]
root="$work/success-oracle-static-root"
populate_success_root "$root"
cp "$work/success-oracle-static" "$root/work/probe"
success_transcript "$root" oracle-static /work/probe
root="$work/success-oracle-dynamic-root"
populate_success_root "$root"
mkdir -p "$root/lib"
cp /opt/musl-1.2.6/lib/libc.so "$root/lib/ld-musl-${arch}.so.1"
ln -s ld-musl-${arch}.so.1 "$root/lib/libc.so"
cp "$work/success-oracle-dynamic" "$root/work/probe"
success_transcript "$root" oracle-dynamic /work/probe

if [ -z "$provided_dynamic" ]; then
    python3 -B "$ROOT/scripts/build_x86_64_owned_dynamic_sysroot.py" \
        --allocator-lifecycle-test-audit --output "$work/dynamic-product" >"$work/dynamic-build.json"
    provided_dynamic="$work/dynamic-product"
    python3 -B "$ROOT/scripts/build_x86_64_owned_sysroot.py" \
        --allocator-lifecycle-test-audit --output "$work/static-product" >"$work/static-build.json"
    provided_static="$work/static-product"
fi

# The sealed product driver compiles each startup mode through installed
# headers, retaining the static preinit and dynamic constructor contracts.
"$provided_dynamic/bin/crabc-cc-dynamic" --dynamic-pie -std=c11 -fno-builtin \
    -c "$PROBE" -o "$work/workload.o"
"$provided_dynamic/bin/crabc-cc-dynamic" --dynamic-pie -std=c11 -fno-builtin \
    -DCRABC_ALLOCATOR_STARTUP_ERRNO_DYNAMIC -c "$PROBE" -o "$work/workload-dynamic.o"
"$provided_dynamic/bin/crabc-cc-dynamic" --dynamic-pie -std=c11 -fno-builtin \
    -c "$SUCCESS_PROBE" -o "$work/success-workload.o"
readelf -hW "$work/workload.o" >"$work/workload.header"
readelf -rW "$work/workload.o" >"$work/workload.relocations"

if [ -n "$provided_static" ]; then
    static_backend="$(python3 -B -c 'import json, sys; print(json.load(open(sys.argv[1])).get("allocator_backend", "unknown"))' \
        "$provided_static/share/crabc/manifest.json")"
    for mode in static static-pie; do
        run_static_mode "$provided_static" "$mode"
    done
fi

# The same-image C lifecycle entries belong to the accepted C backend. A
# supplied native-shadow product has no C backend, so only the errno
# observations apply to it.
dynamic_backend="$(python3 -B -c 'import json, sys; print(json.load(open(sys.argv[1])).get("allocator_backend", "unknown"))' \
    "$provided_dynamic/share/crabc/libc-shared.provenance.json")"
assert_allocator_provider "$dynamic_backend" "$provided_dynamic" "$provided_static" "$work/dynamic-symbols.txt"
for mode in pie non-pie; do
    run_dynamic_mode "$provided_dynamic" "$mode"
done

# The lazy first-allocation and race observations need the audit-only phase
# and init-count seam from the accepted C backend. Supplied native-shadow or
# non-audit products keep the errno-only behavior above.
static_audit=no
if [ -n "$provided_static" ] && python3 -B -c \
    'import json, sys; raise SystemExit(0 if json.load(open(sys.argv[1])).get("allocator_lifecycle_test_audit") is True else 1)' \
    "$provided_static/share/crabc/manifest.json"; then
    static_audit=yes
fi
dynamic_audit=no
if python3 -B -c \
    'import json, sys; raise SystemExit(0 if json.load(open(sys.argv[1])).get("allocator_lifecycle_test_audit") is True else 1)' \
    "$provided_dynamic/share/crabc/libc-shared.provenance.json"; then
    dynamic_audit=yes
fi
if [ "$dynamic_backend" != native-shadow ] && [ "$static_audit" = yes ] && [ "$dynamic_audit" = yes ]; then
    run_lazy_probe_matrix "$provided_static" "$provided_dynamic"
fi

receipt_products+=(
    "input-startup-source=$PROBE"
    "input-success-source=$SUCCESS_PROBE"
    "input-startup-object=$work/workload.o"
    "input-startup-dynamic-object=$work/workload-dynamic.o"
    "input-success-object=$work/success-workload.o"
    "input-success-cases=$work/success-cases"
    "input-passwd=$work/success-oracle-static-root/etc/passwd"
    "input-group=$work/success-oracle-static-root/etc/group"
    "input-hosts=$work/success-oracle-static-root/etc/hosts"
    "input-data=$work/success-oracle-static-root/work/data"
    "input-dynamic-manifest=$provided_dynamic/share/crabc/manifest.json"
    "input-dynamic-libc-provenance=$provided_dynamic/share/crabc/libc-shared.provenance.json"
    "input-dynamic-loader-provenance=$provided_dynamic/share/crabc/loader.provenance.json"
    "input-dynamic-libc=$provided_dynamic/usr/lib/libc.so"
    "input-dynamic-loader=$provided_dynamic/lib/ld-crabc-${arch}.so.1"
    "program-startup-oracle-static=$work/oracle-static"
    "program-startup-oracle-dynamic=$work/oracle-dynamic"
    "program-success-oracle-static=$work/success-oracle-static"
    "program-success-oracle-dynamic=$work/success-oracle-dynamic"
)
if [ -n "$provided_static" ]; then
    receipt_products+=(
        "input-static-manifest=$provided_static/share/crabc/manifest.json"
        "input-static-libc-provenance=$provided_static/share/crabc/libc-static.provenance.json"
        "input-static-libc=$provided_static/usr/lib/libc.a"
    )
    for mode in static static-pie; do
        receipt_products+=(
            "program-startup-static-$mode=$work/static-$mode"
            "program-success-static-$mode=$work/success-static-$mode"
            "link-static-$mode=$work/static-$mode.crabc-link.json"
            "link-success-static-$mode=$work/success-static-$mode.crabc-link.json"
        )
    done
fi
for mode in pie non-pie; do
    for entry in kernel direct; do
        receipt_products+=(
            "program-startup-dynamic-$mode-$entry=$work/dynamic-$mode"
            "program-success-dynamic-$mode-$entry=$work/success-dynamic-$mode"
        )
    done
done
if [ "$static_supplied" = yes ] && [ "$dynamic_supplied" = yes ] &&
    [ "$static_backend" = native-shadow ] && [ "$dynamic_backend" = native-shadow ]; then
    canonical=yes
fi
