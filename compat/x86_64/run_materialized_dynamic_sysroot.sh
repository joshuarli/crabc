#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0
readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "$(uname -sm)" in
    'Linux x86_64') native_arch=x86_64 ;;
    'Linux aarch64') native_arch=aarch64 ;;
    *) exit 1 ;;
esac
readonly native_arch
supplied=0
explicit_work=0
resumed=0
action=full
allocator_backend=accepted-c
case_product=
case_name=
usage='[--work NEW_DIR [--prepare] [--allocator-backend accepted-c|native-shadow|bitmap] | --resume WORK --next | --resume WORK --case PRODUCT CASE | --resume WORK --finish | --supplied-work WORK]'
case "$#" in
    0) ;;
    2) if [ "$1" = --work ] && [ -n "$2" ]; then
           explicit_work=1
       elif [ "$1" = --supplied-work ] && [ -n "$2" ]; then
           supplied=1
       else
           printf 'usage: %s %s\n' "$0" "$usage" >&2; exit 2
       fi ;;
    3) if [ "$1" = --work ] && [ -n "$2" ] && [ "$3" = --prepare ]; then
           explicit_work=1
           action=prepare
       elif [ "$1" = --resume ] && [ -n "$2" ]; then
           resumed=1
           case "$3" in
               --next) action=next ;;
               --finish) action=finish ;;
               *) printf 'usage: %s %s\n' "$0" "$usage" >&2; exit 2 ;;
           esac
       else
           printf 'usage: %s %s\n' "$0" "$usage" >&2; exit 2
       fi ;;
    4) if [ "$1" = --work ] && [ -n "$2" ] && [ "$3" = --allocator-backend ]; then
           explicit_work=1
           allocator_backend="$4"
       else
           printf 'usage: %s %s\n' "$0" "$usage" >&2; exit 2
       fi ;;
    5) if [ "$1" = --work ] && [ -n "$2" ] && [ "$3" = --prepare ] && [ "$4" = --allocator-backend ]; then
           explicit_work=1
           action=prepare
           allocator_backend="$5"
       elif [ "$1" = --resume ] && [ -n "$2" ] && [ "$3" = --case ] && [ -n "$4" ] && [ -n "$5" ]; then
           resumed=1
           action=case
           case_product="$4"
           case_name="$5"
       else
           printf 'usage: %s %s\n' "$0" "$usage" >&2; exit 2
       fi ;;
    *) printf 'usage: %s %s\n' "$0" "$usage" >&2; exit 2 ;;
esac
case "$allocator_backend" in
    accepted-c|native-shadow|bitmap) ;;
    *) printf 'unsupported materialized dynamic allocator backend: %s\n' "$allocator_backend" >&2; exit 2 ;;
esac
if [ "$native_arch" = aarch64 ] && [ "$allocator_backend" = bitmap ]; then
    printf 'materialized dynamic bitmap allocator is not supported on aarch64\n' >&2
    exit 2
fi
readonly supplied explicit_work resumed action allocator_backend case_product case_name
python3 -B - "$ROOT" "${TMPDIR:-}" <<'PY'
from pathlib import Path
import sys
root, temporary = map(Path, sys.argv[1:])
if not temporary.is_dir() or temporary.resolve() != temporary or not temporary.is_relative_to(root / '.work'):
    raise SystemExit('materialized dynamic TMPDIR must be a physical checkout .work directory')
PY
if [ "$supplied" -eq 1 ]; then
    python3 -B - "$ROOT" "$2" <<'PY'
from pathlib import Path
import sys
root, work = Path(sys.argv[1]), Path(sys.argv[2])
if not work.is_absolute() or not work.is_dir() or work.resolve() != work or not work.is_relative_to(root / '.work'):
    raise SystemExit('materialized dynamic supplied work must be a physical checkout .work directory')
for name in ('installed', 'second', 'extracted'):
    if not (work / name).is_dir() or (work / name).is_symlink():
        raise SystemExit(f'materialized dynamic supplied work lacks the {name} tree')
for name in ('runtime.tar', 'second-runtime.tar'):
    if not (work / name).is_file() or (work / name).is_symlink():
        raise SystemExit(f'materialized dynamic supplied work lacks {name}')
for name in ('qualification-prepare.json', 'qualification-cases', 'qualification.json', 'expected.stdout'):
    if (work / name).exists() or (work / name).is_symlink():
        raise SystemExit(f'materialized dynamic supplied work already holds {name}')
PY
    work="$2"
elif [ "$resumed" -eq 1 ]; then
    python3 -B - "$ROOT" "$2" <<'PY'
from pathlib import Path
import sys
root, work = map(Path, sys.argv[1:])
if not work.is_absolute() or not work.is_dir() or work.is_symlink() or work.resolve() != work or not work.is_relative_to(root / '.work'):
    raise SystemExit('materialized dynamic resume work must be a physical checkout .work directory')
PY
    work="$2"
elif [ "$explicit_work" -eq 1 ]; then
    python3 -B - "$ROOT" "$2" <<'PY'
from pathlib import Path
import sys

root, work = map(Path, sys.argv[1:])
boundary = root / '.work'
if (not work.is_absolute() or work == boundary or not work.is_relative_to(boundary)
        or work.exists() or work.is_symlink() or not work.parent.is_dir()
        or work.parent.resolve(strict=True) != work.parent or work.resolve() != work):
    raise SystemExit('materialized dynamic --work must be a new physical checkout .work directory')
try:
    work.mkdir()
except OSError as error:
    raise SystemExit(f'materialized dynamic --work cannot be created: {error}') from error
PY
    work="$2"
else
    work="$(mktemp -d "$TMPDIR/materialized-dynamic.XXXXXX")"
fi
readonly work
if [ "$resumed" -eq 1 ]; then
    python3 -B - "$ROOT" "$work" <<'PY'
from pathlib import Path
import sys
root, work = map(Path, sys.argv[1:])
for path in (work / 'qualification-scratch', work / 'qualification-scratch/tmp'):
    if not path.is_dir() or path.is_symlink() or path.resolve() != path or not path.is_relative_to(root / '.work'):
        raise SystemExit('materialized dynamic resume work lacks physical retained case scratch')
PY
    export CRABC_WORK_DIR="$work/qualification-scratch"
    export TMPDIR="$work/qualification-scratch/tmp"
    case "$action" in
        next)
            python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" run-next --work "$work"
            ;;
        case)
            python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" run-resumed \
                --work "$work" --product "$case_product" --case "$case_name"
            ;;
        finish)
            python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" finish --work "$work"
            ;;
    esac
    exit 0
fi
check_spawn_interposition() {
    local installed="$1" execution_root="$2" name="$3"
    "$installed/bin/crabc-cc-dynamic" --dynamic-pie -DCRABC_SPAWN_ELF_INTERPOSITION \
        "$ROOT/compat/x86_64/owned_spawn_interposition_probe.c" -o "$work/$name"
    readelf --dyn-syms -W "$work/$name" >"$work/$name.symbols"
    for symbol in memcpy memset; do
        awk -v name="$symbol" '$5 == "GLOBAL" && $6 == "DEFAULT" && $7 != "UND" && $8 == name { found = 1 }
            END { exit !found }' "$work/$name.symbols"
    done
    [ -d "$execution_root/bin" ]
    cp "$work/$name" "$execution_root/spawn-interposition"
    cp "$work/$name" "$execution_root/bin/true"
    timeout 20 chroot "$execution_root" /spawn-interposition >"$work/$name.stdout"
    [ ! -s "$work/$name.stdout" ]
}

check_non_pie() {
    local installed_root="$1" execution_root="$2" dependency="$3" name="$4"
    "$installed_root/bin/crabc-cc-dynamic" --dynamic-non-pie "$ROOT/compat/x86_64/owned_dynamic_consumer.c" \
        --application-dso "$dependency" -o "$work/$name" || return 1
    readelf -hW "$work/$name" >"$work/$name.header" || return 1
    grep -Eq 'Type: +EXEC' "$work/$name.header" || return 1
    readelf -lW "$work/$name" >"$work/$name.segments" || return 1
    grep -Fq "/lib/ld-crabc-$native_arch.so.1" "$work/$name.segments" || return 1
    cp "$work/$name" "$execution_root/non-pie" || return 1
    timeout 20 chroot "$execution_root" /non-pie >"$work/$name.stdout" || return 1
    cmp "$work/expected.stdout" "$work/$name.stdout" || return 1
}
if [ "$native_arch" = x86_64 ]; then
    python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" prepare --work "$work"
fi
/usr/local/bin/crabc-$native_arch-musl-gcc -fPIC -shared "$ROOT/compat/x86_64/owned_dynamic_dependency.c" \
    -Wl,-soname,liboracle-dependency.so -o "$work/liboracle-dependency.so"
/usr/local/bin/crabc-$native_arch-musl-gcc -fPIE -pie "$ROOT/compat/x86_64/owned_dynamic_consumer.c" \
    -L"$work" -Wl,-rpath,"$work" -l:liboracle-dependency.so -o "$work/oracle"
timeout 20 "$work/oracle" >"$work/oracle.stdout"
check_basic_product() {
    local product="$1" label="$2"
    local driver="$product/bin/crabc-cc-dynamic"
    local dependency="$work/lib$label.so"
    local consumer="$work/$label-consumer"
    local execution_root="$work/$label-execution-root"
    "$driver" --dynamic-shared-object "$ROOT/compat/x86_64/owned_dynamic_dependency.c" -o "$dependency"
    "$driver" --dynamic-pie "$ROOT/compat/x86_64/owned_dynamic_consumer.c" \
        --application-dso "$dependency" -o "$consumer"
    for artifact in "$product/lib/ld-crabc-$native_arch.so.1" "$product/usr/lib/libc.so"; do
        readelf -dW "$artifact" >"$work/$label-$(basename "$artifact").dynamic.txt"
        ! grep -E '\(NEEDED\)|\(TEXTREL\)' "$work/$label-$(basename "$artifact").dynamic.txt"
    done
    readelf -lW "$consumer" >"$consumer.segments.txt"
    grep -Fq "/lib/ld-crabc-$native_arch.so.1" "$consumer.segments.txt"
    cp -a "$product" "$execution_root"
    mkdir "$execution_root/tmp"
    cp "$consumer" "$execution_root/consumer"
    cp "$dependency" "$execution_root/usr/lib/$(basename "$dependency")"
    timeout 20 chroot "$execution_root" /consumer >"$consumer.stdout"
    cmp "$work/expected.stdout" "$consumer.stdout"
    cmp "$work/oracle.stdout" "$consumer.stdout"
    check_spawn_interposition "$product" "$execution_root" "spawn-$label"
    if [ "$native_arch" = aarch64 ]; then
        check_non_pie "$product" "$execution_root" "$dependency" "non-pie-$label" || { basic_failure=1; basic_label_failure=1; }
    else
        check_non_pie "$product" "$execution_root" "$dependency" "non-pie-$label"
    fi
}

check_runtime_suites() {
    local label="$1" stop="$2" cases runtime_case failures=0
    cases="$(python3 -B - "$ROOT" <<'PYTHON'
import sys
sys.path.insert(0, sys.argv[1] + '/compat/x86_64')
from owned_dynamic_qualification import CASES
cases = list(CASES)
cases.remove('package-corpus')
print('\n'.join(cases))
PYTHON
)"
    while IFS= read -r runtime_case; do
        if [ -e "$stop" ]; then
            printf 'runtime suites stopped before %s/%s: another product failed\n' "$label" "$runtime_case"
            return 1
        fi
        if ! python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" run \
            --work "$work" --product "$label" --case "$runtime_case"; then
            failures=1
            if [ "$native_arch" = x86_64 ]; then : >"$stop"; return 1; fi
        fi
    done <<<"$cases"
    [ "$failures" -eq 0 ]
}

if [ "$supplied" -eq 0 ]; then
    architecture_arguments=()
    if [ "$native_arch" = aarch64 ]; then architecture_arguments=(--architecture aarch64); fi
    allocator_arguments=()
    if [ "$allocator_backend" != accepted-c ]; then
        allocator_arguments=(--allocator-backend "$allocator_backend")
    fi
    guard=(python3 -B "$ROOT/compat/x86_64/source_seal.py" guard --)
    "${guard[@]}" python3 -B "$ROOT/scripts/build_x86_64_owned_dynamic_sysroot.py" --output "$work/installed" "${architecture_arguments[@]}" "${allocator_arguments[@]}"
    # An empty cache makes the second build compile everything itself.
    mkdir "$work/second.kache"
    CRABC_PRIVATE_KACHE_DIR="$work/second.kache" \
        "${guard[@]}" python3 -B "$ROOT/scripts/build_x86_64_owned_dynamic_sysroot.py" --output "$work/second" "${architecture_arguments[@]}" "${allocator_arguments[@]}"
    "${guard[@]}" python3 -B "$ROOT/compat/x86_64/owned_dynamic_package.py" package "$work/installed" "$work/runtime.tar"
    "${guard[@]}" python3 -B "$ROOT/compat/x86_64/owned_dynamic_package.py" package "$work/second" "$work/second-runtime.tar"
    "${guard[@]}" python3 -B "$ROOT/compat/x86_64/owned_dynamic_package.py" extract "$work/runtime.tar" "$work/extracted"
fi
if [ "$native_arch" = aarch64 ]; then
    python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" prepare --work "$work"
fi
cmp "$work/installed/share/crabc/manifest.json" "$work/second/share/crabc/manifest.json"
cmp "$work/runtime.tar" "$work/second-runtime.tar"
if [ "$explicit_work" -eq 1 ]; then
    mkdir "$work/qualification-scratch"
    mkdir "$work/qualification-scratch/tmp"
    printf 'retained\n' >"$work/qualification-scratch/retained-case-evidence"
    export CRABC_WORK_DIR="$work/qualification-scratch"
    export TMPDIR="$work/qualification-scratch/tmp"
fi
printf 'installed dynamic: allocation errno stdio threads\nordinary exit\n' >"$work/expected.stdout"
basic_failure=0
for label in installed second extracted; do
    basic_label_failure=0
    check_basic_product "$work/$label" "$label"
    if [ "$basic_label_failure" -eq 0 ]; then
        printf 'materialized dynamic product: PASS (%s)\n' "$label"
    else
        printf 'materialized dynamic product: non-PIE check failed (%s)\n' "$label" >&2
    fi
done
if [ "$action" = prepare ]; then
    [ "$basic_failure" -eq 0 ] || { printf 'native non-PIE product check failed\n' >&2; exit 1; }
    next_case="$(python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" next --work "$work")"
    printf 'materialized dynamic products prepared; next case: %s\n' "$next_case"
    exit 0
fi
suite_streams="$(mktemp -d "$TMPDIR/runtime-suite-streams.XXXXXX")"
declare -A suite_pids=()
for label in installed second extracted; do
    check_runtime_suites "$label" "$suite_streams/stop" >"$suite_streams/$label.log" 2>&1 &
    suite_pids[$label]=$!
done
suite_failures=()
for label in installed second extracted; do
    wait "${suite_pids[$label]}" || suite_failures+=("$label")
done
# The product that failed comes last, because a caller may show only the end.
for label in installed second extracted; do
    if grep -q '^runtime suites stopped before' "$suite_streams/$label.log"; then cat "$suite_streams/$label.log"; fi
done
for label in installed second extracted; do
    if ! grep -q '^runtime suites stopped before' "$suite_streams/$label.log"; then cat "$suite_streams/$label.log"; fi
done
rm -rf -- "$suite_streams"
corpus_failed=0
if [ "$native_arch" = aarch64 ] || [ "${#suite_failures[@]}" -eq 0 ]; then
    for label in installed second extracted; do
        if ! python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" run \
            --work "$work" --product "$label" --case package-corpus; then
            corpus_failed=1
            if [ "$native_arch" = x86_64 ]; then break; fi
        fi
    done
fi
if [ "${#suite_failures[@]}" -ne 0 ] || [ "$basic_failure" -ne 0 ] || [ "$corpus_failed" -ne 0 ]; then
    printf 'materialized dynamic sysroot: runtime suites or native product checks failed: %s\n' "${suite_failures[*]}" >&2
    exit 1
fi
python3 -B "$ROOT/compat/x86_64/owned_dynamic_qualification.py" finish --work "$work"
printf 'materialized dynamic sysroot: PASS (two clean builds and extracted initial/runtime graphs); evidence: %s\n' "$work"
