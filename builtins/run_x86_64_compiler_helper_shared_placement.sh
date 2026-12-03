#!/usr/bin/env bash
set -euo pipefail
umask 002

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly WORK_DIR_REQUEST="${CRABC_COMPILER_HELPER_SHARED_WORK_DIR:-${ROOT_DIR}/.work/x86_64/compiler-helper-shared-placement}"
readonly IMAGE_ID="${CRABC_X86_COMPILER_HELPER_IMAGE:-}"
readonly READER="$ROOT_DIR/compat/x86_64/compiler_helper_evidence.py"
readonly BUILDER="$ROOT_DIR/scripts/build_x86_64_owned_dynamic_sysroot.py"
readonly DIRECT="$ROOT_DIR/builtins/fixtures/x86_64_compiler_helper_shared_direct.c"
readonly DSO="$ROOT_DIR/builtins/fixtures/x86_64_compiler_helper_shared_dso.c"
readonly DSO_CONSUMER="$ROOT_DIR/builtins/fixtures/x86_64_compiler_helper_shared_dso_consumer.c"
readonly DSO_INTERPOSE="$ROOT_DIR/builtins/fixtures/x86_64_compiler_helper_shared_dso_interpose.c"
readonly INTERPOSE="$ROOT_DIR/builtins/fixtures/x86_64_compiler_helper_shared_interpose.c"

fail() { printf 'ERROR: native compiler-helper shared placement: %s\n' "$*" >&2; exit 1; }
require_tool() { command -v "$1" >/dev/null 2>&1 || fail "requires $1"; }

[ "$#" -le 1 ] || fail "usage: $0 [ABSOLUTE_DYNAMIC_PRODUCT]"
readonly SUPPLIED_PRODUCT="${1:-}"
if [ "$#" -eq 1 ]; then
    [[ "$SUPPLIED_PRODUCT" = /* ]] || fail "supplied dynamic product must use an absolute path"
fi
[ "$(uname -s)" = Linux ] || fail "requires native Linux"
case "$(uname -m)" in x86_64|amd64) ;; *) fail "refuses emulation on $(uname -m)";; esac
[[ "$IMAGE_ID" =~ ^crabc-core-evidence@sha256:[0-9a-f]{64}$ ]] || fail "missing pinned image identity"
for tool in chroot nm objdump python3 readelf sha256sum timeout; do require_tool "$tool"; done
for input in "$READER" "$BUILDER" "$DIRECT" "$DSO" "$DSO_CONSUMER" "$DSO_INTERPOSE" "$INTERPOSE"; do
    [ -f "$input" ] || fail "missing input $input"
done
work_admission=(validate-work-dir --root "$ROOT_DIR" --work "$WORK_DIR_REQUEST")
if [ -n "$SUPPLIED_PRODUCT" ]; then
    work_admission+=(--product "$SUPPLIED_PRODUCT")
fi
WORK_DIR="$(python3 -B "$READER" "${work_admission[@]}")"
[ ! -e "$WORK_DIR" ] && [ ! -L "$WORK_DIR" ] || fail "work directory must be fresh: $WORK_DIR"
mkdir -p "$WORK_DIR/raw"
readonly WORK_DIR

record() {
    local label="$1"
    shift
    local status
    printf '%q ' "$@" >"$WORK_DIR/raw/$label.argv"
    printf '\n' >>"$WORK_DIR/raw/$label.argv"
    set +e
    "$@" >"$WORK_DIR/raw/$label.stdout" 2>"$WORK_DIR/raw/$label.stderr"
    status=$?
    set -e
    printf '%s\n' "$status" >"$WORK_DIR/raw/$label.status"
    return "$status"
}

python3 -B "$READER" capture-source --output "$WORK_DIR/source-before.json" >/dev/null
if [ -n "$SUPPLIED_PRODUCT" ]; then
    readonly PRODUCT="$SUPPLIED_PRODUCT"
else
    record product-build python3 -B "$BUILDER" --output "$WORK_DIR/product"
    readonly PRODUCT="$WORK_DIR/product"
fi

readonly LIBRARY="$PRODUCT/usr/lib"
readonly LIBC="$LIBRARY/libc.so"
readonly ARCHIVE="$LIBRARY/libcrabc-builtins.a"
readonly LOADER="$PRODUCT/lib/ld-crabc-x86_64.so.1"
readonly DRIVER="$PRODUCT/bin/crabc-cc-dynamic"
for artifact in "$LIBC" "$ARCHIVE" "$LOADER" "$DRIVER"; do [ -f "$artifact" ] || fail "missing installed artifact $artifact"; done
record product-admission-before python3 -B "$READER" validate-materialized-product --root "$ROOT_DIR" --product "$PRODUCT"

record archive-symbols nm --defined-only --extern-only "$ARCHIVE"
record libc-dynsym readelf --dyn-syms -W "$LIBC"
record libc-symtab readelf --symbols -W "$LIBC"
record libc-undefined nm --undefined-only "$LIBC"
record loader-undefined nm --undefined-only "$LOADER"
record allocator-backend python3 - "$PRODUCT/share/crabc/libc-shared.provenance.json" \
    "$PRODUCT/share/crabc/manifest.json" "$READER" "$PRODUCT" <<'PY_BACKEND'
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(sys.argv[3]).resolve().parent))
import compiler_helper_evidence as evidence

provenance = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
manifest = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
backend = provenance.get('allocator_backend')
profile = evidence.dynamic_product_profile_from_admitted_manifest(Path(sys.argv[4]), manifest)
if backend not in {'accepted-c', 'pinned-c-evidence', 'native-shadow', 'native'}:
    raise SystemExit('shared-helper product allocator backend differs')
witness = evidence.allocator_popcount_witness_for_profile(profile)
provenance_profile = provenance.get('build_profile')
if (profile == 'debug' and provenance_profile != 'debug'
        or profile == 'release' and provenance_profile not in (None, 'release')):
    raise SystemExit('shared-helper product provenance profile differs')
print(f'{profile}\t{backend}\t{witness}')
PY_BACKEND
IFS=$'\t' read -r PRODUCT_PROFILE ALLOCATOR_BACKEND POPCOUNT_WITNESS \
    <"$WORK_DIR/raw/allocator-backend.stdout"
readonly PRODUCT_PROFILE ALLOCATOR_BACKEND POPCOUNT_WITNESS
case "$ALLOCATOR_BACKEND" in
    accepted-c|pinned-c-evidence)
        record libc-bitmap-caller objdump --disassemble="$POPCOUNT_WITNESS" "$LIBC"
        ;;
    native-shadow|native)
        ;;
esac
python3 - "$ROOT_DIR/builtins/x86_64-helper-contract.toml" \
    "$PRODUCT/share/crabc/builtins.provenance.json" "$PRODUCT/share/crabc/libc-shared.provenance.json" \
    "$ARCHIVE" "$WORK_DIR/raw/archive-symbols.stdout" "$WORK_DIR/raw/libc-dynsym.stdout" \
    "$WORK_DIR/raw/libc-symtab.stdout" "$WORK_DIR/raw/libc-undefined.stdout" \
    "$WORK_DIR/raw/loader-undefined.stdout" "$WORK_DIR/raw/libc-bitmap-caller.stdout" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

(contract_path, archive_provenance_path, libc_provenance_path, archive_path, archive_symbols_path,
 dynsym_path, symtab_path, libc_undefined_path, loader_undefined_path, caller_path) = map(Path, sys.argv[1:])
contract = tomllib.loads(contract_path.read_text(encoding='utf-8'))
names = [row['name'] for row in contract['helpers']]
expected = set(names)
policy = contract['shared_libc']
archive_contract = json.loads(json.dumps(contract))
for helper in archive_contract['helpers']:
    helper['metadata']['version'] = None
archive_sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()
archive_provenance = json.loads(archive_provenance_path.read_text(encoding='utf-8'))
libc_provenance = json.loads(libc_provenance_path.read_text(encoding='utf-8'))
if archive_provenance['archive']['archive_sha256'] != archive_sha or archive_provenance['archive']['contract'] != archive_contract:
    raise SystemExit('installed archive provenance does not bind this exact helper contract and bytes')
expected_policy = {
    'source': libc_provenance.get('shared_compiler_helper_archive', {}).get('source'),
    'archive': 'libcrabc-builtins.a', 'member': 'crabc-builtins.o', **policy,
}
if libc_provenance.get('shared_compiler_helper_archive') != expected_policy:
    raise SystemExit('installed libc provenance helper placement differs')
exclude_prefix = '--exclude-libs='
linker_options = libc_provenance.get('libc_shared_link_command', [])
excluded_archives = {
    name
    for argument in linker_options
    if argument.startswith(exclude_prefix)
    for name in argument[len(exclude_prefix):].split(',')
}
if policy['linker_option'][len(exclude_prefix):] not in excluded_archives:
    raise SystemExit('installed libc link command omits exact helper localization')
defined = {line.split()[-1] for line in archive_symbols_path.read_text(encoding='utf-8').splitlines()
           if len(line.split()) >= 2 and not line.endswith(':')}
if defined != expected:
    raise SystemExit('installed archive definition roster differs')
def rows(path):
    result = []
    for line in path.read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[0].endswith(':'):
            result.append(fields)
    return result
if any(row[-1] in expected for row in rows(dynsym_path)):
    raise SystemExit('private libc helper copy leaked into dynsym')
local = [row for row in rows(symtab_path) if row[-1] in expected]
metadata = [policy['type'], policy['binding'], policy['visibility']]
if (len(local) != len(expected) or {row[-1] for row in local} != expected
        or any(row[3:6] != metadata or row[6] in {'UND', 'ABS'} for row in local)):
    raise SystemExit('private libc helper symtab rows differ')
for path, label in ((libc_undefined_path, 'libc'), (loader_undefined_path, 'loader')):
    if any(line.split() and line.split()[-1] in expected for line in path.read_text(encoding='utf-8').splitlines()):
        raise SystemExit(label + ' has an unexpected helper import')
if libc_provenance['allocator_backend'] in {'accepted-c', 'pinned-c-evidence'}:
    caller = caller_path.read_text(encoding='utf-8', errors='replace')
    if re.search(r'call\S*\s+[^\n]*<__popcountdi2>', caller) is None:
        raise SystemExit('allocator bitmap caller does not retain its direct local __popcountdi2 transfer')
PY

record direct-link "$DRIVER" --dynamic-pie "$DIRECT" -o "$WORK_DIR/direct"
record dso-link "$DRIVER" --dynamic-shared-object "$DSO" -o "$WORK_DIR/libhelper.so"
record dso-consumer-link "$DRIVER" --dynamic-pie "$DSO_CONSUMER" \
    --application-dso "$WORK_DIR/libhelper.so" -o "$WORK_DIR/dso-consumer"
record interpose-link "$DRIVER" --dynamic-pie -rdynamic "$INTERPOSE" -o "$WORK_DIR/interpose"
record dso-interpose-link "$DRIVER" --dynamic-pie -rdynamic "$DSO_INTERPOSE" \
    --application-dso "$WORK_DIR/libhelper.so" -o "$WORK_DIR/dso-interpose"
record direct-symtab readelf --symbols -W "$WORK_DIR/direct"
record direct-symbols readelf --dyn-syms -W "$WORK_DIR/direct"
record dso-symtab readelf --symbols -W "$WORK_DIR/libhelper.so"
record dso-symbols readelf --dyn-syms -W "$WORK_DIR/libhelper.so"
record dso-consumer-symtab readelf --symbols -W "$WORK_DIR/dso-consumer"
record dso-consumer-symbols readelf --dyn-syms -W "$WORK_DIR/dso-consumer"
record interpose-symbols readelf --dyn-syms -W "$WORK_DIR/interpose"
record dso-interpose-symbols readelf --dyn-syms -W "$WORK_DIR/dso-interpose"
python3 - "$ARCHIVE" "$WORK_DIR/direct.crabc-link.json" "$WORK_DIR/libhelper.so.crabc-link.json" \
    "$WORK_DIR/dso-consumer.crabc-link.json" "$WORK_DIR/interpose.crabc-link.json" \
    "$WORK_DIR/dso-interpose.crabc-link.json" "$WORK_DIR/raw/direct-symtab.stdout" \
    "$WORK_DIR/raw/direct-symbols.stdout" "$WORK_DIR/raw/dso-symtab.stdout" "$WORK_DIR/raw/dso-symbols.stdout" \
    "$WORK_DIR/raw/dso-consumer-symtab.stdout" "$WORK_DIR/raw/dso-consumer-symbols.stdout" \
    "$WORK_DIR/raw/interpose-symbols.stdout" "$WORK_DIR/raw/dso-interpose-symbols.stdout" \
    "$ROOT_DIR/builtins/x86_64-helper-contract.toml" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
import tomllib

archive, direct_receipt, dso_receipt, consumer_receipt, interpose_receipt, dso_interpose_receipt = map(Path, sys.argv[1:7])
direct_symtab, direct_symbols, dso_symtab, dso_symbols, consumer_symtab, consumer_symbols = map(Path, sys.argv[7:13])
interpose_symbols, dso_interpose_symbols, contract_path = map(Path, sys.argv[13:16])
contract = tomllib.loads(contract_path.read_text(encoding='utf-8'))
policy = contract['dynamic_application']
expected_option = '--exclude-libs=' + contract['archive']['name']
if policy != {'artifact': 'dynamic-application', 'linker_option': expected_option, 'helper_dynsym': False}:
    raise SystemExit('dynamic application helper placement contract differs')
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
member = f"{archive}(crabc-builtins.o)"
for receipt_path in (direct_receipt, dso_receipt, consumer_receipt, interpose_receipt, dso_interpose_receipt):
    receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
    if 'usr/lib/' + contract['archive']['name'] not in receipt.get('owned_runtime_inputs', []):
        raise SystemExit('installed dynamic driver omitted the helper archive role')
    if not any(item.get('sha256') == digest and str(item.get('path', '')).endswith('/usr/lib/libcrabc-builtins.a')
               for item in receipt.get('input_receipts', [])):
        raise SystemExit('installed dynamic driver receipt does not bind the helper archive bytes')
    if receipt.get('link_command', []).count(expected_option) != 1:
        raise SystemExit('dynamic application link omits its exact helper localization option')
for receipt_path in (direct_receipt, dso_receipt, consumer_receipt):
    receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
    if [line.removeprefix('trace: ') for line in receipt.get('link_trace', [])].count(member) != 1:
        raise SystemExit('ordinary image did not extract its own helper archive member')
consumer_link = json.loads(consumer_receipt.read_text(encoding='utf-8'))
consumer_command = consumer_link['link_command']
if consumer_command.index(str(archive)) > consumer_command.index(str(dso_receipt.parent / 'libhelper.so')):
    raise SystemExit('consumer helper archive follows its application DSO')
def rows(path):
    return [line.split() for line in path.read_text(encoding='utf-8').splitlines()
            if len(line.split()) >= 8 and line.split()[0].endswith(':')]
helpers = {row['name'] for row in contract['helpers']}
for path in (direct_symbols, dso_symbols, consumer_symbols):
    if any(row[-1] in helpers for row in rows(path)):
        raise SystemExit('owned application helper leaked into .dynsym')
def defines(path, name):
    return any(line.split()[3:6] == ['FUNC', 'GLOBAL', 'DEFAULT'] and line.split()[-1] == name
               for line in path.read_text(encoding='utf-8').splitlines()
               if len(line.split()) >= 8 and line.split()[0].endswith(':'))
for path in (direct_symtab, dso_symtab, consumer_symtab):
    if not any(row[-1] == '__popcountdi2' and row[6] != 'UND' for row in rows(path)):
        raise SystemExit('application image did not define its extracted __popcountdi2 helper')
for path in (interpose_symbols, dso_interpose_symbols):
    if not defines(path, '__popcountdi2'):
        raise SystemExit('user-authored strong helper is not GLOBAL DEFAULT in .dynsym')
PY

readonly EXECUTION_ROOT="$WORK_DIR/execution-root"
[ ! -e "$EXECUTION_ROOT" ] && [ ! -L "$EXECUTION_ROOT" ] || fail "execution root must be fresh: $EXECUTION_ROOT"
cp -a "$PRODUCT" "$EXECUTION_ROOT"
cp "$WORK_DIR/libhelper.so" "$EXECUTION_ROOT/usr/lib/libhelper.so"
cp "$WORK_DIR/direct" "$EXECUTION_ROOT/direct"
cp "$WORK_DIR/dso-consumer" "$EXECUTION_ROOT/dso-consumer"
cp "$WORK_DIR/interpose" "$EXECUTION_ROOT/interpose"
cp "$WORK_DIR/dso-interpose" "$EXECUTION_ROOT/dso-interpose"
record direct-execute timeout 20 chroot "$EXECUTION_ROOT" /direct
record dso-execute timeout 20 chroot "$EXECUTION_ROOT" /dso-consumer
record interpose-execute timeout 20 chroot "$EXECUTION_ROOT" /interpose
record dso-interpose-execute timeout 20 chroot "$EXECUTION_ROOT" /dso-interpose
record product-admission-after python3 -B "$READER" validate-materialized-product --root "$ROOT_DIR" --product "$PRODUCT"
record product-admission-unchanged cmp -s "$WORK_DIR/raw/product-admission-before.stdout" "$WORK_DIR/raw/product-admission-after.stdout"
python3 -B "$READER" validate-source-seal "$WORK_DIR/source-before.json" >/dev/null
sha256sum "$ARCHIVE" "$LIBC" "$LOADER" "$WORK_DIR/direct" "$WORK_DIR/libhelper.so" \
    "$WORK_DIR/dso-consumer" "$WORK_DIR/interpose" "$WORK_DIR/dso-interpose" >"$WORK_DIR/artifacts.sha256"
printf 'native x86 compiler-helper shared placement: PASS (%s)\n' "$WORK_DIR"
