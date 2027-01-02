# Shared static crabc-libc builder for private native x86 C fixtures.
#
# Source this file, then call
#
#   build_source_runtime_libc OUTPUT [--retain-work PATH] [--features LIST] [--release]
#       [--relocation-model static|pic] [-- LIBC_RUSTC_ARGS...]
#
# PATH must be a new child of `.work/x86_64`. The helper builds there directly
# and leaves the graph in place after copying its archive and receipt.
#
# A plain `cargo rustc -p crabc-libc` archive bundles the toolchain's prebuilt
# `core`, which is compiled for unwinding and references
# `rust_eh_personality`. The C runtime deliberately leaves that personality to
# Rust std, so a freestanding C link of such an archive fails. This builds the
# archive through `native_static_source_runtime_closure.py` instead: `core`,
# `alloc`, and `compiler_builtins` are source-built with immediate-abort
# panics, and the staticlib's runtime members are audited against them. Only
# the libc rustc invocation receives LIBC_RUSTC_ARGS; the panic, unwind-table,
# relocation, code-model, and TLS settings belong to the whole graph.
#
# OUTPUT receives the archive and OUTPUT.source-runtime.json its closure
# receipt. The private Cargo graph lives under the checkout's
# `.work/x86_64/tmp` and is removed on success; a failure retains it and names
# it on stderr.
_source_runtime_libc_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

build_source_runtime_libc() {
    local output="$1"
    shift
    local root="$_source_runtime_libc_root"
    local work_name
    work_name="$(python3 -B "$root/compat/x86_64/native_arch.py" | sed -n "s/^work_name=//p")"
    local retained_work=""
    if [ "${1:-}" = "--retain-work" ]; then
        [ "$#" -ge 2 ] && [ -n "$2" ] || { printf 'build_source_runtime_libc: --retain-work requires a path\n' >&2; return 2; }
        retained_work="$2"
        shift 2
        case "$retained_work" in
            /*) ;;
            *) retained_work="$root/.work/$work_name/$retained_work" ;;
        esac
    fi
    local private archive
    mkdir -p "$root/.work/$work_name/tmp"
    if [ -n "$retained_work" ]; then
        if ! archive="$(python3 "$root/compat/x86_64/native_static_source_runtime_closure.py" build \
            --work "$retained_work" --print-archive "$@")"; then
            printf 'source-runtime libc build failed; evidence retained: %s\n' "$retained_work" >&2
            return 1
        fi
        mkdir -p "$(dirname "$output")"
        cp -- "$archive" "$output"
        cp -- "$retained_work/receipt.json" "$output.source-runtime.json"
        return 0
    fi
    private="$(mktemp -d "$root/.work/$work_name/tmp/source-runtime-libc.XXXXXX")"
    if ! archive="$(python3 "$root/compat/x86_64/native_static_source_runtime_closure.py" build \
        --work "tmp/${private##*/}/graph" --print-archive "$@")"; then
        printf 'source-runtime libc build failed; evidence retained: %s\n' "$private" >&2
        return 1
    fi
    mkdir -p "$(dirname "$output")"
    cp -- "$archive" "$output"
    cp -- "$private/graph/receipt.json" "$output.source-runtime.json"
    rm -rf -- "$private"
}

# Print `readelf --symbols --wide` of a linked file, without the four LOCAL rows
# that mold writes for itself in every static link. Three are undefined and one
# has type TLS, so a check for unresolved symbols or for TLS would take them for
# the program's own. MOLD_SYNTHETIC_UNDEFINED in static_product_contract.py holds
# the same three undefined names. Row 0, which ELF reserves, is left out too:
# with --export-dynamic mold gives it another symbol's name.
#
# linked_symbols FILE [ARCHIVE]
#
# mold also makes every other name of a static program LOCAL. A binding matters
# to a link, so its authority is the archive. With ARCHIVE, a LOCAL function,
# object or TLS row that has the name, type and size of a global or weak
# definition in ARCHIVE shows the binding and visibility from there. A name that
# ARCHIVE defines both ways shows the strong definition, as a link takes it. A name
# that is only local there, or has two visibilities, stays LOCAL.
linked_symbols() {
    {
        if [ "$#" -gt 1 ]; then readelf --symbols --wide "$2"; fi
        printf '%s\n' '== linked =='
        readelf --symbols --wide "$1"
    } | awk '
        $0 == "== linked ==" { linked = 1; next }
        !linked {
            if (($5 == "GLOBAL" || $5 == "WEAK") && $7 != "UND" && NF == 8) {
                key = $8 SUBSEP $4 SUBSEP $3
                here = $5 " " $6
                if (!(key in binding) || ($5 == "GLOBAL" && binding[key] ~ /^WEAK/)) binding[key] = here
                else if (binding[key] != here && !($5 == "WEAK" && binding[key] ~ /^GLOBAL/)) binding[key] = "LOCAL"
            }
            next
        }
        $1 == "0:" { next }
        $5 == "LOCAL" && (($7 == "UND" && ($8 == "_PROCEDURE_LINKAGE_TABLE_" || $8 == "__rela_iplt_start" || $8 == "__rela_iplt_end")) ||
                          $8 == "_TLS_MODULE_BASE_") { next }
        $5 == "LOCAL" && $7 != "UND" && $4 != "NOTYPE" && ($8 SUBSEP $4 SUBSEP $3) in binding && binding[$8 SUBSEP $4 SUBSEP $3] != "LOCAL" {
            split(binding[$8 SUBSEP $4 SUBSEP $3], from_archive, " ")
            $5 = from_archive[1]; $6 = from_archive[2]
        }
        { print }'
}

# Print the members of ARCHIVE that MEMBER... need for Crabc's own private names,
# and that those need in turn. LLVM shares a private constant between objects under
# an `anon.` name. A check that links a few members with pinned musl
# still has to name each member that it takes a public C function from.
private_member_owners() {
    local archive="$1"
    shift
    nm -A -P "$archive" | awk -v chosen="$*" '
        {
            member = $1; sub(/^.*\[/, "", member); sub(/\]:$/, "", member)
            if ($2 !~ /^(_R|__crabc_|crabc_|anon\.)/) next
            if ($3 == "U") needs[member] = needs[member] " " $2
            else if ($3 ~ /^[A-Z]$/) owner[$2] = member
        }
        END {
            count = split(chosen, queue, " ")
            for (i = 1; i <= count; i++) selected[queue[i]] = 1
            for (i = 1; i <= count; i++) {
                total = split(needs[queue[i]], names, " ")
                for (j = 1; j <= total; j++) {
                    found = owner[names[j]]
                    if (found != "" && !(found in selected)) { selected[found] = 1; queue[++count] = found; print found }
                }
            }
        }'
}

source_runtime_expected_static_surface() {
    local contract="$1" output="$2" arch="$3"
    {
        grep -Ev '^(#|$)' "$contract" | awk -v arch="$arch" 'arch != "aarch64" || $0 != "arch_prctl"'
        if [ "$arch" = aarch64 ]; then
            printf '%s\n' __sigsetjmp_tail crabc_x86_float_parse_shlim
        fi
    } | LC_ALL=C sort -u >"$output"
}

# Exact source-runtime C export and binding inventories shared by math proofs.
collect_math_global_surface() {
	local archive_path="$1" output_path="$2" members_path="$3"
	local -a members
	mapfile -t members < <(ar t "$archive_path" | grep -E '^c\..+\.rcgu\.o$')
	[ "${#members[@]}" -gt 0 ] || fail "archive has no crabc-libc object members"
	mkdir "$members_path"
	(
		cd "$members_path"
		ar x "$archive_path" "${members[@]}"
		nm -g --defined-only --format=posix "${members[@]}"
	) | awk '$2 ~ /^[TWDVBR]$/ && $1 !~ /^(_R|_ZN|DW\.ref\.|anon\.)/ && $1 != "crabc_x86_64_signal_restorer" && $1 != "__crabc_x86_pthread_clone" { print $1 }' |
		sort -u >"$output_path"
}

collect_math_global_bindings() {
	local archive_path="$1" output_path="$2" members_path="$3"
	local -a members
	mapfile -t members < <(ar t "$archive_path" | grep -E '^c\..+\.rcgu\.o$')
	[ "${#members[@]}" -gt 0 ] || fail "archive has no crabc-libc object members"
	mkdir "$members_path"
	(
		cd "$members_path"
		ar x "$archive_path" "${members[@]}"
		nm -g --defined-only --format=posix "${members[@]}"
	) | awk '$2 ~ /^[TWDVBR]$/ && $1 !~ /^(_R|_ZN|DW\.ref\.|anon\.)/ && $1 != "crabc_x86_64_signal_restorer" && $1 != "__crabc_x86_pthread_clone" { print $1, $2 }' |
		sort -u >"$output_path"
}


record_math_argv() {
	local path="$1"
	shift
	python3 -B - "$path" "$@" <<'PY'
import json
from pathlib import Path
import sys

Path(sys.argv[1]).write_text(json.dumps(sys.argv[2:]) + "\n", encoding="utf-8")
PY
}

run_math_recorded() {
	local stdout_path="$1" stderr_path="$2" status_path="$3" label="$4" status=0
	shift 4
	"$@" >"$stdout_path" 2>"$stderr_path" || status=$?
	printf '%s\n' "$status" >"$status_path"
	[ "$status" -eq 0 ] || fail "$label exited with ${status}"
}

