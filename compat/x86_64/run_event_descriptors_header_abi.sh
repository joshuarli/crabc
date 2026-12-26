#!/usr/bin/env bash
# Native Linux/x86-64 selected <sys/eventfd.h>/<sys/inotify.h> ABI matrix.
#
# Pinned musl is the declaration/layout oracle. The candidate side uses raw
# GCC with only project headers and compiler builtin headers, so an ambient
# libc cannot conceal a public-header mismatch. Musl exposes the selected
# event-descriptor surface unconditionally; the one real feature-test boundary
# here is the immediate <fcntl.h> AT_EMPTY_PATH GNU/BSD spelling. This is
# artifact-local compile-only evidence; it proves no runtime event-descriptor
# behavior, installed-header completion, family promotion, or public x86
# support. --candidate-only runs the same project checks without an oracle;
# it is not a differential qualification receipt.
set -euo pipefail
export LC_ALL=C

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly MUSL_ROOT=/opt/musl-1.2.6
readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc
readonly CANDIDATE_CC=/usr/bin/gcc
readonly PROJECT_INCLUDE="$ROOT_DIR/include"
readonly C_PROBE="$ROOT_DIR/compat/x86_64/event_descriptors_header_abi_probe.c"
readonly CXX_PROBE="$ROOT_DIR/compat/x86_64/event_descriptors_header_abi_probe.cpp"
readonly EXPECTED_PROFILE_COUNT=8
readonly EXPECTED_AT_EMPTY_PATH_VISIBLE_PROFILE_COUNT=4
readonly EXPECTED_AT_EMPTY_PATH_HIDDEN_PROFILE_COUNT=4
readonly -a PROFILES=(c-default c11-gnu cxx17-gnu c11-strict c11-posix-2008 c11-xopen-700 c11-bsd cxx17-strict)
readonly -a AT_EMPTY_PATH_VISIBLE_PROFILES=(c-default c11-gnu cxx17-gnu c11-bsd)
readonly -a AT_EMPTY_PATH_HIDDEN_PROFILES=(c11-strict c11-posix-2008 c11-xopen-700 cxx17-strict)

fail() {
    printf 'ERROR: x86 eventfd/inotify header ABI: %s\n' "$*" >&2
    exit 1
}

require_native_linux_x86_64() {
    [ "$(uname -s)" = Linux ] || fail "requires native Linux"
    case "$(uname -m)" in
        x86_64|amd64) ;;
        *) fail "refuses emulation on $(uname -m)" ;;
    esac
}

require_tool() {
    command -v "$1" >/dev/null 2>&1 || fail "requires $1"
}

run_compiler() {
    local compiler="$1"
    shift

    env -u CPATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u LIBRARY_PATH \
        -u GCC_EXEC_PREFIX -u GCC_SPECS -u COMPILER_PATH \
        "$compiler" "$@"
}

trace_paths() {
    sed -n -E 's/^[. ]+ (\/[^[:space:]]+).*$/\1/p' "$1"
}

trace_has_header() {
    local trace="$1"
    local root="$2"
    local header="$3"

    grep -Fq "$root/$header" "$trace"
}

trace_has_unapproved_path() {
    local tree="$1"
    local trace="$2"
    local path

    while IFS= read -r path; do
        case "$tree" in
            candidate)
                case "$path" in
                    "$PROJECT_INCLUDE"/*|"$candidate_compiler_builtin_include"/*) ;;
                    *) return 0 ;;
                esac
                ;;
            reference)
                case "$path" in
                    "$MUSL_ROOT/include"/*|"$candidate_compiler_builtin_include"/*) ;;
                    *) return 0 ;;
                esac
                ;;
            *) fail "unknown trace tree: $tree" ;;
        esac
    done < <(trace_paths "$trace")
    return 1
}

first_diagnostic() {
    local diagnostic="$1"
    local line

    line="$(sed -n '/fatal error:/p; /error:/p' "$diagnostic" | sed -n '1p' || true)"
    if [ -z "$line" ]; then
        printf '%s\n' 'no compiler diagnostic'
    else
        printf '%s\n' "$line" | tr '\t\r\n' ' '
    fi
}

profile_arguments() {
    local profile="$1"

    case "$profile" in
        c-default|c11-strict) ;;
        c11-gnu|cxx17-gnu) printf '%s\n' '-D_GNU_SOURCE' ;;
        # GCC predefines _GNU_SOURCE for C++; remove that ambient selection
        # so this row exercises the declared macro-free C++17 profile.
        cxx17-strict) printf '%s\n' '-U_GNU_SOURCE' ;;
        c11-posix-2008) printf '%s\n' '-D_POSIX_C_SOURCE=200809L' ;;
        c11-xopen-700) printf '%s\n' '-D_XOPEN_SOURCE=700' ;;
        c11-bsd) printf '%s\n' '-D_BSD_SOURCE' ;;
        *) fail "unknown profile: $profile" ;;
    esac
}

profile_has_at_empty_path() {
    local profile="$1"
    local visible_profile

    for visible_profile in "${AT_EMPTY_PATH_VISIBLE_PROFILES[@]}"; do
        [ "$profile" = "$visible_profile" ] && return 0
    done
    return 1
}

mode_arguments() {
    local profile="$1"
    local mode="$2"

    case "$mode" in
        normal)
            if profile_has_at_empty_path "$profile"; then
                printf '%s\n' '-DCRABC_EVENT_DESCRIPTOR_REQUIRE_AT_EMPTY_PATH'
            fi
            ;;
        at-empty-path-hidden)
            printf '%s\n' '-DCRABC_EVENT_DESCRIPTOR_REQUIRE_AT_EMPTY_PATH_HIDDEN'
            ;;
        *) fail "unknown compile mode: $mode" ;;
    esac
}

compile_profile() {
    local tree="$1"
    local profile="$2"
    local mode="$3"
    local diagnostic="$4"
    local object="$5"
    local compiler
    local include_root
    local source
    local -a profile_args
    local -a mode_args
    local -a arguments

    case "$tree" in
        candidate)
            compiler="$CANDIDATE_CC"
            include_root="$PROJECT_INCLUDE"
            ;;
        reference)
            compiler="$ORACLE_CC"
            include_root="$MUSL_ROOT/include"
            ;;
        *) fail "unknown compiler tree: $tree" ;;
    esac

    mapfile -t profile_args < <(profile_arguments "$profile")
    mapfile -t mode_args < <(mode_arguments "$profile" "$mode")
    arguments=(
        -nostdinc
        -I "$include_root"
        -isystem "$candidate_compiler_builtin_include"
        -H
        -fno-builtin
        "${profile_args[@]}"
        "${mode_args[@]}"
    )
    case "$profile" in
        c-default|c11-*)
            source="$C_PROBE"
            if [ "$profile" = c-default ]; then
                arguments=(-x c "${arguments[@]}" -fsyntax-only "$source")
            else
                arguments=(-x c -std=c11 "${arguments[@]}" -fsyntax-only "$source")
            fi
            ;;
        cxx17-*)
            source="$CXX_PROBE"
            arguments=(-x c++ -std=c++17 -nostdinc++ "${arguments[@]}" -c -o "$object" "$source")
            ;;
        *) fail "unknown profile language: $profile" ;;
    esac

    run_compiler "$compiler" "${arguments[@]}" >/dev/null 2>"$diagnostic"
}

check_trace() {
    local tree="$1"
    local profile="$2"
    local trace="$3"
    local root
    local header

    case "$tree" in
        candidate)
            root="$PROJECT_INCLUDE"
            if grep -Fq "$MUSL_ROOT/include/" "$trace"; then
                fail "$profile candidate trace reached pinned musl despite -nostdinc"
            fi
            ;;
        reference) root="$MUSL_ROOT/include" ;;
        *) fail "unknown trace tree: $tree" ;;
    esac
    if trace_has_unapproved_path "$tree" "$trace"; then
        fail "$profile $tree trace escaped its declared header roots"
    fi
    for header in sys/eventfd.h sys/inotify.h fcntl.h; do
        trace_has_header "$trace" "$root" "$header" ||
            fail "$profile $tree trace omitted ${root}/$header"
    done
}

check_cxx_symbols() {
    local tree="$1"
    local profile="$2"
    local object="$3"
    local undefined
    local symbol
    local -a expected=(eventfd eventfd_read eventfd_write inotify_init inotify_init1 inotify_add_watch inotify_rm_watch)

    undefined="$(nm --undefined-only "$object")"
    for symbol in "${expected[@]}"; do
        grep -Eq "[[:space:]]${symbol}$" <<<"$undefined" ||
            fail "$tree $profile C++ probe does not retain C linkage for ${symbol}"
    done
    if grep -Eq '_Z.*(eventfd|inotify_)' <<<"$undefined"; then
        fail "$tree $profile C++ probe retained a mangled event-descriptor reference"
    fi
}

candidate_only=false
case "$#:${1-}" in
    0:) ;;
    1:--candidate-only) candidate_only=true ;;
    *) fail "usage: $0 [--candidate-only]" ;;
esac
require_native_linux_x86_64
for tool in grep mapfile mktemp nm realpath sed tr uname; do
    require_tool "$tool"
done
if ! "$candidate_only"; then
    [ -x "$ORACLE_CC" ] || fail "missing pinned musl oracle compiler"
fi
[ -x "$CANDIDATE_CC" ] || fail "missing raw native candidate compiler"
if ! "$candidate_only"; then
    [ -d "$MUSL_ROOT/include" ] || fail "missing pinned musl include tree"
fi
[ -d "$PROJECT_INCLUDE" ] || fail "missing project include tree"
[ -f "$C_PROBE" ] || fail "missing C eventfd/inotify ABI probe"
[ -f "$CXX_PROBE" ] || fail "missing C++ eventfd/inotify ABI probe"
[ "${#PROFILES[@]}" = "$EXPECTED_PROFILE_COUNT" ] || fail "profile roster drifted"
[ "${#AT_EMPTY_PATH_VISIBLE_PROFILES[@]}" = "$EXPECTED_AT_EMPTY_PATH_VISIBLE_PROFILE_COUNT" ] ||
    fail "AT_EMPTY_PATH visible profile roster drifted"
[ "${#AT_EMPTY_PATH_HIDDEN_PROFILES[@]}" = "$EXPECTED_AT_EMPTY_PATH_HIDDEN_PROFILE_COUNT" ] ||
    fail "AT_EMPTY_PATH hidden profile roster drifted"

if ! "$candidate_only"; then
    bash "$ROOT_DIR/compat/x86_64/run_musl_oracle.sh" >/dev/null
fi

candidate_compiler_builtin_include="$(run_compiler "$CANDIDATE_CC" -print-file-name=include)"
case "$candidate_compiler_builtin_include" in
    /*) ;;
    *) fail "raw candidate compiler did not report an absolute builtin include directory" ;;
esac
candidate_compiler_builtin_include="$(realpath "$candidate_compiler_builtin_include")"
[ -d "$candidate_compiler_builtin_include" ] || fail "missing raw candidate compiler builtin include directory"
[ "$candidate_compiler_builtin_include" != "$MUSL_ROOT/include" ] ||
    fail "compiler builtin include directory aliases the pinned musl tree"

work_dir="$(mktemp -d /tmp/crabc-x86-64-event-descriptor-header.XXXXXX)"
trap 'rm -rf -- "$work_dir"' EXIT

normal_completed=0
for profile in "${PROFILES[@]}"; do
    reference_trace="$work_dir/$profile.reference.trace"
    candidate_trace="$work_dir/$profile.candidate.trace"
    reference_object="$work_dir/$profile.reference.o"
    candidate_object="$work_dir/$profile.candidate.o"
    if ! "$candidate_only"; then
        if ! compile_profile reference "$profile" normal "$reference_trace" "$reference_object"; then
            fail "$profile pinned-musl reference failed: $(first_diagnostic "$reference_trace")"
        fi
        check_trace reference "$profile" "$reference_trace"
    fi
    if ! compile_profile candidate "$profile" normal "$candidate_trace" "$candidate_object"; then
        fail "$profile project-header candidate failed: $(first_diagnostic "$candidate_trace")"
    fi
    check_trace candidate "$profile" "$candidate_trace"
    case "$profile" in
        cxx17-*)
            if ! "$candidate_only"; then
                check_cxx_symbols reference "$profile" "$reference_object"
            fi
            check_cxx_symbols candidate "$profile" "$candidate_object"
            ;;
    esac
    normal_completed=$((normal_completed + 1))
done

hidden_completed=0
for profile in "${AT_EMPTY_PATH_HIDDEN_PROFILES[@]}"; do
    reference_trace="$work_dir/$profile.reference.at-empty-path-hidden.trace"
    candidate_trace="$work_dir/$profile.candidate.at-empty-path-hidden.trace"
    reference_object="$work_dir/$profile.reference.at-empty-path-hidden.o"
    candidate_object="$work_dir/$profile.candidate.at-empty-path-hidden.o"
    if ! "$candidate_only"; then
        if ! compile_profile reference "$profile" at-empty-path-hidden "$reference_trace" "$reference_object"; then
            fail "$profile pinned-musl reference did not hide AT_EMPTY_PATH: $(first_diagnostic "$reference_trace")"
        fi
        check_trace reference "$profile" "$reference_trace"
    fi
    if ! compile_profile candidate "$profile" at-empty-path-hidden "$candidate_trace" "$candidate_object"; then
        fail "$profile project header did not hide AT_EMPTY_PATH: $(first_diagnostic "$candidate_trace")"
    fi
    check_trace candidate "$profile" "$candidate_trace"
    hidden_completed=$((hidden_completed + 1))
done

[ "$normal_completed" = "$EXPECTED_PROFILE_COUNT" ] || fail "candidate normal profile completion drifted"
[ "$hidden_completed" = "$EXPECTED_AT_EMPTY_PATH_HIDDEN_PROFILE_COUNT" ] ||
    fail "candidate hidden profile completion drifted"
if "$candidate_only"; then
    printf 'x86 project-only C/C++ eventfd/inotify ABI matrix: PASS (%s profiles; AT_EMPTY_PATH GNU/BSD=%s strict/POSIX/XOPEN=%s; compile-only; no oracle)\n' \
        "$normal_completed" "$EXPECTED_AT_EMPTY_PATH_VISIBLE_PROFILE_COUNT" "$hidden_completed"
else
    printf 'x86 pinned-musl/project C/C++ eventfd/inotify ABI matrix: PASS (%s profiles; AT_EMPTY_PATH GNU/BSD=%s strict/POSIX/XOPEN=%s; compile-only)\n' \
        "$EXPECTED_PROFILE_COUNT" "$EXPECTED_AT_EMPTY_PATH_VISIBLE_PROFILE_COUNT" \
        "$EXPECTED_AT_EMPTY_PATH_HIDDEN_PROFILE_COUNT"
fi
