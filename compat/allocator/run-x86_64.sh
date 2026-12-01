#!/usr/bin/env bash
# Private native Linux/x86-64 fixed-mimalloc evidence launcher.
#
# This is intentionally not a second `scripts/dev.sh`: its closed command set
# cannot build crabc libc, ldso, crabc-rs, a sysroot, or a public x86 runtime.
# It exists solely to run the allocator evidence named in the x86 ledger.
set -euo pipefail

readonly ROOT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
eval "$(python3 -B "$ROOT_DIR/compat/x86_64/native_arch.py")"
readonly ARCH="$arch"
readonly PLATFORM="$platform"
readonly IMAGE="crabc-allocator-evidence:$ARCH"
readonly DOCKERFILE="$ROOT_DIR/compat/allocator/Dockerfile.$ARCH"
readonly WORK_BOUNDARY="$ROOT_DIR/.work/allocator-$ARCH"

usage() {
    cat <<'EOF'
Usage: ./compat/allocator/run-x86_64.sh <command> [arguments]

Mutable evidence, Cargo state, sources, and scratch stay under
.work/allocator-x86_64. CRABC_ALLOCATOR_X86_64_WORK_DIR may select a physical
descendant of that directory; external paths and named volumes are rejected.

For an execution-owner-admitted development run, an explicitly set
CRABC_ALLOCATOR_X86_64_CPU_LIMIT supplies Docker's finite CPU quota and an
explicit CARGO_BUILD_JOBS is forwarded to Cargo. Each value must be a positive
integer. Omitting either value preserves the canonical command's existing
resource semantics.

Private native Linux/x86-64 mimalloc evidence commands:
  image
  allocator --quick
  allocator-m1
  allocator-m1-read
  allocator-m1-clock-fallback
  allocator-m2
  allocator-m3 [--differential-only|--owner-only|--miri-only|--miri-ownership-only|--miri-guarded-ownership-only|--miri-page-ownership-only|--page-ownership-only|--queue-reorder-only]
  allocator-m4 [--check|--gate ID|--reader-tests|--operations-matrix [--read|--replay]]
  allocator-m4 --differential SCENARIO [--build-profile debug --valid-clients-only --source-profile PROFILE]
  allocator-m5 [--qualification-profile correctness|full] [--check|--gate ID|--reader-tests]
  allocator-m7 --differential options-environment|option-effects|statistics-level-one-output-merge|statistics-level-two-requested|statistics-level-two-bins|statistics-level-two-page-huge|statistics-aligned-debug
  allocator-m7 [--qualification-profile baseline|full] [--check|--gate ID|--reader-tests|--arena-print|--private-context-arena-print]
  allocator-m7 --configuration-differential --configuration-profile secure-1|secure-3|secure-5 [--replay]
  allocator-m8 [--check|--gate ID|--reader-tests]
  allocator-m9 [--profile baseline|full] [--check|--reader-tests|--validate-retained|--report PATH...]
  allocator-divergence-evidence [--profile correctness|full] [--check|--reader-tests]
  allocator-m10 [--profile correctness|baseline|full] [--check [--performance-receipt PATH] [--qualification-receipt PATH]|--build-audit|--reader-tests]
  allocator-tls | allocator-lifecycle [--only runtime-process-policy-first-arena] | allocator-startup-regular-arena [--reader-tests] | allocator-init-recursion | allocator-concurrent-init | allocator-initialization-tld [--reader-tests] | allocator-fault | allocator-fault-seam-inventory [--os-publication-receiver|--metadata-publication-receiver|--compile-only|--canonical-m2-vm-c-compile-regression|--retry-helper-regression|--timeout-clock-helper-regression|--placement-warning-helper-regression|--mbind-boundary-regression|--huge-branch-diagnosis|--reader-tests]
  allocator-release-evidence | allocator-api-coverage | allocator-cmake-modes
  allocator-header-modes | allocator-static-modes
  allocator-remote-free | allocator-live-owner-full-medium-remote-release | allocator-live-owner-full-medium-one-remote-unfull-reuse | allocator-direct-remote | allocator-mapped-reclaim | allocator-mapped-adoption | allocator-regular-mapped-reclaim
  allocator-direct-small-allocation-adoption
  allocator-unmapped-reabandon | allocator-on-demand | allocator-direct-on-demand
  allocator-aligned-overalloc-realloc
  allocator-regular-small
  allocator-direct-small-full-retire
  allocator-medium-full-retire
  allocator-full-non-direct-small-force-collect-post-exit
  allocator-full-direct-small-force-collect-post-exit
  allocator-dynamic-full-direct-small-one-remote-force-collect-to-mapped
  allocator-dynamic-full-direct-small-unmapped-reabandon
  allocator-dynamic-full-non-direct-small-one-remote-force-collect-to-mapped
  allocator-dynamic-full-non-direct-small-unmapped-reabandon
  allocator-dynamic-full-medium-one-remote-force-collect-to-mapped
  allocator-dynamic-full-medium-unmapped-reabandon
  allocator-dynamic-full-large-one-remote-force-collect-to-mapped
  allocator-dynamic-full-large-unmapped-reabandon
  allocator-dynamic-full-large-homogeneous-aggregate
  allocator-dynamic-full-medium-homogeneous-aggregate
  allocator-dynamic-full-singleton-homogeneous-aggregate
  allocator-dynamic-full-non-direct-small-homogeneous-aggregate
  allocator-later-thread-exit-full-direct-small-pages
  allocator-dynamic-nonfull-regular-pages-distinct-bin-aggregate
  allocator-automatic-pthread-destructor
  allocator-cancellation-pthread-destructor
  allocator-process-done-pthread-key
  allocator-automatic-arena-reservation [--reader-tests]
  allocator-dynamic-os-aligned-singleton
  allocator-dynamic-arena-singleton-post-exit
  allocator-mapped-post-exit
  allocator-retired-prepass | allocator-deferred-free-callback | allocator-aggregate-post-exit
  allocator-aggregate-still-live | allocator-aggregate-same-bin-still-live
  allocator-perf --smoke|--full [options]
  allocator-perf-engine [--smoke|--full] [--set architecture|matrix] [options] | allocator-perf-engine --reader-tests
  allocator-codegen-audit [options] | allocator-codegen-audit --reader-tests
  allocator-perf-integrated [--smoke|--full] [options]
  allocator-native-local-trace [--profile initial|worker]
  allocator-huge-registry | allocator-huge-reservation | allocator-huge-numa-qualification [--reader-tests]
  allocator-cold-arena-prefix-retry
  allocator-arena-destroy | allocator-m2-metadata-ownership
  allocator-medium-pressure-delayed-purge-fault
  allocator-m2-arena-lifecycle [--profile release|debug-1|stat-1|stat-2|all]
  allocator-heap-destroy
  allocator-heap-destroy-stale-theap
  allocator-reclaim-on-free
  allocator-subprocess-lifecycle
  allocator-heap-lifecycle [--faults] | allocator-m6-adapter [--matrix]
  allocator-m6-deleted-heap-remote-exit [--profile release|debug-1|stat-1|stat-2|--matrix] [--source-only|--diagnose|--read|--replay] [--mode before|after|both]
  allocator-m6-heap-delete-after-owner-exit [--profile release|debug-1|stat-1|stat-2|--matrix] [--source-only|--read|--replay]
  allocator-m6-heap-delete-with-attached-worker [--profile release|debug-1|stat-1|stat-2|--matrix] [--collect|--diagnose|--read|--replay]
  allocator-upstream-subprocess-stress
  allocator-upstream-heap-stress [--case WORKERS SCALE ITERATIONS]
  allocator-public-heap-alignment | allocator-public-theap [--debug|--matrix|--profile release|debug-1|stat-1|stat-2|guarded]
  allocator-heap-convenience [--read|--replay]
  allocator-m6 [--qualification-profile baseline|full] [--check|--reader-tests]
  allocator-unit [--filter module::tests::exact_test_name] | allocator-core-unit
  allocator-native-integration

This launcher rejects emulation and does not provide x86 crabc runtime,
libc, ldso, crabc-rs, sysroot, generic cargo, or shell commands.
EOF
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 2
}

parse_hardware_qualification_profile() {
    local flag="$1"
    shift
    hardware_qualification_profile=full
    hardware_qualification_selected=false
    hardware_qualification_arguments=()
    while [ "$#" -gt 0 ]; do
        if [ "$1" = "$flag" ]; then
            [ "$#" -ge 2 ] || fail "$flag requires baseline or full"
            [ "$hardware_qualification_selected" = false ] || fail "select one qualification profile"
            case "$2" in baseline|full) ;; *) fail "unknown qualification profile" ;; esac
            hardware_qualification_profile="$2"
            hardware_qualification_selected=true
            shift 2
        else
            hardware_qualification_arguments+=("$1")
            shift
        fi
    done
}

validate_positive_integer() {
    local name="$1"
    local value="$2"
    [[ "$value" =~ ^[1-9][0-9]*$ ]] || fail "$name must be a positive integer"
}

configure_execution_budget() {
    EXECUTION_BUDGET_ARGS=()
    if [[ -v CRABC_ALLOCATOR_X86_64_CPU_LIMIT ]]; then
        validate_positive_integer CRABC_ALLOCATOR_X86_64_CPU_LIMIT "$CRABC_ALLOCATOR_X86_64_CPU_LIMIT"
        EXECUTION_BUDGET_ARGS+=(--cpus "$CRABC_ALLOCATOR_X86_64_CPU_LIMIT")
    fi
    if [[ -v CARGO_BUILD_JOBS ]]; then
        validate_positive_integer CARGO_BUILD_JOBS "$CARGO_BUILD_JOBS"
        EXECUTION_BUDGET_ARGS+=(--env "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS")
    fi
}

normalize_absolute_path() {
    local path="${1#/}"
    local component
    local last_index
    local normalized=""
    local -a components=()

    while [ -n "$path" ]; do
        if [[ "$path" == */* ]]; then
            component="${path%%/*}"
            path="${path#*/}"
        else
            component="$path"
            path=""
        fi
        case "$component" in
            ""|.)
                ;;
            ..)
                if [ "${#components[@]}" -gt 0 ]; then
                    last_index=$((${#components[@]} - 1))
                    unset "components[$last_index]"
                fi
                ;;
            *)
                components+=("$component")
                ;;
        esac
    done

    for component in "${components[@]}"; do
        normalized="$normalized/$component"
    done
    printf '%s\n' "${normalized:-/}"
}

resolve_existing_directory() {
    local candidate="$1"
    local existing="$candidate"
    local missing_component
    local missing_suffix=""
    local physical_existing

    # Resolve every existing prefix physically before making the missing tail.
    # This catches a symlink below .work before `mkdir -p` could follow it.
    while [ ! -e "$existing" ] && [ ! -L "$existing" ]; do
        missing_component="${existing##*/}"
        missing_suffix="/$missing_component$missing_suffix"
        existing="${existing%/*}"
        if [ -z "$existing" ]; then
            existing="/"
        fi
    done
    if ! physical_existing="$(cd -P "$existing" 2>/dev/null && pwd)"; then
        return 1
    fi
    if [ -z "$missing_suffix" ]; then
        printf '%s\n' "$physical_existing"
    elif [ "$physical_existing" = "/" ]; then
        printf '%s\n' "$missing_suffix"
    else
        printf '%s%s\n' "$physical_existing" "$missing_suffix"
    fi
}

path_is_within_work_boundary() {
    [ "$1" = "$WORK_BOUNDARY" ] || [[ "$1" == "$WORK_BOUNDARY/"* ]]
}

configuration_error() {
    printf 'ERROR: %s\n' "$*" >&2
    return 1
}

resolve_bounded_directory() {
    local name="$1"
    local configured_path="$2"
    local relative_base="$3"
    local candidate
    local resolved

    if [[ "/$configured_path/" == */../* ]]; then
        configuration_error "$name must not contain '..' path components: $configured_path"
        return 1
    fi
    if [[ "$configured_path" == *:* ]]; then
        configuration_error "$name must be a host directory path, not Docker mount syntax: $configured_path"
        return 1
    fi
    if [[ "$configured_path" = /* ]]; then
        candidate="$configured_path"
    else
        candidate="$relative_base/$configured_path"
    fi
    candidate="$(normalize_absolute_path "$candidate")"
    if ! resolved="$(resolve_existing_directory "$candidate")"; then
        configuration_error "$name must name a directory: $candidate"
        return 1
    fi
    if ! path_is_within_work_boundary "$resolved"; then
        configuration_error "$name must resolve below $WORK_BOUNDARY: $resolved"
        return 1
    fi
    printf '%s\n' "$resolved"
}

configure_work_dir() {
    local physical_boundary
    local directory
    if ! physical_boundary="$(resolve_existing_directory "$WORK_BOUNDARY")" ||
        [ "$physical_boundary" != "$WORK_BOUNDARY" ]; then
        fail "allocator work boundary must be a physical checkout directory"
    fi
    WORK_DIR="$(resolve_bounded_directory CRABC_ALLOCATOR_X86_64_WORK_DIR \
        "${CRABC_ALLOCATOR_X86_64_WORK_DIR:-$WORK_BOUNDARY}" "$ROOT_DIR")" || exit 2
    # Validate all fixed runner roots before Docker or mkdir can follow them.
    for directory in target cargo tmp reports allocator-cache; do
        resolve_bounded_directory "$directory" "$WORK_DIR/$directory" "$WORK_DIR" \
            >/dev/null || exit 2
    done
}

require_native_x86_64_host() {
    local docker_arch
    docker_arch="$(docker info --format '{{.Architecture}}')" || fail "cannot identify Docker host architecture"
    case "$ARCH:$docker_arch" in
        x86_64:x86_64|x86_64:amd64|aarch64:aarch64|aarch64:arm64) ;;
        *) fail "native allocator evidence refuses emulation (host: $ARCH, Docker: $docker_arch)" ;;
    esac
}

build_image() {
    configure_work_dir
    require_native_x86_64_host
    docker build \
        --platform "$PLATFORM" \
        --tag "$IMAGE" \
        --file "$DOCKERFILE" \
        "$ROOT_DIR"
}

ensure_image() {
    configure_work_dir
    require_native_x86_64_host
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
        build_image
    fi
    local identity
    identity="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMAGE")"
    if [ "$identity" != "$PLATFORM" ]; then
        fail "$IMAGE is $identity; rebuild it with ./compat/allocator/run-x86_64.sh image"
    fi
    ALLOCATOR_IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE")" \
        || fail "cannot resolve allocator image identity"
    [[ "$ALLOCATOR_IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ ]] \
        || fail "allocator image did not provide an immutable image identity"
    local rust_channel
    rust_channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$ROOT_DIR/rust-toolchain.toml")"
    [[ "$rust_channel" =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] \
        || fail "allocator Rust channel is not a dated nightly"
    if [ "$ARCH" = x86_64 ]; then
    docker run --rm --read-only --network none --platform "$PLATFORM" \
        --env RUSTC_WRAPPER=/usr/local/bin/kache \
        --env CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=/usr/local/bin/crabc-x86_64-mold-gcc \
        --entrypoint /bin/sh "$ALLOCATOR_IMAGE_ID" -ec '
            test "$(uname -m)" = x86_64
            test "$(rustup show active-toolchain)" = "$1-x86_64-unknown-linux-musl (default)"
            test "$(rustc -vV | sed -n "s/^host: //p")" = x86_64-unknown-linux-musl
            test -f "$(rustc --print target-libdir)/self-contained/libunwind.a"
            test "$(cat /opt/musl-1.2.6/.crabc-oracle)" = "$2"
            sha256sum -c /usr/local/share/crabc-allocator-image-tools.sha256 >/dev/null
            /opt/musl-1.2.6/lib/libc.so 2>&1 | grep -F "Version 1.2.6" >/dev/null
            cmake --version >/dev/null
            cargo miri --version >/dev/null
        ' allocator-image-authentication "$rust_channel" \
        "$(python3 -B "$ROOT_DIR/compat/x86_64/musl_oracle.py" --pins "$ROOT_DIR/compat/upstreams.toml" manifest)" \
        || fail "allocator image authentication failed; rebuild with ./compat/allocator/run-x86_64.sh image"
    else
        docker run --rm --read-only --network none --platform "$PLATFORM" \
            --env RUSTC_WRAPPER=/usr/local/bin/kache \
            --env CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/usr/local/bin/crabc-aarch64-mold-gcc \
            --entrypoint /bin/sh "$ALLOCATOR_IMAGE_ID" -ec '
                test "$(uname -m)" = "$3"
                test "$(rustup show active-toolchain)" = "$1-$3-unknown-linux-musl (default)"
                test "$(rustc -vV | sed -n "s/^host: //p")" = "$3-unknown-linux-musl"
                test -f "$(rustc --print target-libdir)/self-contained/libunwind.a"
                test "$(cat /opt/musl-1.2.6/.crabc-oracle)" = "$2"
                sha256sum -c /usr/local/share/crabc-allocator-image-tools.sha256 >/dev/null
                /opt/musl-1.2.6/lib/libc.so 2>&1 | grep -F "Version 1.2.6" >/dev/null
                cmake --version >/dev/null
                cargo miri --version >/dev/null
            ' allocator-image-authentication "$rust_channel" \
            "$(python3 -B "$ROOT_DIR/compat/x86_64/musl_oracle.py" --pins "$ROOT_DIR/compat/upstreams.toml" --architecture "$ARCH" manifest)" "$ARCH" \
            || fail "allocator image authentication failed; rebuild with ./compat/allocator/run-x86_64.sh image"
    fi
}

linked_worktree_git_mounts() {
    # A linked worktree's `.git` is a file whose gitdir points outside the
    # `/workspace` bind mount. Git must see those exact files to attest the
    # checked-out revision; copying status or inventing a clean state would
    # make a native report meaningless. Mount the real worktree view and its
    # common metadata read-only at their original absolute paths so ordinary
    # Git discovery from `/workspace` follows the existing gitfile unchanged.
    #
    # Do not set GIT_DIR/GIT_WORK_TREE in the container. The runner also uses
    # Git for operations that are not this checkout (for example `ls-remote`),
    # and a global override would contaminate those independent commands.
    GIT_METADATA_MOUNTS=()
    [ -e "$ROOT_DIR/.git" ] || return 0

    local git_common_dir
    local git_dir
    local physical_common_dir
    local physical_git_dir
    git_common_dir="$(git -C "$ROOT_DIR" rev-parse --path-format=absolute --git-common-dir)" \
        || fail "cannot locate allocator worktree Git common directory"
    git_dir="$(git -C "$ROOT_DIR" rev-parse --path-format=absolute --git-dir)" \
        || fail "cannot locate allocator worktree Git directory"
    physical_common_dir="$(cd -P "$git_common_dir" 2>/dev/null && pwd)" \
        || fail "allocator worktree Git common directory is not physical"
    physical_git_dir="$(cd -P "$git_dir" 2>/dev/null && pwd)" \
        || fail "allocator worktree Git directory is not physical"
    case "$physical_git_dir" in
        "$physical_common_dir"|"$physical_common_dir"/*) ;;
        *) fail "allocator worktree Git directory is outside its common metadata" ;;
    esac

    GIT_METADATA_MOUNTS=(
        --volume "$physical_common_dir:$physical_common_dir:ro"
        --volume "$ROOT_DIR:$ROOT_DIR:ro"
    )
}

run_in_container() {
    # Contain old runner spellings as well as the CRABC_WORK_DIR-aware paths.
    # Keep /opt/cargo/bin from the pinned image visible; only Cargo's mutable
    # home moves into the checkout.
    mkdir -p "$WORK_DIR/target" "$WORK_DIR/cargo" "$WORK_DIR/tmp" \
        "$WORK_DIR/reports" "$WORK_DIR/allocator-cache"
    linked_worktree_git_mounts
    local input_mount_mode="" temporary_mount="$WORK_DIR/tmp"
    local -a reader_args=()
    if [ "${1:-}" = --read-only-retained-inputs ]; then
        shift
        input_mount_mode=:ro
        temporary_mount="$(mktemp -d "$WORK_DIR/tmp/retained-reader.XXXXXX")"
        reader_args=(--read-only --network none --user "$(id -u):$(id -g)")
    fi
    local -a capability_args=()
    local execution_image="$ALLOCATOR_IMAGE_ID"
    local qualification_context=false
    if [ "${1:-}" = --with-pinned-core-qualification ]; then
        qualification_context=true
        shift
        set -- --with-pinned-core-image "$@"
    fi
    if [ "${1:-}" = --with-pinned-core-image ]; then
        shift
        local core_image_id
        core_image_id="$(python3 -B -c \
            'import sys; sys.path.insert(0, sys.argv[1]); import core_image; print(core_image.CORE_IMAGE_ID)' \
            "$ROOT_DIR/compat/x86_64")" \
            || fail "cannot read the pinned core evidence image identity"
        [[ "$core_image_id" =~ ^sha256:[0-9a-f]{64}$ ]] \
            || fail "core evidence image identity is not an immutable digest"
        local core_platform
        core_platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$core_image_id")" \
            || fail "pinned core evidence image is unavailable"
        [ "$core_platform" = "linux/amd64" ] \
            || fail "pinned core evidence image is $core_platform, expected linux/amd64"
        execution_image="$core_image_id"
    fi
    # Only the hardware huge-page job needs this mmap permission.  Retain the
    # default seccomp and every other Docker control; its one-page preflight
    # records whether the active policy actually permits mbind.
    if [ "${1:-}" = --with-ipc-lock ]; then
        capability_args=(--cap-add=IPC_LOCK)
        shift
    fi
    local image_id
    if [ "$qualification_context" = true ]; then
        image_id="$(docker image inspect --format "$image_inspect_format" "$execution_image")" \
            || fail "cannot resolve immutable image identity for $execution_image"
    else
        image_id="$(docker image inspect --format '{{.Id}}' "$execution_image")" \
            || fail "cannot resolve immutable image identity for $execution_image"
    fi
    [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] \
        || fail "$execution_image did not provide an immutable image identity"
    # Receipts and executions must name the same inspected bytes even if the
    # development tag changes between inspection and container creation.
    execution_image="$image_id"
    local -a context_args=(
        --env CARGO_HOME=/workspace/.work/allocator-$ARCH/cargo
        --env CARGO_TARGET_DIR=/workspace/.work/allocator-$ARCH/target
        --env CRABC_WORK_DIR=/workspace/.work/allocator-$ARCH
        --env TMPDIR=/workspace/.work/allocator-$ARCH/tmp
    )
    if [ "$qualification_context" = true ]; then
        local core_work="$ROOT_DIR/.work/x86_64"
        mkdir -p "$core_work/cargo" "$core_work/tmp"
        context_args=(
            --user "$(id -u):$(id -g)"
            --env CARGO_HOME=/workspace/.work/x86_64/cargo
            --env CRABC_WORK_DIR=/workspace/.work/x86_64
            --env TMPDIR=/workspace/.work/x86_64/tmp
            --env RUSTUP_HOME=/opt/rustup
            --env PATH=/opt/cargo/bin:/usr/local/bin:/usr/bin:/bin
            --volume "$WORK_DIR/allocator-cache:/workspace/.work/x86_64/allocator-cache:ro"
        )
    fi
    # Keep allocator aborts from creating core files in the shared checkout.
    docker run --rm --init "${reader_args[@]}" "${capability_args[@]}" "${EXECUTION_BUDGET_ARGS[@]}" \
        --env RUSTC_WRAPPER=/usr/local/bin/kache \
        --env CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=/usr/local/bin/crabc-x86_64-mold-gcc \
        --ulimit core=0:0 \
        --ulimit memlock=67108864:67108864 \
        --platform "$PLATFORM" \
        --workdir /workspace \
        "${context_args[@]}" \
        --env CRABC_ALLOCATOR_EVIDENCE_ARCH="$ARCH" \
        --env CRABC_EXECUTION_MODE=native \
        --env CRABC_HOST_ARCH="$ARCH" \
        --env CRABC_ALLOCATOR_EVIDENCE_IMAGE_ID="$image_id" \
        --env MUSL_REFERENCE_LIBDIR=/opt/musl-1.2.6/lib \
        --env PYTHONDONTWRITEBYTECODE=1 \
        --env GIT_CONFIG_COUNT=1 \
        --env GIT_CONFIG_KEY_0=safe.directory \
        --env GIT_CONFIG_VALUE_0=/workspace \
        --volume "$ROOT_DIR:/workspace$input_mount_mode" \
        --volume "$WORK_DIR:/workspace/.work/allocator-$ARCH$input_mount_mode" \
        --volume "$WORK_DIR/target:/workspace/target$input_mount_mode" \
        --volume "$WORK_DIR/reports:/workspace/compat/reports$input_mount_mode" \
        --volume "$WORK_DIR/allocator-cache:/workspace/compat/allocator/.cache$input_mount_mode" \
        --volume "$temporary_mount:/tmp" \
        --volume "$temporary_mount:/workspace/.work/allocator-$ARCH/tmp" \
        "${GIT_METADATA_MOUNTS[@]}" \
        "$execution_image" "$@"
}

if [ "$#" -eq 0 ]; then
    usage >&2
    exit 2
fi

command="$1"
shift

# Reject unsupported commands before probing the host or Docker. This makes
# the absence of a generic x86 development surface an observable boundary.
case "$command" in
    --help|-h)
        if [ "$#" -ne 0 ]; then
            usage >&2
            exit 2
        fi
        usage
        exit 0
        ;;
    allocator-m1-clock-fallback|allocator-m1-read)
        ;;
    allocator-public-theap)
        ;;
    allocator-dynamic-full-direct-small-unmapped-reabandon|image|allocator|allocator-m1|allocator-m2|allocator-m3|allocator-m5|allocator-m4|allocator-m7|allocator-m8|allocator-m9|allocator-m10|allocator-divergence-evidence|allocator-tls|allocator-lifecycle|allocator-startup-regular-arena|allocator-initialization-tld|allocator-fault|allocator-fault-seam-inventory|allocator-release-evidence|allocator-api-coverage|allocator-cmake-modes|allocator-header-modes|allocator-static-modes|allocator-remote-free|allocator-live-owner-full-medium-remote-release|allocator-live-owner-full-medium-one-remote-unfull-reuse|allocator-direct-remote|allocator-mapped-reclaim|allocator-mapped-adoption|allocator-regular-mapped-reclaim|allocator-direct-small-allocation-adoption|allocator-unmapped-reabandon|allocator-on-demand|allocator-direct-on-demand|allocator-aligned-overalloc-realloc|allocator-regular-small|allocator-direct-small-full-retire|allocator-medium-full-retire|allocator-full-non-direct-small-force-collect-post-exit|allocator-full-direct-small-force-collect-post-exit|allocator-dynamic-full-direct-small-one-remote-force-collect-to-mapped|allocator-dynamic-full-direct-small-unmapped-reabandon|allocator-dynamic-full-non-direct-small-one-remote-force-collect-to-mapped|allocator-dynamic-full-non-direct-small-unmapped-reabandon|allocator-dynamic-full-medium-one-remote-force-collect-to-mapped|allocator-dynamic-full-medium-unmapped-reabandon|allocator-dynamic-full-large-one-remote-force-collect-to-mapped|allocator-dynamic-full-large-unmapped-reabandon|allocator-dynamic-full-large-homogeneous-aggregate|allocator-dynamic-full-medium-homogeneous-aggregate|allocator-dynamic-full-singleton-homogeneous-aggregate|allocator-dynamic-full-non-direct-small-homogeneous-aggregate|allocator-later-thread-exit-full-direct-small-pages|allocator-dynamic-nonfull-regular-pages-distinct-bin-aggregate|allocator-automatic-pthread-destructor|allocator-cancellation-pthread-destructor|allocator-process-done-pthread-key|allocator-automatic-arena-reservation|allocator-dynamic-os-aligned-singleton|allocator-dynamic-arena-singleton-post-exit|allocator-mapped-post-exit|allocator-retired-prepass|allocator-deferred-free-callback|allocator-aggregate-post-exit|allocator-aggregate-still-live|allocator-aggregate-same-bin-still-live|allocator-perf|allocator-perf-engine|allocator-perf-integrated|allocator-codegen-audit|allocator-native-local-trace|allocator-huge-registry|allocator-huge-reservation|allocator-huge-numa-qualification|allocator-cold-arena-prefix-retry|allocator-arena-destroy|allocator-m2-arena-lifecycle|allocator-m2-metadata-ownership|allocator-heap-destroy|allocator-heap-destroy-stale-theap|allocator-reclaim-on-free|allocator-subprocess-lifecycle|allocator-heap-lifecycle|allocator-m6-adapter|allocator-public-heap-alignment|allocator-heap-convenience|allocator-upstream-subprocess-stress|allocator-upstream-heap-stress|allocator-m6|allocator-unit|allocator-native-integration|allocator-core-unit)
        ;;
    allocator-m6-deleted-heap-remote-exit|allocator-m6-heap-delete-after-owner-exit|allocator-m6-heap-delete-with-attached-worker)
        ;;
    allocator-medium-pressure-delayed-purge-fault)
        ;;
    allocator-init-recursion|allocator-concurrent-init)
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac

configure_execution_budget
if [ "$ARCH" = aarch64 ]; then
    case "$command" in
        image|allocator-unit|allocator-native-integration|allocator-m1|allocator-m1-read|allocator-m2) ;;
        *) fail "allocator command $command is not qualified on aarch64" ;;
    esac
fi

case "$command" in
    image)
        [ "$#" -eq 0 ] || fail "image takes no arguments"
        build_image
        ;;
    allocator)
        [ "$#" -eq 1 ] && [ "$1" = "--quick" ] || fail "allocator requires exactly --quick"
        ensure_image
        run_in_container python3 compat/allocator/run.py --quick
        ;;
    allocator-m1)
        [ "$#" -eq 0 ] || fail "allocator-m1 takes no arguments"
        ensure_image
        if [ "$ARCH" = x86_64 ]; then
            run_in_container python3 compat/allocator/run.py --m1 --offline
        else
            run_in_container python3 compat/allocator/run.py --m1 --offline --architecture "$ARCH"
        fi
        ;;
    allocator-m1-read)
        [ "$#" -eq 0 ] || fail "allocator-m1-read takes no arguments"
        [ "$ARCH" = aarch64 ] || fail "allocator-m1-read is available on aarch64"
        ensure_image
        run_in_container python3 -B compat/allocator/x86_64_foundation_gate_receipts.py m1 --architecture "$ARCH"
        ;;
    allocator-m1-clock-fallback)
        [ "$#" -eq 0 ] || fail "allocator-m1-clock-fallback takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/m1_clock_fallback_x86_64.py --offline
        ;;
    allocator-m2)
        [ "$#" -eq 0 ] || fail "allocator-m2 takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/run.py --m2 --offline
        ;;
    allocator-m4)
        if [ "$#" -eq 0 ]; then
            m4_command=(python3 compat/allocator/x86_64_m4_gate.py --offline)
        elif [ "$#" -eq 1 ] && [ "$1" = --check ]; then
            m4_command=(python3 compat/allocator/x86_64_m4_gate.py --check)
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            m4_command=(python3 compat/allocator/tests/test_x86_64_m4_gate.py)
        elif [ "$#" -eq 2 ] && [ "$1" = --gate ]; then
            m4_command=(python3 compat/allocator/x86_64_m4_gate.py --offline --gate "$2")
        elif [ "${1:-}" = --differential ]; then
            m4_command=(python3 compat/allocator/x86_64_m4_gate.py --offline "$@")
        elif [ "${1:-}" = --operations-matrix ]; then
            shift
            m4_command=(python3 compat/allocator/x86_64_m4_gate.py --offline --operations-matrix)
            m4_read=0 m4_replay=0
            for argument in "$@"; do
                case "$argument" in
                    --read) [ "$m4_read" -eq 0 ] || fail "duplicate --read"; m4_read=1 ;;
                    --replay) [ "$m4_replay" -eq 0 ] || fail "duplicate --replay"; m4_replay=1 ;;
                    *) fail "operation matrix accepts only --read or --replay" ;;
                esac
                m4_command+=("$argument")
            done
            if [ "$m4_read" -eq 1 ] || [ "$m4_replay" -eq 1 ]; then
                m4_command=(--read-only-retained-inputs "${m4_command[@]}")
            fi
        else
            fail "allocator-m4 accepts --check, --gate ID, --reader-tests, --differential SCENARIO, or --operations-matrix [--read|--replay]"
        fi
        ensure_image
        run_in_container "${m4_command[@]}"
        ;;
    allocator-m5)
        m5_profile=correctness
        m5_profile_selected=false
        m5_arguments=()
        while [ "$#" -gt 0 ]; do
            if [ "$1" = --qualification-profile ]; then
                [ "$#" -ge 2 ] || fail "allocator-m5 --qualification-profile requires correctness or full"
                [ "$m5_profile_selected" = false ] || fail "allocator-m5 accepts one qualification profile"
                case "$2" in correctness|full) ;; *) fail "allocator-m5 has an unknown qualification profile" ;; esac
                m5_profile="$2"
                m5_profile_selected=true
                shift 2
            else
                m5_arguments+=("$1")
                shift
            fi
        done
        set -- "${m5_arguments[@]}"
        if [ "$#" -eq 0 ]; then
            m5_command=(python3 compat/allocator/x86_64_m5_gate.py)
        elif [ "$#" -eq 1 ] && [ "$1" = --check ]; then
            m5_command=(python3 compat/allocator/x86_64_m5_gate.py --check)
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            m5_command=(python3 compat/allocator/tests/test_x86_64_m5_gate.py)
        elif [ "$#" -eq 2 ] && [ "$1" = --gate ]; then
            m5_command=(python3 compat/allocator/x86_64_m5_gate.py --gate "$2")
        else
            fail "allocator-m5 accepts only --check, --gate ID, or --reader-tests"
        fi
        if [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            [ "$m5_profile_selected" = false ] || fail "allocator-m5 reader-tests does not select a qualification profile"
        else
            m5_command+=(--qualification-profile "$m5_profile")
        fi
        ensure_image
        run_in_container "${m5_command[@]}"
        ;;
    allocator-m8)
        # Installed-product evidence commands start
        # their own native containers, so it runs on this native host; the
        # native-host check above supplies the provenance it requires.
        if [ "$#" -eq 0 ]; then
            m8_command=(python3 -B compat/allocator/x86_64_m8_gate.py)
        elif [ "$#" -eq 1 ] && [ "$1" = --check ]; then
            m8_command=(python3 -B compat/allocator/x86_64_m8_gate.py --check)
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            m8_command=(python3 -B compat/allocator/tests/test_x86_64_m8_gate.py)
        elif [ "$#" -eq 2 ] && [ "$1" = --gate ]; then
            m8_command=(python3 -B compat/allocator/x86_64_m8_gate.py --gate "$2")
        else
            fail "allocator-m8 accepts only --check, --gate ID, or --reader-tests"
        fi
        (cd "$ROOT_DIR" && CRABC_EXECUTION_MODE=native CRABC_HOST_ARCH=x86_64 "${m8_command[@]}")
        ;;
    allocator-m7)
        parse_hardware_qualification_profile --qualification-profile "$@"
        set -- "${hardware_qualification_arguments[@]}"
        if [ "$#" -eq 0 ]; then
            m7_command=(python3 compat/allocator/x86_64_m7_gate.py)
        elif [ "$#" -eq 1 ] && [ "$1" = --check ]; then
            m7_command=(python3 compat/allocator/x86_64_m7_gate.py --check)
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            m7_command=(python3 compat/allocator/tests/test_x86_64_m7_gate.py)
        elif [ "$#" -eq 1 ] && [ "$1" = --arena-print ]; then
            m7_command=(python3 compat/allocator/x86_64_m7_arena_print.py --offline)
        elif [ "$#" -eq 1 ] && [ "$1" = --private-context-arena-print ]; then
            m7_command=(python3 compat/allocator/x86_64_m7_gate.py --private-context-arena-print)
        elif [ "$#" -eq 2 ] && [ "$1" = --differential ]; then
            [ "$hardware_qualification_selected" = false ] || fail "development traces do not select a qualification profile"
            case "$2" in
                options-environment|option-effects|statistics-level-one-output-merge|statistics-level-two-requested|statistics-level-two-bins|statistics-level-two-page-huge|statistics-aligned-debug) ;;
                *) fail "unknown M7 development trace" ;;
            esac
            m7_command=(python3 compat/allocator/x86_64_m7_gate.py --offline --development-trace "$2")
        elif [ "$#" -eq 3 ] || [ "$#" -eq 4 ]; then
            if [ "$#" -eq 4 ] && [ "$4" != --replay ]; then
                fail "allocator-m7 configuration differential accepts only an optional trailing --replay"
            fi
            if [ "$1" = --configuration-differential ]; then
                [ "$2" = --configuration-profile ] || fail "allocator-m7 configuration differential requires --configuration-profile"
                m7_configuration_profile="$3"
            elif [ "$1" = --configuration-profile ] && [ "$3" = --configuration-differential ]; then
                m7_configuration_profile="$2"
            else
                fail "allocator-m7 configuration differential requires --configuration-differential and --configuration-profile"
            fi
            case "$m7_configuration_profile" in
                secure-1|secure-3|secure-5) ;;
                *) fail "allocator-m7 configuration profile must be secure-1, secure-3, or secure-5" ;;
            esac
            if [ "$#" -eq 4 ]; then
                m7_command=(python3 compat/allocator/x86_64_m7_gate.py --configuration-replay
                    --configuration-profile "$m7_configuration_profile")
            else
                m7_command=(python3 compat/allocator/x86_64_m7_gate.py --offline
                    --configuration-differential --configuration-profile "$m7_configuration_profile")
            fi
        elif [ "$#" -eq 2 ] && [ "$1" = --gate ]; then
            m7_command=(python3 compat/allocator/x86_64_m7_gate.py --gate "$2")
        else
            fail "allocator-m7 accepts only --check, --gate ID, --reader-tests, --arena-print, --private-context-arena-print, --differential TRACE, or --configuration-differential --configuration-profile secure-1|secure-3|secure-5 [--replay]"
        fi
        case "${1:-}" in
            --reader-tests|--arena-print|--private-context-arena-print|--differential|--configuration-differential|--configuration-profile)
                [ "$hardware_qualification_selected" = false ] || fail "this operation does not select a qualification profile"
                ;;
            *) m7_command+=(--qualification-profile "$hardware_qualification_profile") ;;
        esac
        ensure_image
        run_in_container "${m7_command[@]}"
        ;;
    allocator-m9)
        parse_hardware_qualification_profile --profile "$@"
        set -- "${hardware_qualification_arguments[@]}"
        # Qualification rereads retained measurements without measuring.
        m9_physical_reader=false
        m9_retained_reader=false
        if [ "$#" -eq 1 ] && [ "$1" = --check ]; then
            m9_command=(python3 compat/allocator/x86_64_m9_gate.py --check)
        elif [ "$#" -eq 1 ] && [ "$1" = --validate-retained ]; then
            m9_physical_reader=true
            m9_retained_reader=true
            m9_command=(python3 compat/allocator/x86_64_m9_gate.py --validate-retained)
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            [ "$hardware_qualification_selected" = false ] || fail "reader-tests does not select a qualification profile"
            m9_command=(python3 compat/allocator/tests/test_x86_64_m9_gate.py)
        else
            m9_physical_reader=true
            m9_command=(python3 compat/allocator/x86_64_m9_gate.py)
            while [ "$#" -gt 0 ]; do
                [ "$#" -ge 2 ] && [ "$1" = --report ] \
                    || fail "allocator-m9 accepts only --check, --reader-tests, or --report PATH..."
                m9_command+=(--report "$2")
                shift 2
            done
        fi
        if [ "${1:-}" != --reader-tests ]; then
            m9_command+=(--profile "$hardware_qualification_profile")
        fi
        ensure_image
        if [ "$m9_physical_reader" = true ]; then
            # Engine reports require their allocator producer's tool/image
            # identity. Integrated reports retain their separate core-product
            # provenance and are inspected here without building those products.
            if [ "$m9_retained_reader" = true ]; then
                [ "$WORK_DIR" = "$WORK_BOUNDARY" ] \
                    || fail "retained M9 qualification requires the canonical allocator work directory"
                run_in_container --read-only-retained-inputs "${m9_command[@]}"
            else
                run_in_container "${m9_command[@]}"
            fi
        else
            run_in_container "${m9_command[@]}"
        fi
        ;;
    allocator-m10)
        # Promotion requires prerequisite qualification and a native artifact
        # audit; this check never edits the default backend line.
        m10_profile=correctness
        m10_profile_selected=false
        m10_arguments=()
        while [ "$#" -gt 0 ]; do
            if [ "$1" = --profile ]; then
                [ "$#" -ge 2 ] || fail "allocator-m10 --profile requires correctness, baseline or full"
                [ "$m10_profile_selected" = false ] || fail "allocator-m10 accepts one qualification profile"
                case "$2" in correctness|baseline|full) ;; *) fail "allocator-m10 has an unknown qualification profile" ;; esac
                m10_profile="$2"
                m10_profile_selected=true
                shift 2
            else
                m10_arguments+=("$1")
                shift
            fi
        done
        set -- "${m10_arguments[@]}"
        if [ "$#" -ge 1 ] && [ "$1" = --check ]; then
            m10_command=(python3 compat/allocator/x86_64_m10_gate.py "$@")
        elif [ "$#" -eq 1 ] && [ "$1" = --build-audit ]; then
            m10_command=(python3 compat/allocator/x86_64_m10_gate.py --build-audit)
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            m10_command=(python3 compat/allocator/tests/test_x86_64_m10_gate.py)
        else
            fail "allocator-m10 accepts --check [--performance-receipt PATH] [--qualification-receipt PATH], --build-audit, or --reader-tests"
        fi
        if [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            [ "$m10_profile_selected" = false ] || fail "allocator-m10 reader-tests does not select a qualification profile"
        else
            m10_command+=(--profile "$m10_profile")
        fi
        configure_work_dir
        if [ "${1:-}" != --reader-tests ]; then
            if [ "$m10_profile" != correctness ]; then
                [ "$WORK_DIR" = "$WORK_BOUNDARY" ] \
                    || fail "M10 qualification requires the canonical allocator work directory"
            fi
            mkdir -p "$WORK_DIR/target/compat/allocator/x86_64/m10-gate"
            [ -w "$WORK_DIR/target/compat/allocator/x86_64/m10-gate" ] \
                || fail "canonical M10 output directory is not writable by the invoking user"
        fi
        ensure_image
        if { [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; } \
            || { [ "$m10_profile" = correctness ] && [ "${1:-}" = --check ]; }; then
            run_in_container "${m10_command[@]}"
        else
            # The full runtime chain and release reader own the core image's
            # tools and environment; allocator evidence keeps its own paths.
            run_in_container --with-pinned-core-qualification "${m10_command[@]}"
        fi
        ;;
    allocator-divergence-evidence)
        divergence_profile=correctness
        divergence_profile_selected=false
        divergence_arguments=()
        while [ "$#" -gt 0 ]; do
            if [ "$1" = --profile ]; then
                [ "$#" -ge 2 ] || fail "allocator-divergence-evidence --profile requires correctness or full"
                [ "$divergence_profile_selected" = false ] || fail "allocator-divergence-evidence accepts one profile"
                case "$2" in correctness|full) ;; *) fail "allocator-divergence-evidence has an unknown profile" ;; esac
                divergence_profile="$2"
                divergence_profile_selected=true
                shift 2
            else
                divergence_arguments+=("$1")
                shift
            fi
        done
        set -- "${divergence_arguments[@]}"
        if [ "$#" -eq 0 ]; then
            divergence_command=(python3 compat/allocator/divergence_evidence.py)
        elif [ "$#" -eq 1 ] && [ "$1" = --check ]; then
            divergence_command=(python3 compat/allocator/divergence_evidence.py --check)
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            [ "$divergence_profile_selected" = false ] || fail "allocator-divergence-evidence reader-tests does not select a profile"
            divergence_command=(python3 compat/allocator/tests/test_divergence_evidence.py)
        else
            fail "allocator-divergence-evidence accepts --check or --reader-tests and an applicable --profile correctness|full"
        fi
        if [ "$#" -eq 0 ] || [ "$1" != --reader-tests ]; then
            divergence_command+=(--profile "$divergence_profile")
        fi
        ensure_image
        run_in_container "${divergence_command[@]}"
        ;;
    allocator-m3)
        # Verify the pinned tag identity online once, then
        # reuses the checkout-local attestation cache.
        ensure_image
        if [ "$#" -eq 0 ]; then
            run_in_container python3 compat/allocator/m3_x86_64.py
        elif [ "$#" -eq 1 ] && { [ "$1" = --differential-only ] || [ "$1" = --owner-only ] || [ "$1" = --miri-only ] || [ "$1" = --miri-ownership-only ] || [ "$1" = --miri-guarded-ownership-only ] || [ "$1" = --miri-page-ownership-only ] || [ "$1" = --page-ownership-only ] || [ "$1" = --queue-reorder-only ]; }; then
            run_in_container python3 compat/allocator/m3_x86_64.py "$1"
        else
            fail "allocator-m3 accepts only --differential-only, --owner-only, --miri-only, --miri-ownership-only, --miri-guarded-ownership-only, --miri-page-ownership-only, --page-ownership-only, or --queue-reorder-only"
        fi
        ;;
    allocator-tls)
        [ "$#" -eq 0 ] || fail "allocator-tls takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/tls-codegen/run-x86_64.py
        ;;
    allocator-lifecycle)
        if [ "$#" -ne 0 ]; then
            [ "$#" -eq 2 ] && [ "$1" = "--only" ] \
                && [ "$2" = "runtime-process-policy-first-arena" ] \
                || fail "allocator-lifecycle accepts only --only runtime-process-policy-first-arena"
        fi
        ensure_image
        if [ "$#" -eq 0 ]; then
            run_in_container python3 compat/allocator/x86_64_lifecycle_evidence.py
        else
            run_in_container python3 compat/allocator/x86_64_lifecycle_evidence.py \
                --only-runtime-first-arena-policy
        fi
        ;;
    allocator-startup-regular-arena)
        ensure_image
        if [ "$#" -eq 0 ]; then
            run_in_container python3 compat/allocator/x86_64_startup_regular_arena_evidence.py
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            run_in_container python3 compat/allocator/tests/test_x86_64_startup_regular_arena_evidence.py
            run_in_container python3 compat/allocator/tests/test_x86_64_source_map.py
        else
            fail "allocator-startup-regular-arena accepts only --reader-tests"
        fi
        ;;
    allocator-init-recursion)
        [ "$#" -eq 0 ] || fail "allocator-init-recursion takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_init_recursion_evidence.py --offline
        ;;
    allocator-concurrent-init)
        [ "$#" -eq 0 ] || fail "allocator-concurrent-init takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_m2_concurrent_init.py --offline
        ;;
    allocator-initialization-tld)
        [ "$#" -eq 0 ] || { [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; } \
            || fail "allocator-initialization-tld accepts only --reader-tests"
        ensure_image
        if [ "$#" -eq 0 ]; then
            run_in_container python3 compat/allocator/x86_64_initialization_tld_evidence.py --offline
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            run_in_container python3 compat/allocator/test_x86_64_initialization_tld_evidence.py
            run_in_container python3 compat/allocator/tests/test_x86_64_source_map.py
        else
            fail "allocator-initialization-tld accepts only --reader-tests"
        fi
        ;;
    allocator-fault)
        [ "$#" -eq 0 ] || fail "allocator-fault takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_fault_evidence.py
        ;;
    allocator-fault-seam-inventory)
        ensure_image
        if [ "$#" -eq 0 ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline
        elif [ "$#" -eq 1 ] && [ "$1" = --os-publication-receiver ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --os-publication-receiver
        elif [ "$#" -eq 1 ] && [ "$1" = --metadata-publication-receiver ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --metadata-publication-receiver
        elif [ "$#" -eq 1 ] && [ "$1" = --compile-only ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --compile-only
        elif [ "$#" -eq 1 ] && [ "$1" = --canonical-m2-vm-c-compile-regression ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --canonical-m2-vm-c-compile-regression
        elif [ "$#" -eq 1 ] && [ "$1" = --retry-helper-regression ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --retry-helper-regression
        elif [ "$#" -eq 1 ] && [ "$1" = --timeout-clock-helper-regression ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --timeout-clock-helper-regression
        elif [ "$#" -eq 1 ] && [ "$1" = --placement-warning-helper-regression ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --placement-warning-helper-regression
        elif [ "$#" -eq 1 ] && [ "$1" = --mbind-boundary-regression ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --mbind-boundary-regression
        elif [ "$#" -eq 1 ] && [ "$1" = --huge-branch-diagnosis ]; then
            run_in_container python3 compat/allocator/x86_64_fault_seam_inventory.py --offline --huge-branch-diagnosis
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            run_in_container python3 compat/allocator/tests/test_x86_64_fault_seam_inventory.py
            run_in_container python3 compat/allocator/tests/test_x86_64_m2_fault_seam_inventory.py
            run_in_container python3 compat/allocator/tests/test_x86_64_source_map.py
        else
            fail "allocator-fault-seam-inventory accepts only --os-publication-receiver, --metadata-publication-receiver, --compile-only, --canonical-m2-vm-c-compile-regression, --retry-helper-regression, --timeout-clock-helper-regression, --placement-warning-helper-regression, --mbind-boundary-regression, --huge-branch-diagnosis, or --reader-tests"
        fi
        ;;
    allocator-release-evidence)
        [ "$#" -eq 0 ] || fail "allocator-release-evidence takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_release_evidence.py --offline
        ;;
    allocator-api-coverage)
        [ "$#" -eq 0 ] || fail "allocator-api-coverage takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_release_evidence.py --offline
        run_in_container python3 compat/allocator/x86_64_api_native_coverage.py
        ;;
    allocator-cmake-modes)
        [ "$#" -eq 0 ] || fail "allocator-cmake-modes takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_cmake_mode_evidence.py --offline
        ;;
    allocator-header-modes)
        [ "$#" -eq 0 ] || fail "allocator-header-modes takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_header_mode_evidence.py --offline
        ;;
    allocator-static-modes)
        [ "$#" -eq 0 ] || fail "allocator-static-modes takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_static_mode_evidence.py --offline
        ;;
    allocator-remote-free)
        [ "$#" -eq 0 ] || fail "allocator-remote-free takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_remote_free_evidence.py --offline
        ;;
    allocator-live-owner-full-medium-remote-release)
        [ "$#" -eq 0 ] || fail "allocator-live-owner-full-medium-remote-release takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_live_owner_full_medium_remote_release_evidence.py --offline
        ;;
    allocator-live-owner-full-medium-one-remote-unfull-reuse)
        [ "$#" -eq 0 ] || fail "allocator-live-owner-full-medium-one-remote-unfull-reuse takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_live_owner_full_medium_one_remote_unfull_reuse_evidence.py --offline
        ;;
    allocator-direct-remote)
        [ "$#" -eq 0 ] || fail "allocator-direct-remote takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_direct_remote_evidence.py --offline
        ;;
    allocator-mapped-reclaim)
        [ "$#" -eq 0 ] || fail "allocator-mapped-reclaim takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_mapped_reclaim_evidence.py --offline
        ;;
    allocator-mapped-adoption)
        [ "$#" -eq 0 ] || fail "allocator-mapped-adoption takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_mapped_adoption_evidence.py --offline
        ;;
    allocator-regular-mapped-reclaim)
        [ "$#" -eq 0 ] || fail "allocator-regular-mapped-reclaim takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_regular_mapped_reclaim_evidence.py --offline
        ;;
    allocator-direct-small-allocation-adoption)
        [ "$#" -eq 0 ] || fail "allocator-direct-small-allocation-adoption takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_direct_small_allocation_adoption_evidence.py --offline
        ;;
    allocator-unmapped-reabandon)
        [ "$#" -eq 0 ] || fail "allocator-unmapped-reabandon takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_unmapped_reabandon_evidence.py --offline
        ;;
    allocator-on-demand)
        [ "$#" -eq 0 ] || fail "allocator-on-demand takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_on_demand_evidence.py --offline
        ;;
    allocator-direct-on-demand)
        [ "$#" -eq 0 ] || fail "allocator-direct-on-demand takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_direct_on_demand_evidence.py --offline
        ;;
    allocator-aligned-overalloc-realloc)
        [ "$#" -eq 0 ] || fail "allocator-aligned-overalloc-realloc takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_aligned_overalloc_realloc_evidence.py --offline
        ;;
    allocator-regular-small)
        [ "$#" -eq 0 ] || fail "allocator-regular-small takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_regular_small_evidence.py --offline
        ;;
    allocator-direct-small-full-retire)
        [ "$#" -eq 0 ] || fail "allocator-direct-small-full-retire takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_direct_small_full_retire_evidence.py --offline
        ;;
    allocator-medium-full-retire)
        [ "$#" -eq 0 ] || fail "allocator-medium-full-retire takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_medium_full_retire_evidence.py --offline
        ;;
    allocator-full-non-direct-small-force-collect-post-exit)
        [ "$#" -eq 0 ] || fail "allocator-full-non-direct-small-force-collect-post-exit takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_full_non_direct_small_force_collect_post_exit_evidence.py --offline
        ;;
    allocator-full-direct-small-force-collect-post-exit)
        [ "$#" -eq 0 ] || fail "allocator-full-direct-small-force-collect-post-exit takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_full_direct_small_force_collect_post_exit_evidence.py --offline
        ;;
    allocator-dynamic-full-direct-small-one-remote-force-collect-to-mapped)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-direct-small-one-remote-force-collect-to-mapped takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_direct_small_one_remote_force_collect_to_mapped_evidence.py --offline
        ;;
    allocator-dynamic-full-direct-small-unmapped-reabandon)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-direct-small-unmapped-reabandon takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_direct_small_unmapped_reabandon_evidence.py --offline
        ;;
    allocator-dynamic-full-non-direct-small-one-remote-force-collect-to-mapped)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-non-direct-small-one-remote-force-collect-to-mapped takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_non_direct_small_one_remote_force_collect_to_mapped_evidence.py --offline
        ;;
    allocator-dynamic-full-non-direct-small-unmapped-reabandon)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-non-direct-small-unmapped-reabandon takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_non_direct_small_unmapped_reabandon_evidence.py --offline
        ;;
    allocator-dynamic-full-medium-one-remote-force-collect-to-mapped)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-medium-one-remote-force-collect-to-mapped takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_medium_one_remote_force_collect_to_mapped_evidence.py --offline
        ;;
    allocator-dynamic-full-medium-unmapped-reabandon)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-medium-unmapped-reabandon takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_medium_unmapped_reabandon_evidence.py --offline
        ;;
    allocator-dynamic-full-large-one-remote-force-collect-to-mapped)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-large-one-remote-force-collect-to-mapped takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_large_one_remote_force_collect_to_mapped_evidence.py --offline
        ;;
    allocator-dynamic-full-large-unmapped-reabandon)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-large-unmapped-reabandon takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_large_unmapped_reabandon_evidence.py --offline
        ;;
    allocator-dynamic-full-large-homogeneous-aggregate)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-large-homogeneous-aggregate takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_large_homogeneous_aggregate_evidence.py --offline
        ;;
    allocator-dynamic-full-medium-homogeneous-aggregate)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-medium-homogeneous-aggregate takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_medium_homogeneous_aggregate_evidence.py --offline
        ;;
    allocator-dynamic-full-singleton-homogeneous-aggregate)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-singleton-homogeneous-aggregate takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_singleton_homogeneous_aggregate_evidence.py --offline
        ;;
    allocator-dynamic-full-non-direct-small-homogeneous-aggregate)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-full-non-direct-small-homogeneous-aggregate takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_full_non_direct_small_homogeneous_aggregate_evidence.py --offline
        ;;
    allocator-later-thread-exit-full-direct-small-pages)
        [ "$#" -eq 0 ] || fail "allocator-later-thread-exit-full-direct-small-pages takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_later_thread_exit_full_direct_small_pages_evidence.py --offline
        ;;
    allocator-dynamic-nonfull-regular-pages-distinct-bin-aggregate)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-nonfull-regular-pages-distinct-bin-aggregate takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_nonfull_regular_pages_distinct_bin_aggregate_evidence.py --offline
        ;;
    allocator-automatic-pthread-destructor)
        [ "$#" -eq 0 ] || fail "allocator-automatic-pthread-destructor takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_automatic_pthread_destructor_evidence.py --offline
        ;;
    allocator-cancellation-pthread-destructor)
        [ "$#" -eq 0 ] || fail "allocator-cancellation-pthread-destructor takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_cancellation_pthread_destructor_evidence.py --offline
        ;;
    allocator-process-done-pthread-key)
        [ "$#" -eq 0 ] || fail "allocator-process-done-pthread-key takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_process_done_pthread_key_evidence.py --offline
        ;;
    allocator-automatic-arena-reservation)
        ensure_image
        if [ "$#" -eq 0 ]; then
            run_in_container python3 compat/allocator/x86_64_automatic_arena_reservation_evidence.py --offline
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            run_in_container python3 compat/allocator/tests/test_x86_64_automatic_arena_reservation_evidence.py
            run_in_container python3 compat/allocator/tests/test_x86_64_source_map.py
        else
            fail "allocator-automatic-arena-reservation accepts only --reader-tests"
        fi
        ;;
    allocator-dynamic-os-aligned-singleton)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-os-aligned-singleton takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_os_aligned_singleton_evidence.py --offline
        ;;
    allocator-dynamic-arena-singleton-post-exit)
        [ "$#" -eq 0 ] || fail "allocator-dynamic-arena-singleton-post-exit takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_dynamic_arena_singleton_post_exit_evidence.py --offline
        ;;
    allocator-mapped-post-exit)
        [ "$#" -eq 0 ] || fail "allocator-mapped-post-exit takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_mapped_post_exit_evidence.py --offline
        ;;
    allocator-retired-prepass)
        [ "$#" -eq 0 ] || fail "allocator-retired-prepass takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_retired_prepass_evidence.py --offline
        ;;
    allocator-deferred-free-callback)
        [ "$#" -eq 0 ] || fail "allocator-deferred-free-callback takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_deferred_free_callback_evidence.py --offline
        ;;
    allocator-aggregate-post-exit)
        [ "$#" -eq 0 ] || fail "allocator-aggregate-post-exit takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_aggregate_post_exit_evidence.py --offline
        ;;
    allocator-aggregate-still-live)
        [ "$#" -eq 0 ] || fail "allocator-aggregate-still-live takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_aggregate_still_live_evidence.py --offline
        ;;
    allocator-aggregate-same-bin-still-live)
        [ "$#" -eq 0 ] || fail "allocator-aggregate-same-bin-still-live takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_aggregate_same_bin_still_live_evidence.py --offline
        ;;
    allocator-perf)
        [ "$#" -gt 0 ] || fail "allocator-perf requires --smoke or --full"
        ensure_image
        run_in_container python3 compat/allocator/perf_x86_64.py "$@"
        ;;
    allocator-perf-engine)
        ensure_image
        if [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            run_in_container python3 compat/allocator/tests/test_perf_engine_x86_64.py
            exit 0
        fi
        run_in_container python3 compat/allocator/perf_engine_x86_64.py "$@"
        ;;
    allocator-native-local-trace)
        if [ "$#" -ne 0 ]; then
            [ "$#" -eq 2 ] && [ "$1" = --profile ] && { [ "$2" = initial ] || [ "$2" = worker ]; } || \
                fail "allocator-native-local-trace accepts only --profile initial|worker"
        fi
        ensure_image
        run_in_container python3 compat/allocator/native_local_trace_x86_64.py --offline "$@"
        ;;
    allocator-perf-integrated)
        # Builds the four installed products with their own builders, whose
        # Cargo and scratch state stays below this checkout's .work/x86_64.
        ensure_image
        run_in_container --with-pinned-core-image python3 compat/allocator/perf_integrated_x86_64.py "$@"
        ;;
    allocator-codegen-audit)
        ensure_image
        if [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            run_in_container python3 compat/allocator/tests/test_codegen_audit_x86_64.py
            exit 0
        fi
        run_in_container python3 compat/allocator/codegen_audit_x86_64.py "$@"
        ;;
    allocator-huge-reservation)
        [ "$#" -eq 0 ] || fail "allocator-huge-reservation takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_huge_reservation_evidence.py
        ;;
    allocator-huge-registry)
        [ "$#" -eq 0 ] || fail "allocator-huge-registry takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_huge_registry_evidence.py
        ;;
    allocator-huge-numa-qualification)
        ensure_image
        if [ "$#" -eq 0 ]; then
            run_in_container --with-ipc-lock \
                python3 compat/allocator/x86_64_huge_numa_qualification.py
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            run_in_container python3 compat/allocator/tests/test_x86_64_huge_numa_qualification.py
        else
            fail "allocator-huge-numa-qualification accepts only --reader-tests"
        fi
        ;;
    allocator-medium-pressure-delayed-purge-fault)
        [ "$#" -eq 0 ] || fail "allocator-medium-pressure-delayed-purge-fault takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/medium_pressure_delayed_purge_fault.py --offline
        ;;
    allocator-cold-arena-prefix-retry)
        [ "$#" -eq 0 ] || fail "allocator-cold-arena-prefix-retry takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_cold_arena_prefix_retry.py --offline
        ;;
    allocator-arena-destroy)
        [ "$#" -eq 0 ] || fail "allocator-arena-destroy takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/arena_destroy.py
        ;;
    allocator-m2-arena-lifecycle)
        ensure_image
        run_in_container python3 compat/allocator/m2_arena_lifecycle_x86_64.py "$@"
        ;;
    allocator-m2-metadata-ownership)
        [ "$#" -eq 0 ] || fail "allocator-m2-metadata-ownership takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/m2_metadata_ownership_x86_64.py
        ;;
    allocator-heap-destroy)
        [ "$#" -eq 0 ] || fail "allocator-heap-destroy takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/heap_destroy.py
        ;;
    allocator-heap-destroy-stale-theap)
        [ "$#" -eq 0 ] || fail "allocator-heap-destroy-stale-theap takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/heap_destroy_stale_theap.py
        ;;
    allocator-reclaim-on-free)
        [ "$#" -eq 0 ] || fail "allocator-reclaim-on-free takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/reclaim_on_free.py
        ;;
    allocator-subprocess-lifecycle)
        [ "$#" -eq 0 ] || fail "allocator-subprocess-lifecycle takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/subprocess_lifecycle.py
        ;;
    allocator-heap-lifecycle)
        [ "$#" -eq 0 ] || { [ "$#" -eq 1 ] && [ "$1" = --faults ]; } \
            || fail "allocator-heap-lifecycle accepts only --faults"
        ensure_image
        run_in_container python3 compat/allocator/heap_lifecycle.py "$@"
        ;;
    allocator-m6-adapter)
        m6_adapter_arguments=()
        if [ "$#" -eq 1 ] && [ "$1" = --matrix ]; then
            m6_adapter_arguments=(--matrix)
        elif [ "$#" -ne 0 ]; then
            fail "allocator-m6-adapter accepts only --matrix"
        fi
        ensure_image
        run_in_container python3 compat/allocator/x86_64_m6_adapter.py "${m6_adapter_arguments[@]}"
        ;;
    allocator-m6-deleted-heap-remote-exit|allocator-m6-heap-delete-after-owner-exit|allocator-m6-heap-delete-with-attached-worker)
        m6_fixture_arguments=("$@")
        m6_fixture_selection=false
        m6_fixture_action=false
        m6_fixture_mode=false
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --profile)
                    [ "$m6_fixture_selection" = false ] && [ "$#" -ge 2 ] || fail "select one M6 fixture profile or matrix"
                    case "$2" in release|debug-1|stat-1|stat-2) ;; *) fail "unknown M6 fixture profile" ;; esac
                    m6_fixture_selection=true
                    shift 2
                    ;;
                --matrix)
                    [ "$m6_fixture_selection" = false ] || fail "select one M6 fixture profile or matrix"
                    m6_fixture_selection=true
                    shift
                    ;;
                --source-only|--collect|--diagnose|--read|--replay)
                    [ "$m6_fixture_action" = false ] || fail "select one M6 fixture action"
                    if [ "$1" = --diagnose ]; then
                        [ "$command" != allocator-m6-heap-delete-after-owner-exit ] || fail "diagnose requires the remote-exit or attached-worker fixture"
                    elif [ "$1" = --source-only ]; then
                        [ "$command" != allocator-m6-heap-delete-with-attached-worker ] || fail "attached-worker fixture has no source-only action"
                    elif [ "$1" = --collect ]; then
                        [ "$command" = allocator-m6-heap-delete-with-attached-worker ] || fail "collect requires the attached-worker fixture"
                    fi
                    m6_fixture_action=true
                    shift
                    ;;
                --mode)
                    [ "$command" = allocator-m6-deleted-heap-remote-exit ] && [ "$m6_fixture_mode" = false ] && [ "$#" -ge 2 ] || fail "mode requires the remote-exit fixture"
                    case "$2" in before|after|both) ;; *) fail "unknown remote-exit mode" ;; esac
                    m6_fixture_mode=true
                    shift 2
                    ;;
                *) fail "unknown M6 fixture argument: $1" ;;
            esac
        done
        m6_fixture_name="${command#allocator-m6-}"
        m6_fixture_name="${m6_fixture_name//-/_}"
        ensure_image
        run_in_container python3 "compat/allocator/x86_64_m6_${m6_fixture_name}.py" "${m6_fixture_arguments[@]}"
        ;;
    allocator-public-heap-alignment)
        [ "$#" -eq 0 ] || fail "allocator-public-heap-alignment takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_m6_public_heap_alignment.py
        ;;
    allocator-public-theap)
        if [ "$#" -eq 0 ]; then
            theap_arguments=()
        elif [ "$#" -eq 1 ] && { [ "$1" = --debug ] || [ "$1" = --matrix ]; }; then
            theap_arguments=("$1")
        elif [ "$#" -eq 2 ] && [ "$1" = --profile ]; then
            case "$2" in release|debug-1|stat-1|stat-2|guarded) ;; *) fail "unknown public Theap profile" ;; esac
            theap_arguments=(--profile "$2")
        else
            fail "allocator-public-theap accepts --debug, --matrix, or --profile release|debug-1|stat-1|stat-2|guarded"
        fi
        ensure_image
        run_in_container python3 compat/allocator/x86_64_m6_public_theap.py "${theap_arguments[@]}"
        ;;
    allocator-heap-convenience)
        case "$#:$*" in
            0:|1:--read|1:--replay) ;;
            *) fail "allocator-heap-convenience accepts only --read or --replay" ;;
        esac
        ensure_image
        run_in_container python3 compat/allocator/x86_64_m6_heap_convenience.py "$@"
        ;;
    allocator-upstream-heap-stress)
        python3 -B -c '
import sys
sys.path.insert(0, sys.argv.pop(1))
from x86_64_m6_upstream_heap_stress import parse_cases
parse_cases(sys.argv[1:])
' "$ROOT_DIR/compat/allocator" "$@"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_m6_upstream_heap_stress.py "$@"
        ;;
    allocator-upstream-subprocess-stress)
        [ "$#" -eq 0 ] || fail "allocator-upstream-subprocess-stress takes no arguments"
        ensure_image
        run_in_container python3 compat/allocator/x86_64_m6_test_stress_subprocs.py
        ;;
    allocator-m6)
        parse_hardware_qualification_profile --qualification-profile "$@"
        set -- "${hardware_qualification_arguments[@]}"
        if [ "$#" -eq 0 ]; then
            m6_command=(python3 compat/allocator/m6_gate.py)
        elif [ "$#" -eq 1 ] && [ "$1" = --check ]; then
            m6_command=(python3 compat/allocator/m6_gate.py --check)
        elif [ "$#" -eq 1 ] && [ "$1" = --reader-tests ]; then
            m6_command=(python3 compat/allocator/tests/test_m6_gate.py)
        else
            fail "allocator-m6 accepts only --check or --reader-tests"
        fi
        if [ "${1:-}" = --reader-tests ]; then
            [ "$hardware_qualification_selected" = false ] || fail "reader-tests does not select a qualification profile"
        else
            m6_command+=(--qualification-profile "$hardware_qualification_profile")
        fi
        ensure_image
        run_in_container "${m6_command[@]}"
        ;;
    allocator-unit)
        if [ "$#" -ne 0 ]; then
            [ "$ARCH" = x86_64 ] || fail "allocator-unit --filter is x86-64 only"
            [ "$#" -eq 2 ] && [ "$1" = --filter ] || \
                fail "allocator-unit accepts only --filter module::tests::exact_test_name"
            [[ "$2" =~ ^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+$ ]] || \
                fail "allocator-unit filter must name one fully qualified Rust test"
        fi
        ensure_image
        if [ "$#" -eq 0 ]; then
            run_in_container cargo test --locked --target "$ARCH-unknown-linux-musl" -p crabc-mimalloc --lib --no-default-features
        else
            run_in_container python3 compat/allocator/run_unit_x86_64.py "$2"
        fi
        ;;
    allocator-native-integration)
        [ "$#" -eq 0 ] || fail "allocator-native-integration takes no arguments"
        ensure_image
        # Every direct `crabc-mimalloc/tests/native_*` runtime witness, with
        # the default-off scalar audit and next-munmap fault seams those
        # targets require. Each target is a separate process; run them all
        # and report every failure.
        run_in_container cargo test --locked --target "$ARCH-unknown-linux-musl" -p crabc-mimalloc \
            --no-default-features --features native-runtime-test-audit,native-runtime-test-fault \
            --no-fail-fast --test 'native_*'
        ;;
    allocator-core-unit)
        [ "$#" -eq 0 ] || fail "allocator-core-unit takes no arguments"
        ensure_image
        run_in_container cargo test --locked --target x86_64-unknown-linux-musl -p crabc-core --lib --no-default-features --features allocator-x86-evidence tests::thread_pointer_identity_is_stable_for_the_calling_thread -- --exact --test-threads=1
        ;;
esac
