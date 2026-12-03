#!/bin/sh
set -eu
export CRABC_ALLOCATOR_STARTUP_CASE=mallocng
exec "$(dirname "$0")/run_owned_mimalloc_startup_errno.sh" "$@"
