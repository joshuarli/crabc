#!/usr/bin/env bash
# The x86-allocator-observability capability is selected by the owned static
# profile. Its shared policy runner executes the public malloc_usable_size
# fixture against pinned musl and both sealed bitmap products.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 -B - "$root/libc/Cargo.toml" <<'PYFEATURE'
import sys, tomllib
with open(sys.argv[1], "rb") as stream:
    features = tomllib.load(stream)["features"]
assert "x86-allocator-observability" in features["x86-owned-static-runtime"]
PYFEATURE
exec bash "$(dirname "${BASH_SOURCE[0]}")/run_owned_native_allocator_policy.sh" "$@"
