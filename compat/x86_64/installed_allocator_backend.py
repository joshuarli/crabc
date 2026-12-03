"""Validate the selected allocator identity of installed qualification products."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
import sys
from typing import Literal, Mapping, cast

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from compat.allocator.mallocng_prototype import source as mallocng
from scripts import build_x86_64_owned_sysroot as products
from native_shadow_receipt import ReceiptError


AllocatorBackend = Literal["accepted-c", "native-shadow", "native", "mallocng"]


def selected_backend(*identities: object) -> AllocatorBackend:
    if not identities or any(value not in ("accepted-c", mallocng.BACKEND, *products.NATIVE_ALLOCATOR_BACKENDS) for value in identities):
        raise ReceiptError(f"unsupported installed allocator backend identities: {identities!r}")
    if any(value != identities[0] for value in identities):
        raise ReceiptError(f"installed allocator backend identities disagree: {identities!r}")
    return cast(AllocatorBackend, identities[0])


def dynamic_backend(root: Path, state: Mapping[str, object],
                    provenance: Mapping[str, object]) -> AllocatorBackend:
    backend = selected_backend(state.get("allocator_backend"), provenance.get("allocator_backend"))
    if backend == mallocng.BACKEND:
        try:
            mallocng.validate_provenance(root, state, provenance)
        except ValueError as error:
            raise ReceiptError(str(error)) from error
        return backend
    if provenance.get("mallocng_allocator") is not None:
        raise ReceiptError("mallocng source reported for a different allocator backend")
    native = provenance.get("native_allocator")
    accepted = provenance.get("accepted_allocator")
    if backend in products.NATIVE_ALLOCATOR_BACKENDS:
        if not isinstance(native, dict) or native.get("path") != "crabc-mimalloc/UPSTREAM.md":
            raise ReceiptError("installed native allocator source marker is missing or has a wrong path")
        if native.get("sha256") != hashlib.sha256((root / native["path"]).read_bytes()).hexdigest():
            raise ReceiptError("installed native allocator source digest differs from the checkout")
        if accepted is not None:
            raise ReceiptError("native allocator source provenance claims an accepted C dependency")
    else:
        if native is not None:
            raise ReceiptError("accepted C products claim a native allocator source")
        if not isinstance(accepted, dict) or accepted.get("upstream") != products.C_ALLOCATOR_PIN:
            raise ReceiptError("installed accepted allocator source differs from the pinned upstream mimalloc")
    return backend


def static_mallocng_member(root: Path, manifest: Mapping[str, object], provenance: Mapping[str, object]) -> str:
    """Return the expected allocator member digest for a manifest-bound static archive."""
    allocator = provenance.get("allocator_backend")
    if manifest.get("allocator_backend") != mallocng.BACKEND or not isinstance(allocator, dict):
        raise ReceiptError("static mallocng provenance is missing")
    if (allocator.get("upstream") != mallocng.musl_pin(root)
            or allocator.get("glue_sha256") != mallocng.glue_digests(root, static=True)
            or allocator.get("target_flags") != ["-DCRABC_MALLOCNG_STATIC"]):
        raise ReceiptError("static mallocng sources or build mode differ from the selected inputs")
    digest = allocator.get("member_sha256")
    if (allocator.get("member") != mallocng.MEMBER or not isinstance(digest, str)
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None):
        raise ReceiptError("static mallocng member identity is invalid")
    roster = provenance.get("selected_members")
    if not isinstance(roster, list) or [row for row in roster if isinstance(row, dict)
            and row.get("name") == mallocng.MEMBER] != [{"name": mallocng.MEMBER, "sha256": digest}]:
        raise ReceiptError("static mallocng member differs from the archive roster")
    archive = provenance.get("archive")
    installed = manifest.get("installed")
    files = installed.get("files") if isinstance(installed, dict) else None
    if (not isinstance(archive, dict) or not isinstance(files, dict)
            or not isinstance(files.get("usr/lib/libc.a"), str)
            or archive != {"name": "libc.a", "sha256": files["usr/lib/libc.a"]}):
        raise ReceiptError("static mallocng archive differs from the installed manifest")
    return digest


def static_and_dynamic_backend(root: Path, static_manifest: Mapping[str, object],
                               static_provenance: Mapping[str, object],
                               dynamic_state: Mapping[str, object],
                               dynamic_provenance: Mapping[str, object]) -> AllocatorBackend:
    backend = selected_backend(static_manifest.get("allocator_backend"),
                               dynamic_state.get("allocator_backend"),
                               dynamic_provenance.get("allocator_backend"))
    dynamic_backend(root, dynamic_state, dynamic_provenance)
    if backend == mallocng.BACKEND:
        static_mallocng_member(root, static_manifest, static_provenance)
        return backend
    allocator = static_provenance.get("allocator_backend")
    if not isinstance(allocator, dict):
        raise ReceiptError("static allocator provenance is missing")
    if backend in products.NATIVE_ALLOCATOR_BACKENDS:
        if allocator.get("upstream_sha256") != dynamic_provenance["native_allocator"]["sha256"]:
            raise ReceiptError("static and dynamic libc provenance disagree on the native allocator source")
    else:
        if "upstream_sha256" in allocator:
            raise ReceiptError("accepted C products claim a native allocator source")
        accepted = dynamic_provenance["accepted_allocator"]
        if any(allocator.get(key) != accepted.get(key) for key in ("upstream", "member_sha256", "source_and_header_sha256")):
            raise ReceiptError("static and dynamic libc provenance disagree on the accepted allocator source")
    return backend


def main() -> int:
    try:
        records = [json.loads(Path(path).read_text()) for path in sys.argv[1:]]
        if any(not isinstance(record, dict) for record in records):
            raise ReceiptError("installed allocator provenance must be an object")
        root = Path(__file__).resolve().parents[2]
        if len(records) == 2:
            backend = dynamic_backend(root, *records)
        elif len(records) == 4:
            backend = static_and_dynamic_backend(root, *records)
        else:
            raise ReceiptError("expected dynamic state/provenance or static manifest/provenance and dynamic state/provenance")
        print(backend)
    except (OSError, ValueError, KeyError, ReceiptError) as error:
        print(f"installed allocator backend: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
