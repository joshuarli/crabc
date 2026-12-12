from __future__ import annotations

import json
from pathlib import Path
import sys

# Qualification cases run with PYTHONSAFEPATH=1, which omits this script's
# directory from sys.path; name it so sibling imports still resolve.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_arch  # noqa: E402
import owned_dynamic_qualification as qualification
import owned_posix_product_evidence as evidence
import source_seal

ROOT = Path(__file__).resolve().parents[2]


def selected_backend(root: Path, product: Path) -> str:
    if product.resolve(strict=True) != product:
        raise ValueError("compatibility product path is not physical")
    manifest, state, provenance = qualification._materialization_product(product)
    qualification._product_identity_from_state(
        product, manifest, state, provenance, source_seal.product_source_digest(root)
    )
    if state is None or not isinstance(state.get("allocator_backend"), str):
        raise ValueError("compatibility allocator backend is missing")
    return state["allocator_backend"]


def verify_products(root: Path, static: Path, dynamic: Path, compatibility: Path, backend: str) -> dict[str, dict[str, str]]:
    source = source_seal.product_source_digest(root)
    if selected_backend(root, compatibility) != backend:
        raise ValueError("compatibility allocator backend changed")
    for product, validate in ((static, evidence._validate_static_product), (dynamic, evidence._validate_dynamic_product)):
        validate(product)
        manifest = qualification.read(product / "share/crabc/manifest.json")
        if manifest.get("hardening_profile") != "hardened" or manifest.get("build_profile") != "release":
            raise ValueError("hardened release product identity differs")
        if backend == "mallocng":
            state = manifest if product == static else qualification.read(product / "share/crabc/dynamic-product-state.json")
            if state.get("allocator_backend") != backend:
                raise ValueError("hardened products must use the selected mallocng backend")
        if product == static and manifest.get("source_sha256") != source:
            raise ValueError("hardened static product source differs")
    evidence.validate_dynamic_product_source(dynamic, source)
    result = {}
    for name, product in (("static", static), ("dynamic", dynamic), ("compatibility", compatibility)):
        manifest = product / "share/crabc/manifest.json"
        result[name] = {"manifest": manifest.relative_to(root).as_posix(), "sha256": qualification.digest(manifest)}
    return result


def main() -> int:
    args = sys.argv[1:]
    if args == ["architecture"]:
        print(native_arch.native_arch()["arch"])
    elif len(args) == 2 and args[0] == "select":
        print(selected_backend(ROOT, Path(args[1])))
    elif len(args) == 5 and args[0] == "verify":
        print(json.dumps(verify_products(ROOT, *(Path(value) for value in args[1:4]), args[4]), sort_keys=True))
    else:
        raise ValueError("expected architecture, select PRODUCT, or verify STATIC DYNAMIC COMPATIBILITY BACKEND")
    return 0


def cli() -> int:
    try:
        return main()
    except (ValueError, OSError, qualification.QualificationError,
            evidence.ProductEvidenceError, source_seal.SourceSealError) as error:
        print(f"hardened qualification: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli())
