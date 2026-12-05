#!/usr/bin/env python3
"""Prepare reproducible static products; this is never runtime qualification.

The existing owned-static producer selects and records the pinned tools. The
existing package owner validates installed payloads and performs bounded safe
extraction. This coordinator only binds those operations to one clean
checkout's product source seal and the POSIX catalog's
primary/reproduction/extracted product names, and runs each build under the
product-input completeness guard.
"""

from __future__ import annotations

import argparse
import filecmp
import json
from pathlib import Path
import stat
import subprocess
import tempfile

import owned_static_sysroot_package as package
import source_seal
from native_arch import native_arch

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "crabc.x86_64-owned-posix-static-preparation/v1"
PRODUCER = "scripts/build_x86_64_owned_sysroot.py"
PACKAGER = "compat/x86_64/owned_static_sysroot_package.py"
GUARD = ("python3", "-B", "compat/x86_64/source_seal.py", "guard", "--")
ALLOCATOR_BACKENDS = ("accepted-c", "native-shadow", "mallocng")


class PreparationError(RuntimeError):
    """Preparation artifacts do not identify the complete frozen product set."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PreparationError(message)


def physical(root: Path, path: Path) -> Path:
    path = path.absolute()
    require(path.resolve() == path and path.is_relative_to(root / ".work")
            and path != root / ".work", "evidence must be a physical checkout .work child")
    return path


def relative(root: Path, path: Path) -> str:
    return physical(root, path).relative_to(root).as_posix()


def write_new(path: Path, value: object) -> None:
    with path.open("x", encoding="utf-8") as output:
        output.write(json.dumps(value, sort_keys=True, indent=2) + "\n")


def read(path: Path) -> object:
    package.require_regular_file(path, "preparation record")
    def unique_pairs(pairs: list[tuple[str, object]]) -> dict:
        result = {}
        for key, value in pairs:
            if key in result:
                raise PreparationError(f"duplicate JSON key in {path}: {key}")
            result[key] = value
        return result
    def invalid_constant(value: str) -> None:
        raise PreparationError(f"non-JSON numeric constant in {path}: {value}")
    return json.loads(path.read_text(), object_pairs_hook=unique_pairs, parse_constant=invalid_constant)


def same_json(left: object, right: object) -> bool:
    # Python equality equates False with 0 and 1.0 with 1. A preparation
    # receipt must retain JSON scalar types as well as their values.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def make_retained_evidence_readable(work: Path) -> None:
    """Add only read/traverse bits after execution; never follow symlinks.

    The pinned container may own package archives initially published as
    0600. Retention must allow the host checkout owner to inspect them, while
    preserving all write and regular-file executable bits.
    """
    pending = [work]
    while pending:
        path = pending.pop()
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            if stat.S_IMODE(mode) | 0o555 != stat.S_IMODE(mode):
                path.chmod(stat.S_IMODE(mode) | 0o555, follow_symlinks=False)
            pending.extend(path.iterdir())
        elif stat.S_ISREG(mode) and stat.S_IMODE(mode) | 0o444 != stat.S_IMODE(mode):
            path.chmod(stat.S_IMODE(mode) | 0o444, follow_symlinks=False)


def product_paths(work: Path) -> dict[str, Path]:
    return {"primary": work / "products/primary",
            "reproduction": work / "products/reproduction",
            "extracted": work / "products/extracted" / package.ARCHIVE_ROOT}


def commands(root: Path, work: Path, allocator_backend: str = "accepted-c") -> dict[str, list[str]]:
    """Keep accepted-C commands exact; select shadow only for an explicit build.

    `prepare WORK --allocator-backend native-shadow` records that choice in
    both build commands. Product manifests carry the mode for later replay.
    """
    require(allocator_backend in ALLOCATOR_BACKENDS, "unsupported preparation allocator backend")
    base = relative(root, work)
    result = {}
    for label in ("primary", "reproduction"):
        result[f"{label}-build"] = [*GUARD, "python3", "-B", PRODUCER, "--output", f"{base}/products/{label}"]
        if native_arch()["arch"] == "aarch64":
            result[f"{label}-build"].extend(("--architecture", "aarch64"))
        if allocator_backend != "accepted-c":
            result[f"{label}-build"].extend(("--allocator-backend", allocator_backend))
    for label in ("primary", "reproduction"):
        result[f"{label}-package"] = [*GUARD, "python3", "-B", PACKAGER, "create", "--source",
            f"{base}/products/{label}", "--archive", f"{base}/archives/{label}.tar.xz"]
    result["extract"] = [*GUARD, "python3", "-B", PACKAGER, "extract", "--archive",
        f"{base}/archives/primary.tar.xz", "--destination", f"{base}/products/extracted"]
    return result


def run_step(root: Path, work: Path, step: str, command: list[str]) -> None:
    prefix = work / "steps" / step
    write_new(prefix.with_suffix(".command.json"), command)
    with prefix.with_suffix(".stdout").open("xb") as output, prefix.with_suffix(".stderr").open("xb") as errors:
        try:
            result = subprocess.run(command, cwd=root, stdout=output, stderr=errors, check=False)
            status = result.returncode
        except OSError as error:
            errors.write((str(error) + "\n").encode())
            status = 127
    with prefix.with_suffix(".status").open("x") as output:
        output.write(f"{status}\n")
    require(status == 0, f"{step} exited {status}; retained diagnostics: {prefix}")


def file_identity(root: Path, path: Path) -> dict:
    physical(root, path)
    package.require_regular_file(path, "preparation artifact")
    return {"path": relative(root, path), "sha256": package.sha256_file(path), "size": path.stat().st_size}


def tree_identity(product: Path, checkout_digest: str | None = None) -> dict:
    """Compare the package owner's normalized modes, including directories."""
    entries = package.source_entries(product)
    payload = package.validate_installed_tree(product, entries, checkout_digest)
    return {name.as_posix(): ({"kind": "directory", "mode": 0o755} if path.is_dir() else
            {"kind": "file", "mode": package.normalized_mode(path),
             "sha256": payload[name.as_posix()] if name.as_posix() in payload else package.sha256_file(path),
             "size": path.stat().st_size})
            for name, path in entries}


def exact_children(path: Path, expected: set[str]) -> None:
    require(path.is_dir() and not path.is_symlink(), f"missing or unsafe directory: {path}")
    require({entry.name for entry in path.iterdir()} == expected, f"missing or extra entries: {path}")


def collect(root: Path, work: Path) -> dict:
    """Recompute a preparation record from live source, products and raw steps.

    Extraction verification delegates to the existing bounded package parser.
    Its temporary materialization stays in checkout scratch and is removed before
    returning; no product, command log, or successful receipt is rewritten.
    """
    work = physical(root, work)
    current = source_seal.seal(root)
    checkout_digest = source_seal.product_source_digest(package.ROOT)
    source = read(work / "source-before.json")
    for name in ("source-before.json", "source-after.json"):
        require(source_seal.same_product(read(work / name), current), f"source seal changed: {name}")
    exact_children(work / "products", {"primary", "reproduction", "extracted"})
    exact_children(work / "products/extracted", {package.ARCHIVE_ROOT})
    exact_children(work / "archives", {"primary.tar.xz", "reproduction.tar.xz"})
    primary_manifest = read(product_paths(work)["primary"] / package.MANIFEST_RELATIVE_PATH)
    require(isinstance(primary_manifest, dict), "primary product manifest must be an object")
    require(primary_manifest.get("build_profile", "release") == "release"
            and primary_manifest.get("allocator_lifecycle_test_audit", False) is False,
            "static preparation requires a release product without lifecycle test audit")
    arm = native_arch()["arch"] == "aarch64"
    allocator_backend = primary_manifest.get("allocator_backend")
    require(type(allocator_backend) is str and allocator_backend in ALLOCATOR_BACKENDS,
            "unsupported or absent preparation allocator backend")
    expected_commands = commands(root, work, allocator_backend)
    exact_children(work / "steps", {f"{step}.{suffix}" for step in expected_commands
                   for suffix in ("command.json", "stdout", "stderr", "status")})
    steps = {}
    for step, command in expected_commands.items():
        prefix = work / "steps" / step
        require(same_json(read(prefix.with_suffix(".command.json")), command), f"command changed: {step}")
        require(prefix.with_suffix(".status").read_bytes() == b"0\n", f"unsuccessful step: {step}")
        steps[step] = {"command": command, "exit_status": 0,
            "artifacts": {suffix: file_identity(root, prefix.with_suffix(f".{suffix}"))
                          for suffix in ("command.json", "stdout", "stderr", "status")}}
    products = {}
    for label, product in product_paths(work).items():
        physical(root, product)
        tree = tree_identity(product, checkout_digest)
        manifest_path = product / package.MANIFEST_RELATIVE_PATH
        manifest = read(manifest_path)
        require(isinstance(manifest, dict), f"invalid manifest: {label}")
        if arm:
            import owned_posix_product_evidence
            owned_posix_product_evidence._validate_static_product_uncached(product)
        require(manifest.get("allocator_backend") == allocator_backend,
                f"allocator backend differs from primary: {label}")
        producer_tools = manifest.get("producer_tools")
        require(isinstance(producer_tools, dict) and producer_tools,
                f"producer tool provenance absent: {label}")
        require(isinstance(manifest.get("toolchain"), str), f"toolchain provenance absent: {label}")
        products[label] = {"path": relative(root, product), "manifest": file_identity(root, manifest_path),
                           "tree": tree, "producer_tools": producer_tools, "toolchain": manifest["toolchain"]}
    primary = products["primary"]
    for label in ("reproduction", "extracted"):
        require(products[label]["tree"] == primary["tree"], f"product differs from primary: {label}")
    archives = {label: file_identity(root, work / "archives" / f"{label}.tar.xz")
                for label in ("primary", "reproduction")}
    require(filecmp.cmp(work / "archives/primary.tar.xz", work / "archives/reproduction.tar.xz", shallow=False),
            "independent package archive bytes differ")
    # A completed run may be container-root-owned and intentionally not
    # host-writable. Only new disposable validation scratch needs write access.
    scratch = physical(root, root / ".work" / native_arch()["work_name"] / "tmp")
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".verify-static-package.", dir=scratch) as temporary:
        extracted = package.extract_archive(work / "archives/primary.tar.xz", Path(temporary) / "extraction",
                                            checkout_digest)
        require(tree_identity(extracted, checkout_digest) == primary["tree"], "archive payload differs from primary")
    require(source_seal.same_product(source_seal.seal(root), current), "source changed during preparation validation")
    return {"schema": SCHEMA, "status": "prepared-unqualified", "work": relative(root, work),
            "source": source, "source_seals": {name: file_identity(root, work / name)
                for name in ("source-before.json", "source-after.json")},
            "pins": {name: package.sha256_file(root / name)
                for name in ("compat/upstreams.toml", "rust-toolchain.toml")},
            "products": products, "archives": archives, "steps": steps}


def prepare(root: Path, work: Path, allocator_backend: str = "accepted-c") -> Path:
    require(allocator_backend in ALLOCATOR_BACKENDS, "unsupported preparation allocator backend")
    work = physical(root, work)
    source = source_seal.seal(root)
    require(not work.exists(), "preparation requires a fresh run directory")
    work.mkdir(parents=True)
    for name in ("products", "archives", "steps"):
        (work / name).mkdir()
    write_new(work / "source-before.json", source)
    try:
        for step, command in commands(root, work, allocator_backend).items():
            run_step(root, work, step, command)
    finally:
        # Even a failed producer leaves its command/status/log files. A dirty
        # final source cannot acquire a success seal or preparation receipt.
        try:
            write_new(work / "source-after.json", source_seal.seal(root))
        except source_seal.SourceSealError as error:
            write_new(work / "source-after-error.json", {"error": str(error)})
        finally:
            make_retained_evidence_readable(work)
    record = collect(root, work)
    destination = work / "preparation.json"
    write_new(destination, record)
    make_retained_evidence_readable(work)
    return destination


def validate_receipt(root: Path, path: Path) -> dict:
    path = physical(root, path)
    require(path.name == "preparation.json", "expected preparation.json receipt")
    record = read(path)
    observed = collect(root, path.parent)
    require(same_json(record, observed), "preparation receipt differs from recomputed evidence")
    return observed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "validate"))
    parser.add_argument("path", type=Path)
    parser.add_argument("--allocator-backend", choices=ALLOCATOR_BACKENDS,
                        help="Select the static allocator for prepare (default: accepted-c); mallocng uses pinned musl on x86-64. Validate reads the sealed product selection.")
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            print(prepare(ROOT, args.path, args.allocator_backend or "accepted-c"))
        else:
            require(args.allocator_backend is None, "allocator backend is selected by the sealed product manifest")
            validate_receipt(ROOT, args.path)
            print("owned POSIX static preparation: valid; runtime unqualified")
    except (PreparationError, package.PackageError, source_seal.SourceSealError, OSError, ValueError,
            subprocess.CalledProcessError) as error:
        parser.exit(1, f"owned POSIX static preparation failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
