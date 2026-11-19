#!/usr/bin/env python3
"""Compare available pinned AArch64 packages; output is not qualification evidence."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import run_x86 as corpus


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, epilog="Example: python3 -B compat/corpus/diagnose_available.py --dynamic-sysroot .work/aarch64/corpus-dynamic")
    parser.add_argument("--dynamic-sysroot", required=True, type=Path, help="existing owned AArch64 dynamic sysroot")
    parser.add_argument("--archive-dir", type=Path, default=corpus.DEFAULT_INPUT, help="directory containing the available manifest-pinned APKs")
    parser.add_argument("--work", type=Path, default=corpus.ROOT / ".work/aarch64/corpus-available", help="private diagnostic directory")
    args = parser.parse_args()
    try:
        corpus.require_native_environment()
        if corpus.ARCH != "aarch64":
            corpus.fail("available-package diagnostics require native aarch64")
        manifest = corpus.load_manifest()
        product = corpus.validate_product(args.dynamic_sysroot)
        oracle = corpus.oracle_source_identity()
        archive_dir = corpus.require_physical_directory(args.archive_dir, "APK archive directory")
        names = {entry.name for entry in archive_dir.iterdir()}
        if names - set(manifest.archive_roster):
            corpus.fail("archive directory contains an unpinned package")
        archives = {}
        for name in sorted(names):
            digest = corpus.sha256_file(archive_dir / name, f"APK archive {name}")
            if digest != manifest.archive_roster[name]:
                corpus.fail(f"APK archive digest differs: {name}")
            archives[name] = digest
        packages = {name for name, version in manifest.direct_packages.items() if f"{name}-{version}.apk" in archives}
        cases = [case for case in manifest.cases if case.package in packages]
        if not cases:
            corpus.fail("no case has a staged pinned package")
        work = corpus.private_campaign_parent(args.work)
        root = Path(tempfile.mkdtemp(prefix="partial-", dir=work))
        payload = root / "payload"
        payload.mkdir()
        for name in sorted(archives):
            corpus.extract_archive(archive_dir / name, payload)
        for fixture_path, contents in manifest.base_fixtures.items():
            target = payload / fixture_path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(contents)
        libraries = payload / "usr/lib"
        libraries.mkdir(parents=True, exist_ok=True)
        image_files = {}
        magic = Path("/usr/share/misc/magic.mgc")
        if any(case.package == "file" for case in cases):
            target = payload / "usr/share/misc/magic.mgc"
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(magic.resolve(strict=True), target)
            image_files[str(magic)] = corpus.sha256_file(target, "native image magic database")
        pending = [path for path in payload.rglob("*") if path.is_file() and not path.is_symlink() and path.read_bytes()[:4] == b"\x7fELF"]
        seen = set()
        while pending:
            path = pending.pop()
            if path in seen:
                continue
            seen.add(path)
            result = subprocess.run(["/usr/bin/readelf", "-dW", str(path)], check=True, stdout=subprocess.PIPE)
            for raw in re.findall(rb"Shared library: \[([^]]+)\]", result.stdout):
                soname = raw.decode("ascii")
                if soname == Path(corpus.CANONICAL_LIBC).name:
                    continue
                if "/" in soname or soname in {"", ".", ".."}:
                    corpus.fail("unsafe library name in package payload")
                target = libraries / soname
                if target.exists():
                    continue
                source = next((candidate for candidate in (Path("/usr/lib") / soname, Path("/lib") / soname) if candidate.is_file()), None)
                if source is None:
                    corpus.fail(f"native image lacks package dependency: {soname}")
                shutil.copyfile(source.resolve(strict=True), target)
                os.chmod(target, 0o755)
                image_files[str(source)] = corpus.sha256_file(target, f"native image DSO {soname}")
                pending.append(target)
        outcomes = []
        for case in cases:
            results = {}
            runtime = {}
            executables = {}
            for side in ("oracle", "candidate"):
                case_root = root / f"{case.id}-{side}"
                corpus.stage_execution_root(manifest, payload, case_root)
                runtime[side] = corpus.copy_runtime(case_root, side, args.dynamic_sysroot if side == "candidate" else None)
                corpus.create_fixture(case_root, case)
                executables[side] = corpus.executable_elf_record(case_root, case)
                results[side] = corpus.execute_case(case_root, case)
            comparison = corpus.compare_results(results["oracle"], results["candidate"])
            outcomes.append({"id": case.id, "runtime": runtime, "executables": executables, "comparison": comparison})
            print(f"{'PASS' if comparison['passed'] else 'FAIL'} {case.id}", flush=True)
        report = {"diagnostic_only": True, "native_image": corpus.native_arch()["image"], "product": product, "oracle": oracle, "archives": archives,
                  "image_files": image_files, "outcomes": outcomes}
        (root / "diagnostic.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(f"diagnostic report: {root / 'diagnostic.json'}", file=sys.stderr)
        return 0 if all(item["comparison"]["passed"] for item in outcomes) else 1
    except (corpus.CorpusError, OSError, subprocess.CalledProcessError) as error:
        print(f"available package diagnostic: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
