#!/usr/bin/env python3
"""Observe pinned C registered PageMap slices during the unchanged native soak.

Builds the exact pinned source in one static musl image with its allocator
override. The existing soak fixture supplies joined, drained checkpoints;
the companion C bridge reads the process PageMap only at those checkpoints.
The static-PIE mode selects musl's relocation-capable startup object through
a private copy of the installed compiler specs; it does not change the pinned
allocator or soak source. Static non-PIE remains available for comparison.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import run as harness


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
from allocator_page_map_stability import page_map_stability

FIXTURE = ROOT / "compat/x86_64/owned_native_allocator_soak_probe.c"
BRIDGE = Path(__file__).with_name("pinned_c_page_map_soak_bridge.c")
ARTIFACTS = ROOT / ".work/allocator-x86_64/target/compat/allocator/x86_64/pinned-c-page-map-soak"
SEED = "0x5eed0002"
ROUNDS = 1200
WORKERS = 8
INTERVAL = 60
WATCHDOG = 900
UNAVAILABLE = (1 << 64) - 1
SOURCE_ROOT_FIELDS = ("arenas", "live_threads", "later_theaps", "abandoned_pages")
FIELD = re.compile(r"([a-z_]+)=([0-9]+)")
MUSL_SPECS = Path("/opt/musl-1.2.6/lib/musl-gcc.specs")
PIE_STARTFILE = "/opt/musl-1.2.6/lib/rcrt1.o"
SHARED_STARTFILE = "/opt/musl-1.2.6/lib/Scrt1.o"


def artifact_dir(link_mode: str, *, class_snapshot: bool = False) -> Path:
    if link_mode == "static":
        base = ARTIFACTS
    elif link_mode == "static-pie":
        base = ARTIFACTS / "static-pie"
    else:
        raise ValueError(f"unsupported diagnostic link mode: {link_mode}")
    return base / "classes" if class_snapshot else base


def static_pie_specs(installed: str) -> str:
    """Select self-relocating CRT startup without changing installed musl files.

    The installed wrapper selects ``Scrt1.o`` even with ``-static-pie``. That
    startup reaches libc before applying the image's relative relocations and
    faults before main. Musl's ``rcrt1.o`` relocates the image first.
    """

    if installed.count(SHARED_STARTFILE) != 1 or PIE_STARTFILE in installed:
        raise ValueError("installed musl specs do not have the expected startup selection")
    return installed.replace(SHARED_STARTFILE, PIE_STARTFILE)


def fields(line: str) -> dict[str, int]:
    return {key: int(value) for key, value in FIELD.findall(line)}


def parse_soak(output: str, *, require_class_snapshot: bool = False) -> dict[str, object]:
    lines = output.splitlines()
    if not lines or lines[0] != (
        f"soak seed=0x000000005eed0002 rounds={ROUNDS} workers={WORKERS} "
        f"checkpoint_interval={INTERVAL}"
    ):
        raise ValueError("the pinned C soak header differs from the requested workload")
    checkpoints = [fields(line) for line in lines if line.startswith("checkpoint ")]
    rounds = list(range(INTERVAL, ROUNDS + 1, INTERVAL))
    if [point.get("round") for point in checkpoints] != rounds:
        raise ValueError("the pinned C soak omitted or reordered a checkpoint")
    for point in checkpoints:
        if point.get("allocations") != point.get("frees"):
            raise ValueError("the pinned C soak checkpoint did not drain")
        if point.get("page_map_entries", 0) <= 0 or point.get("page_map_submaps", 0) <= 0:
            raise ValueError("the pinned C PageMap observation is absent")
    for point in checkpoints:
        if any(key not in point or point[key] == UNAVAILABLE for key in SOURCE_ROOT_FIELDS):
            raise ValueError("the pinned C source root observation is absent")
        if not 0 < point["arenas"] <= 160:
            raise ValueError("the pinned C source root arena count is outside its capacity")
        if point["live_threads"] != 1 or point["later_theaps"] != 0:
            raise ValueError("the pinned C joined checkpoint retains worker ownership")
        if (point.get("source_metadata_pages", 0) <= 0
                or point.get("source_metadata_registered_slices", 0) < point["source_metadata_pages"]
                or point["source_metadata_registered_slices"] > point["page_map_entries"]
                or "source_metadata_used_blocks" not in point
                or point.get("source_metadata_capacity_blocks", 0) < point["source_metadata_pages"]
                or point["source_metadata_capacity_blocks"] < point["source_metadata_used_blocks"]):
            raise ValueError("the pinned C source metadata observation is absent or inconsistent")
    summaries = [fields(line) for line in lines if line.startswith("summary ")]
    if len(summaries) != 1 or summaries[0].get("allocations") != summaries[0].get("frees"):
        raise ValueError("the pinned C soak summary is missing or not drained")
    if summaries[0].get("cleanup_runs") != ROUNDS * WORKERS:
        raise ValueError("the pinned C soak did not complete all owner exits")
    first = max(point["page_map_entries"] for point in checkpoints if point["round"] <= ROUNDS // 2)
    second = max(point["page_map_entries"] for point in checkpoints if point["round"] > ROUNDS // 2)
    result: dict[str, object] = {
        "first_half_max": first,
        "second_half_max": second,
        "second_half_allowed_at_ten_percent": first + first // 10,
        "exceeds_ten_percent": second > first + first // 10,
        "checkpoints": checkpoints,
        "unavailable_fields": [
            key for key in ("metadata_live", "metadata_high_water")
            if any(point.get(key, UNAVAILABLE) == UNAVAILABLE for point in checkpoints)
        ],
        "summary": summaries[0],
        "source_metadata_checkpoint_high_water": {
            key: max(point[key] for point in checkpoints)
            for key in ("source_metadata_pages", "source_metadata_registered_slices",
                        "source_metadata_used_blocks", "source_metadata_capacity_blocks")
        },
        "page_map_stability": page_map_stability([point["page_map_entries"] for point in checkpoints]),
    }
    class_lines = [line for line in lines if line.startswith("class_snapshot ")]
    if require_class_snapshot:
        if len(class_lines) != 2:
            raise ValueError("the pinned C class snapshot needs exactly two peak records")
        snapshots: list[dict[str, int | str]] = []
        required = {
            "round", "entries", "small_empty", "small_used", "medium_empty", "medium_used",
            "large_empty", "large_used", "singleton_empty", "singleton_used", "unknown_kind",
            "abandoned", "detached", "attached", "nonprimary", "medium_abandoned",
            "medium_detached", "medium_attached", "medium_remote_pending", "medium_reusable",
            "medium_retired",
        }
        for line, half, peak in zip(class_lines, ("first", "second"), (first, second)):
            if f"half={half}" not in line.split():
                raise ValueError("the pinned C class snapshot halves are missing or out of order")
            point = fields(line)
            if required - point.keys():
                raise ValueError("the pinned C class snapshot omits a required state field")
            matching = [record["round"] for record in checkpoints
                        if (record["round"] <= ROUNDS // 2) == (half == "first")
                        and record["page_map_entries"] == peak]
            if point["entries"] != peak or point["round"] != matching[0]:
                raise ValueError("the pinned C class snapshot does not name the half peak")
            kinds = sum(point[f"{kind}_{state}"] for kind in
                        ("small", "medium", "large", "singleton") for state in ("empty", "used"))
            if kinds + point["unknown_kind"] != peak:
                raise ValueError("the pinned C class snapshot kind buckets do not sum to entries")
            if point["abandoned"] + point["detached"] + point["attached"] != peak:
                raise ValueError("the pinned C class snapshot owner buckets do not sum to entries")
            medium = point["medium_empty"] + point["medium_used"]
            if point["medium_abandoned"] + point["medium_detached"] + point["medium_attached"] != medium:
                raise ValueError("the pinned C class snapshot medium owner buckets do not sum")
            if (point["medium_remote_pending"] > point["medium_used"]
                    or point["medium_reusable"] > medium or point["medium_retired"] > medium
                    or point["nonprimary"] > peak):
                raise ValueError("the pinned C class snapshot overlapping state exceeds its class")
            snapshots.append({"half": half, **point})
        result["class_snapshots"] = snapshots
    elif class_lines:
        raise ValueError("unexpected class snapshot in the ordinary pinned C soak")
    return result


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(command: list[str], *, cwd: Path, stdout: Path, stderr: Path,
            timeout: int, env: dict[str, str] | None = None) -> int:
    with stdout.open("wb") as out, stderr.open("wb") as err:
        return subprocess.run(command, cwd=cwd, stdout=out, stderr=err,
                              timeout=timeout, env=env, check=False).returncode


def build_product(artifacts: Path, link_mode: str) -> tuple[Path, dict[str, object]]:
    pin = harness.load_pin()
    archive = harness.fetch_archive(pin, offline=True)
    startup: dict[str, str] = {}
    if link_mode == "static":
        compiler = shutil.which("musl-gcc")
        link_flags = ["-fno-pie", "-no-pie", "-static"]
    elif link_mode == "static-pie":
        compiler = shutil.which("gcc")
        installed = MUSL_SPECS.read_text()
        corrected = artifacts / "musl-static-pie.specs"
        corrected.write_text(static_pie_specs(installed))
        startfile = Path(PIE_STARTFILE)
        if not startfile.is_file():
            raise ValueError(f"musl static-PIE startup object is absent: {startfile}")
        link_flags = [f"-specs={corrected}", "-fPIE", "-static-pie"]
        startup = {
            "installed_specs_sha256": digest(MUSL_SPECS),
            "corrected_specs_sha256": digest(corrected),
            "selected_startfile": str(startfile),
            "selected_startfile_sha256": digest(startfile),
        }
    else:
        raise ValueError(f"unsupported diagnostic link mode: {link_mode}")
    if compiler is None:
        raise ValueError("a compiler for the selected musl link mode is absent")
    binary = artifacts / ("soak-pinned-c-static-pie" if link_mode == "static-pie" else "soak-pinned-c-static")
    with tempfile.TemporaryDirectory(prefix="pinned-c-page-map-source-", dir=artifacts) as temp:
        source = harness.safe_extract(archive, Path(temp), pin["archive_root"])
        command = [
            compiler, *link_flags, "-std=c11", "-O2", "-g",
            "-DNDEBUG", "-DMI_BUILD_RELEASE=1", "-DMI_DEBUG=0", "-DMI_STAT=0",
            "-DMI_SECURE=0", "-DMI_GUARDED=0", "-DMI_LIBC_MUSL=1",
            "-DMI_MALLOC_OVERRIDE=1", "-DCRABC_NATIVE_ALLOCATOR_AUDIT",
            "-I", str(source / "include"), "-I", str(source / "src"),
            str(FIXTURE), str(BRIDGE), str(source / "src/static.c"),
            "-pthread", "-o", str(binary),
        ]
        status = execute(command, cwd=source, stdout=artifacts / "build.stdout",
                         stderr=artifacts / "build.stderr", timeout=300)
        if status != 0:
            raise ValueError(f"pinned C diagnostic build failed with status {status}")
    symbols = subprocess.run(["nm", "-an", str(binary)], check=True,
                             capture_output=True, text=True).stdout
    symbol_lines = [line.split() for line in symbols.splitlines()]
    addresses = {parts[-1]: parts[0] for parts in symbol_lines if len(parts) >= 3}
    if (addresses.get("malloc") != addresses.get("mi_malloc")
            or addresses.get("free") != addresses.get("mi_free")
            or "__mi_page_map" not in addresses):
        raise ValueError("pinned C allocator override or PageMap image is absent")
    elf_header = subprocess.run(["readelf", "-h", str(binary)], check=True,
                                capture_output=True, text=True).stdout
    elf_match = re.search(r"^\s*Type:\s+(DYN|EXEC)\b", elf_header, re.MULTILINE)
    if elf_match is None:
        raise ValueError("the pinned C product has no recognized ELF type")
    elf_type = elf_match.group(1)
    if elf_type != ("DYN" if link_mode == "static-pie" else "EXEC"):
        raise ValueError("the pinned C product has the wrong ELF link mode")
    return binary, {
        "pinned_version": pin["version"],
        "pinned_archive_sha256": digest(archive),
        "fixture_sha256": digest(FIXTURE),
        "bridge_sha256": digest(BRIDGE),
        "binary_sha256": digest(binary),
        "page_map_symbol": addresses["__mi_page_map"],
        "malloc_mi_malloc_address": addresses["malloc"],
        "free_mi_free_address": addresses["free"],
        "link_mode": f"musl-{link_mode}",
        "elf_type": elf_type,
        "startup": startup,
        "compile_flags": command[1:command.index("-I")],
    }


def read_report(artifacts: Path) -> dict[str, object]:
    """Authenticate the existing original product and recompute raw observations.

    This reader never builds or runs an allocator. The source archive, workload,
    bridge, executable and every raw stream must still match the producing
    report before its normalized fields are admitted.
    """
    report = json.loads((artifacts / "report.json").read_text())
    product = report["product"]
    pin = harness.load_pin()
    archive = harness.fetch_archive(pin, offline=True)
    expected = {
        "pinned_version": pin["version"],
        "pinned_archive_sha256": digest(archive),
        "fixture_sha256": digest(FIXTURE),
        "bridge_sha256": digest(BRIDGE),
    }
    if any(product.get(key) != value for key, value in expected.items()):
        raise ValueError("the pinned C report does not authenticate its current source inputs")
    mode = product["link_mode"]
    if mode not in ("musl-static", "musl-static-pie"):
        raise ValueError("the pinned C report has an unsupported product")
    binary = artifacts / ("soak-pinned-c-static-pie" if mode == "musl-static-pie"
                          else "soak-pinned-c-static")
    if digest(binary) != product["binary_sha256"]:
        raise ValueError("the pinned C report executable changed")
    replays = report["replays"]
    if not 1 <= len(replays) <= 32:
        raise ValueError("the pinned C report has no completed replay")
    for index, replay in enumerate(replays, 1):
        name = f"replay-{index:02}"
        if replay.get("name") != name or (artifacts / f"{name}.status").read_text() != "0\n":
            raise ValueError("the pinned C replay identity or exit status changed")
        stdout, stderr = artifacts / f"{name}.stdout", artifacts / f"{name}.stderr"
        if (digest(stdout) != replay.get("stdout_sha256")
                or digest(stderr) != replay.get("stderr_sha256")):
            raise ValueError("the pinned C raw replay streams changed")
        observation = parse_soak(stdout.read_text(),
                                 require_class_snapshot=report["class_snapshot_enabled"])
        if any(replay.get(key) != value for key, value in observation.items()):
            raise ValueError("the pinned C replay observation differs from its raw stream")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replays", type=int, default=1)
    parser.add_argument("--link-mode", choices=("static", "static-pie"), default="static")
    parser.add_argument("--class-snapshot", action="store_true")
    parser.add_argument("--read", action="store_true", help="authenticate retained products and raw replays without execution")
    args = parser.parse_args()
    if not 1 <= args.replays <= 32:
        parser.error("--replays must be between 1 and 32")
    artifacts = artifact_dir(args.link_mode, class_snapshot=args.class_snapshot)
    if args.read:
        report = read_report(artifacts)
        print(f"read-only pinned C replay: {len(report['replays'])} authenticated streams at {artifacts}")
        return
    artifacts.mkdir(parents=True, exist_ok=True)
    binary, product = build_product(artifacts, args.link_mode)
    environment = os.environ.copy()
    if args.class_snapshot:
        environment["CRABC_NATIVE_ALLOCATOR_CLASS_SNAPSHOT"] = "1"
    else:
        environment.pop("CRABC_NATIVE_ALLOCATOR_CLASS_SNAPSHOT", None)
    report: dict[str, object] = {
        "diagnostic": "pinned-c-page-map-soak",
        "workload": {"seed": SEED, "rounds": ROUNDS, "workers": WORKERS,
                     "checkpoint_interval": INTERVAL, "watchdog_seconds": WATCHDOG},
        "product": product,
        "class_snapshot_enabled": args.class_snapshot,
        "replays": [],
    }
    command = [str(binary), SEED, str(ROUNDS), str(WORKERS), str(INTERVAL), str(WATCHDOG)]
    for replay in range(1, args.replays + 1):
        name = f"replay-{replay:02}"
        stdout = artifacts / f"{name}.stdout"
        stderr = artifacts / f"{name}.stderr"
        status = execute(command, cwd=artifacts, stdout=stdout, stderr=stderr,
                         timeout=WATCHDOG + 30, env=environment)
        (artifacts / f"{name}.status").write_text(f"{status}\n")
        if status != 0:
            raise ValueError(f"{name} exited {status}; raw output retained at {stdout}")
        observation = parse_soak(stdout.read_text(), require_class_snapshot=args.class_snapshot)
        report["replays"].append({"name": name, "stdout_sha256": digest(stdout),
                                  "stderr_sha256": digest(stderr), **observation})
        (artifacts / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(f"{name}: first={observation['first_half_max']} "
              f"second={observation['second_half_max']} "
              f"exceeds_ten_percent={observation['exceeds_ten_percent']} "
              f"plateau_exceeds_twenty_percent={observation['page_map_stability']['exceeds_twenty_percent']}",
              flush=True)
    print(f"raw diagnostic: {artifacts}")


if __name__ == "__main__":
    main()
