#!/usr/bin/env python3
"""Run the standalone `libc-*` checks of scripts/dev-x86_64.sh and report them.

    standalone_checks.py --all
    standalone_checks.py --changed BASE

`--all` runs every check. `--changed` runs those that the difference between BASE
and HEAD touches. A check that fails must be listed, with its reason, in
standalone_checks_failing.tsv. A listed check that passes is an error too, so the
list only names checks that fail. The list follows the hosted job where another
machine gives a different result.
"""

import argparse
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DISPATCHER = "scripts/dev-x86_64.sh"
FAILING = "compat/x86_64/standalone_checks_failing.tsv"
# Every check builds or links through these.
SHARED = re.compile(
    r"Cargo\.(toml|lock)|rust-toolchain\.toml|\.cargo/.*|docker/.*|scripts/dev-x86_64\.sh"
    r"|compat/x86_64/(source_runtime_libc\.sh|native_[a-z_]+\.(py|sh)|standalone_checks.*|static_c_abi_exports\.txt)"
)
EXPORT = re.compile(
    r"#\[no_mangle\][^{;]*?\bfn\s+(\w+)|\.(?:globa?l|weak)\s+(\w+)|#\[export_name\s*=\s*\"(\w+)\"\]", re.S)
PATH = re.compile(r"\b(?:compat|include|crt|libc|scripts)/[\w./-]+\w")


def roster(dispatcher: str, family: str = "libc") -> list[str]:
    """Return the check names of one family that the dispatcher's usage text offers."""
    return sorted(set(re.findall(rf"^  ({family}-[a-z0-9-]+)", dispatcher, re.M)))


def runners(dispatcher: str, command: str) -> set[str]:
    """Return the files that the dispatcher itself names for one check."""
    found: set[str] = set()
    for arm in re.finditer(r"^    ([a-z0-9|\\\n -]+)\)\n(.*?)^        ;;$", dispatcher, re.S | re.M):
        if command not in re.split(r"[|\\\s]+", arm[1]):
            continue
        body = arm[2]
        for name in re.findall(r"^\s*(run_\w+)", body, re.M):
            function = re.search(rf"^{name}\(\) \{{\n(.*?)^\}}$", dispatcher, re.S | re.M)
            body += function[1] if function else ""
        found.update(PATH.findall(body))
    return found


def inputs(root: Path, scripts: set[str]) -> dict[str, str]:
    """Return the text of the runner scripts and of the repository files they name."""
    texts: dict[str, str] = {}
    pending = set(scripts)
    while pending:
        name = pending.pop()
        path = root / name
        if name in texts or not path.is_file():
            continue
        try:
            texts[name] = path.read_text()
        except UnicodeDecodeError:
            texts[name] = ""
        if name in scripts:
            pending.update(PATH.findall(texts[name]))
            pending.update(f"compat/x86_64/{other}" for other in re.findall(r"\b(run_\w+\.sh)\b", texts[name]))
    return texts


def touched(root: Path, dispatcher: str, changed: set[str]) -> list[str]:
    """Return the checks that a set of changed files touches.

    A change to a runner, or to a file it names, touches its check. A change to a
    libc source touches the checks whose runner or C program mentions a name it
    exports.
    """
    commands = roster(dispatcher)
    if any(SHARED.fullmatch(name) for name in changed):
        return commands
    exports: set[str] = set()
    for name in changed:
        if name.startswith("libc/src/") and (root / name).is_file():
            exports.update(filter(None, sum(EXPORT.findall((root / name).read_text()), ())))
    selected = []
    for command in commands:
        scripts = runners(dispatcher, command)
        texts = inputs(root, scripts)
        # Headers and export rosters name nearly every function, so they say nothing here.
        calls = (text for name, text in texts.items() if name in scripts or name.endswith((".c", ".S", ".cc", ".cpp")))
        words = set(re.findall(r"\w+", "\n".join(calls))) if exports else set()
        if changed & texts.keys() or exports & words:
            selected.append(command)
    return selected


def failing(root: Path) -> dict[str, str]:
    """Return the listed failing checks with their reasons."""
    rows = [line.split("\t") for line in (root / FAILING).read_text().splitlines() if line and line[0] != "#"]
    if any(len(row) != 2 or not row[1].strip() for row in rows) or len({row[0] for row in rows}) != len(rows):
        raise ValueError(f"{FAILING}: each line needs one check and its reason, once")
    return dict(rows)


def run(command: str, logs: Path) -> tuple[str, int, str]:
    log = logs / f"{command}.log"
    with log.open("wb") as output:
        status = subprocess.run([ROOT / DISPATCHER, command], stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT, cwd=ROOT).returncode
    return command, status, "\n".join(log.read_text(errors="replace").splitlines()[-15:])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--all", action="store_true")
    scope.add_argument("--changed", metavar="BASE")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--list", action="store_true", help="print the selected checks and stop")
    arguments = parser.parse_args()
    dispatcher = (ROOT / DISPATCHER).read_text()
    commands = roster(dispatcher)
    known = failing(ROOT)
    if stray := known.keys() - set(commands):
        parser.error(f"{FAILING} names no such check: {', '.join(sorted(stray))}")
    if arguments.changed:
        names = subprocess.run(["git", "diff", "--name-only", f"{arguments.changed}...HEAD"],
                               cwd=ROOT, check=True, text=True, capture_output=True).stdout.split()
        commands = touched(ROOT, dispatcher, set(names))
    if arguments.list:
        print("\n".join(commands))
        return 0
    logs = ROOT / ".work/x86_64/standalone-checks"
    logs.mkdir(parents=True, exist_ok=True)
    wrong = 0
    with ThreadPoolExecutor(arguments.jobs) as pool:
        for command, status, tail in pool.map(lambda name: run(name, logs), commands):
            if (status != 0) == (command in known):
                # Print why, so the list can be compared with what this machine saw.
                print(f"ok   {command}" if status == 0 else f"known failure {command}\n{tail}\n", flush=True)
                continue
            wrong += 1
            if status == 0:
                print(f"PASSES, so take it off {FAILING}: {command}", flush=True)
            else:
                print(f"FAIL {command} (exit {status})\n{tail}\n", flush=True)
    print(f"{len(commands)} checks run, {wrong} not as expected, {len(known)} known to fail")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
