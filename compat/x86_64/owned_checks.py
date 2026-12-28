#!/usr/bin/env python3
"""Run the `owned-*` checks of scripts/dev-x86_64.sh and report every one.

    owned_checks.py [--jobs N] [--list]

A check runs without arguments unless owned_checks.tsv says otherwise, so a new
command is run until someone writes down why not. A failure never stops the other
checks. The report ends with each check that did not run, and the reason.
"""

import argparse
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from standalone_checks import DISPATCHER, ROOT, roster

TABLE = "compat/x86_64/owned_checks.tsv"
WORK = ".work/x86_64/owned-checks"
SYSROOTS = {
    "work": f"{ROOT}/{WORK}",
    "static": f"{ROOT}/{WORK}/static/products/primary",
    "dynamic": f"{ROOT}/{WORK}/dynamic/installed",
    # The same products for the commands that hand their arguments on unchanged.
    "container_static": f"/workspace/{WORK}/static/products/primary",
    "container_dynamic": f"/workspace/{WORK}/dynamic/installed",
}
# Not an owned-* command, but the only one that leaves a dynamic sysroot behind.
DYNAMIC = ("materialized-dynamic-sysroot", ["--work", f"{ROOT}/{WORK}/dynamic", "--prepare"])
# The slowest check takes about half an hour on four processors.
LIMIT = 2 * 60 * 60


def table(text: str) -> dict[str, tuple[str, str]]:
    """Return how each listed check runs, and its arguments or its reason."""
    rows = [line.split("\t") for line in text.splitlines() if line and line[0] != "#"]
    if any(len(row) != 3 or row[1] not in ("arguments", "needs", "skip") or not row[2].strip() for row in rows):
        raise ValueError(f"{TABLE}: each line needs a check, `arguments`, `needs` or `skip`, and a text")
    if len({row[0] for row in rows}) != len(rows):
        raise ValueError(f"{TABLE}: a check is listed twice")
    return {row[0]: (row[1], row[2]) for row in rows}


def plan(dispatcher: str, rows: dict[str, tuple[str, str]]
         ) -> tuple[list[tuple[str, list[str]]], list[tuple[str, list[str]]], dict[str, str]]:
    """Return what to run first, the checks, and the reason for each check left out."""
    first, checks, skipped = [], [], {}
    commands = roster(dispatcher, "owned")
    if stray := rows.keys() - set(commands):
        raise ValueError(f"{TABLE} names no such check: {', '.join(sorted(stray))}")
    for command in commands:
        how, text = rows.get(command, ("", ""))
        if how == "skip":
            skipped[command] = text
        elif how == "needs":
            first.append((command, text.format(**SYSROOTS).split() if "{" in text else []))
        elif how == "arguments":
            checks.append((command, text.format(**SYSROOTS).split()))
        else:
            checks.append((command, []))
    return first, checks, skipped


def run(command: str, arguments: list[str], logs: Path) -> tuple[str, int, int, str]:
    log = logs / f"{command}.log"
    started = time.monotonic()
    with log.open("wb") as output:
        try:
            status = subprocess.run([ROOT / DISPATCHER, command, *arguments], stdin=subprocess.DEVNULL,
                                    stdout=output, stderr=subprocess.STDOUT, cwd=ROOT, timeout=LIMIT).returncode
        except subprocess.TimeoutExpired:
            status = 124
    return command, status, round(time.monotonic() - started), \
        "\n".join(log.read_text(errors="replace").splitlines()[-25:])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--list", action="store_true", help="print what would run and what would not, and stop")
    options = parser.parse_args()
    first, checks, skipped = plan((ROOT / DISPATCHER).read_text(), table((ROOT / TABLE).read_text()))
    first.append(DYNAMIC)
    if options.list:
        for command, arguments in first + checks:
            print("run", command, *arguments)
        for command, reason in skipped.items():
            print(f"skip {command}: {reason}")
        return 0
    logs = ROOT / WORK / "logs"
    if (ROOT / WORK).exists():
        # The products in there may be older than the checkout.
        parser.error(f"remove {WORK} of the last run first")
    logs.mkdir(parents=True)
    failed = []

    def report(result: tuple[str, int, int, str]) -> None:
        command, status, seconds, tail = result
        if status:
            failed.append(command)
            print(f"FAIL {command} (exit {status}, {seconds} s)\n{tail}\n", flush=True)
        else:
            print(f"ok   {command} ({seconds} s)", flush=True)

    for command, arguments in first:
        report(run(command, arguments, logs))
    with ThreadPoolExecutor(options.jobs) as pool:
        for result in pool.map(lambda check: run(*check, logs), checks):
            report(result)
    summary = [f"{len(first) + len(checks)} run, {len(failed)} failed, {len(skipped)} did not run", ""]
    summary += [f"FAIL {command}" for command in failed]
    summary += [f"SKIP {command}: {reason}" for command, reason in skipped.items()]
    print("\n".join(["", *summary]))
    if page := os.environ.get("GITHUB_STEP_SUMMARY"):
        Path(page).write_text("\n".join(["```", *summary, "```", ""]))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
