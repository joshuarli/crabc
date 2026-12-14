#!/usr/bin/env python3
"""Check the owned product's public surface against its one contract.

``compat/x86_64/public-surface.toml`` names every public header the product
installs, every external callable its ``libc.a`` defines for those headers,
and the exclusions: interfaces the owner removed, each with its reason. A
header or callable that leaves the product without an exclusion fails, and so
does an exclusion whose names the product still declares or defines.

Without ``--product`` the check reads the project ``include/`` tree. With
``--product DIR`` it reads the installed ``usr/include`` of an owned static
product and, through ``nm``, the symbols its ``usr/lib/libc.a`` defines.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = ROOT / "compat" / "x86_64" / "public-surface.toml"
SCHEMA = "crabc.public-surface/v1"
UAPI_DIRECTORY = "crabc-linux-uapi"
HEADER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_][A-Za-z0-9_+-]*)*\.h$")
SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
COMMENT_RE = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"', re.DOTALL)
CALLABLE_FACT_KINDS = frozenset({"function", "macro"})
DECLARATION_KINDS = frozenset({"enum", "macro", "record", "typedef", "variable"})
FUNCTION_SYMBOL_TYPES = frozenset({"T", "W", "i"})
EXCLUSION_KEYS = frozenset({"id", "reason", "headers", "callables", "macro_callables", "declarations", "private_exports"})


class PublicSurfaceError(ValueError):
    """The public-surface contract is malformed or the product breaks it."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PublicSurfaceError(message)


@dataclass(frozen=True)
class Exclusion:
    """One owner-directed removal from the public surface."""

    identifier: str
    reason: str
    headers: tuple[str, ...] = ()
    callables: tuple[str, ...] = ()
    macro_callables: tuple[str, ...] = ()
    declarations: tuple[tuple[str, str], ...] = ()
    private_exports: tuple[str, ...] = ()


@dataclass(frozen=True)
class Exclusions:
    """Every recorded exclusion, with the name sets checks consume."""

    groups: tuple[Exclusion, ...] = ()

    @property
    def headers(self) -> frozenset[str]:
        return frozenset(header for group in self.groups for header in group.headers)

    @property
    def callables(self) -> frozenset[str]:
        """Excluded functions and function-like macros."""

        return frozenset(name for group in self.groups for name in (*group.callables, *group.macro_callables))

    @property
    def external_callables(self) -> frozenset[str]:
        """Excluded callables that were exported functions, not function-like macros."""

        return frozenset(name for group in self.groups for name in group.callables)

    @property
    def declarations(self) -> frozenset[tuple[str, str]]:
        """Excluded non-callable (kind, name) declarations of headers the product keeps."""

        return frozenset(declaration for group in self.groups for declaration in group.declarations)

    @property
    def private_exports(self) -> frozenset[str]:
        return frozenset(name for group in self.groups for name in group.private_exports)

    def covers_fact(self, kind: str, name: str) -> bool:
        """Whether a reference ABI fact belongs to an excluded interface."""

        return (kind in CALLABLE_FACT_KINDS and name in self.callables) or (kind, name) in self.declarations

    def covers_record(self, name: str | None, alias: str | None) -> bool:
        """Whether a reference record layout is excluded by its record or naming typedef."""

        if name is not None:
            return ("record", name) in self.declarations
        return alias is not None and ("typedef", alias) in self.declarations


@dataclass(frozen=True)
class Contract:
    headers: frozenset[str]
    callables: frozenset[str]
    exclusions: Exclusions


def names(value: object, location: str, pattern: re.Pattern[str] = SYMBOL_RE) -> tuple[str, ...]:
    require(isinstance(value, list), f"{location} must be an array")
    result = tuple(value)
    require(all(isinstance(item, str) and pattern.fullmatch(item) for item in result), f"{location} has an invalid name")
    require(list(result) == sorted(result), f"{location} must be ASCII sorted")
    require(len(result) == len(set(result)), f"{location} contains duplicates")
    return result


def declarations(value: object, location: str) -> tuple[tuple[str, str], ...]:
    require(isinstance(value, list), f"{location} must be an array")
    result = []
    for index, raw in enumerate(value):
        require(isinstance(raw, Mapping) and set(raw) == {"kind", "name"}, f"{location}[{index}] must have kind and name")
        require(raw["kind"] in DECLARATION_KINDS, f"{location}[{index}].kind must be one of {sorted(DECLARATION_KINDS)}")
        require(isinstance(raw["name"], str) and SYMBOL_RE.fullmatch(raw["name"]) is not None,
                f"{location}[{index}].name is not a C identifier")
        result.append((raw["kind"], raw["name"]))
    require(result == sorted(result), f"{location} must be sorted by kind then name")
    require(len(result) == len(set(result)), f"{location} contains duplicates")
    return tuple(result)


def exclusion(raw: object, index: int) -> Exclusion:
    location = f"exclusion[{index}]"
    require(isinstance(raw, Mapping), f"{location} must be a table")
    require({"id", "reason"} <= set(raw) <= EXCLUSION_KEYS, f"{location} keys are invalid")
    identifier, reason = raw["id"], raw["reason"]
    require(isinstance(identifier, str) and identifier, f"{location}.id must be a nonempty string")
    require(isinstance(reason, str) and reason, f"{location}.reason must be a nonempty string")
    group = Exclusion(
        identifier=identifier,
        reason=reason,
        headers=names(raw.get("headers", []), f"{location}.headers", HEADER_RE),
        callables=names(raw.get("callables", []), f"{location}.callables"),
        macro_callables=names(raw.get("macro_callables", []), f"{location}.macro_callables"),
        declarations=declarations(raw.get("declarations", []), f"{location}.declarations"),
        private_exports=names(raw.get("private_exports", []), f"{location}.private_exports"),
    )
    require(group.headers or group.callables or group.macro_callables or group.declarations,
            f"{location} excludes nothing")
    return group


def parse_exclusions(value: object) -> Exclusions:
    require(isinstance(value, list), "exclusion must be an array of tables")
    groups = tuple(exclusion(raw, index) for index, raw in enumerate(value))
    identifiers = [group.identifier for group in groups]
    require(len(identifiers) == len(set(identifiers)), "an exclusion id is repeated")
    for field in ("headers", "callables", "macro_callables", "declarations", "private_exports"):
        members = [member for group in groups for member in getattr(group, field)]
        require(len(members) == len(set(members)), f"exclusions repeat an excluded {field} entry")
    return Exclusions(groups)


def load_toml(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise PublicSurfaceError(f"cannot load {path}: {error}") from error


def load_contract(path: Path = CONTRACT_PATH) -> Contract:
    raw = load_toml(path)
    require(set(raw) == {"schema", "headers", "callables", "exclusion"}, "public-surface contract keys are invalid")
    require(raw["schema"] == SCHEMA, "public-surface contract schema is invalid")
    contract = Contract(
        headers=frozenset(names(raw["headers"], "headers", HEADER_RE)),
        callables=frozenset(names(raw["callables"], "callables")),
        exclusions=parse_exclusions(raw["exclusion"]),
    )
    require(not contract.headers & contract.exclusions.headers, "a retained header is also excluded")
    require(not contract.callables & contract.exclusions.callables, "a retained callable is also excluded")
    return contract


def load_exclusions(path: Path = CONTRACT_PATH) -> Exclusions:
    """Read only the exclusions, for checks that compare against a reference."""

    return parse_exclusions(load_toml(path).get("exclusion"))


def header_files(include_root: Path) -> frozenset[str]:
    """Installed public header paths, without the separately installed Linux UAPI tree."""

    require(include_root.is_dir(), f"header root is not a directory: {include_root}")
    found = set()
    for path in include_root.rglob("*"):
        relative = path.relative_to(include_root)
        if relative.parts[0] == UAPI_DIRECTORY or path.is_dir():
            continue
        require(path.is_file() and not path.is_symlink(), f"installed header is not a regular file: {relative}")
        found.add(relative.as_posix())
    return frozenset(found)


def header_code(include_root: Path, headers: Iterable[str]) -> str:
    """The given headers' text without comments and string literals."""

    return "\n".join(COMMENT_RE.sub(" ", (include_root / header).read_text(encoding="utf-8")) for header in sorted(headers))


def declared_names(code: str, exclusions: Exclusions) -> frozenset[str]:
    """The excluded names the header code still declares or references."""

    tokens = frozenset(IDENTIFIER_RE.findall(code))
    found = {name for name in exclusions.callables if name in tokens}
    for kind, name in exclusions.declarations:
        if kind == "record":
            if re.search(rf"\b(?:struct|union)\s+{name}\b", code):
                found.add(name)
        elif name in tokens:
            found.add(name)
    return frozenset(found)


def archive_symbols(archive: Path, nm: str = "nm") -> dict[str, str]:
    """Map each global symbol an archive defines to its ``nm`` type letter."""

    require(archive.is_file(), f"archive is missing: {archive}")
    try:
        result = subprocess.run([nm, "-g", "--defined-only", str(archive)], check=True,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise PublicSurfaceError(f"cannot read the symbols of {archive}: {error}") from error
    symbols: dict[str, str] = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) == 3:
            symbols.setdefault(fields[2], fields[1])
    return symbols


def problems(contract: Contract, include_root: Path, symbols: Mapping[str, str] | None = None) -> list[str]:
    """Every difference between the contract and a header tree plus, optionally, its archive symbols."""

    found: list[str] = []
    exclusions = contract.exclusions
    installed = header_files(include_root)
    if missing := sorted(contract.headers - installed):
        found.append(f"retained headers are missing without an exclusion: {missing}")
    if unrecorded := sorted(installed - contract.headers - exclusions.headers):
        found.append(f"headers are installed but not in the contract: {unrecorded}")
    if still := sorted(installed & exclusions.headers):
        found.append(f"excluded headers are still installed: {still}")
    code = header_code(include_root, installed)
    if undeclared := sorted(contract.callables - frozenset(IDENTIFIER_RE.findall(code))):
        found.append(f"retained callables are no longer declared, without an exclusion: {undeclared}")
    if declared := sorted(declared_names(code, exclusions)):
        found.append(f"excluded names are still declared: {declared}")
    if symbols is not None:
        functions = {name for name, kind in symbols.items() if kind in FUNCTION_SYMBOL_TYPES}
        if undefined := sorted(contract.callables - functions):
            found.append(f"retained callables are not defined in libc.a, without an exclusion: {undefined}")
        if defined := sorted((exclusions.external_callables | exclusions.private_exports) & symbols.keys()):
            found.append(f"excluded symbols are still defined in libc.a: {defined}")
    return found


def retained_reference_headers(
    pinned: Iterable[str], candidate: Iterable[str], exclusions: Exclusions
) -> tuple[str, ...]:
    """The pinned reference headers the project tree must still provide.

    A reference header that left the tree without an exclusion, and an
    excluded header that is still in the tree, both fail.
    """

    pinned_set, candidate_set = frozenset(pinned), frozenset(candidate)
    unknown = exclusions.headers - pinned_set
    require(not unknown, f"excluded headers are not pinned reference headers: {sorted(unknown)}")
    present = exclusions.headers & candidate_set
    require(not present, f"excluded headers are still in the project tree: {sorted(present)}")
    unrecorded = pinned_set - candidate_set - exclusions.headers
    require(not unrecorded, f"the project tree lacks pinned headers without an exclusion: {sorted(unrecorded)}")
    return tuple(sorted(pinned_set - exclusions.headers))


def check(contract: Contract, include_root: Path, symbols: Mapping[str, str] | None = None) -> None:
    if found := problems(contract, include_root, symbols):
        raise PublicSurfaceError("; ".join(found))


def check_product(product: Path, contract_path: Path = CONTRACT_PATH, nm: str = "nm") -> None:
    """Check an installed owned static product tree."""

    check(load_contract(contract_path), product / "usr" / "include",
          archive_symbols(product / "usr" / "lib" / "libc.a", nm))


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
        "  python3 -B compat/x86_64/public_surface.py\n"
        "  python3 -B compat/x86_64/public_surface.py --product .work/x86_64/products/primary\n"
        "  python3 -B compat/x86_64/public_surface.py --excluded-headers\n",
    )
    parser.add_argument("--contract", type=Path, default=CONTRACT_PATH, help="contract file (default: compat/x86_64/public-surface.toml)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--product", type=Path, help="installed owned static product root")
    mode.add_argument("--excluded-headers", action="store_true", help="print the excluded headers, one per line")
    mode.add_argument("--retained-public-headers", nargs=2, type=Path, metavar=("PINNED_LIST", "PROJECT_LIST"),
                      help="print the pinned reference headers the project must still provide")
    parsed = parser.parse_args(arguments)
    try:
        contract = load_contract(parsed.contract)
        if parsed.excluded_headers or parsed.retained_public_headers:
            if parsed.excluded_headers:
                lines = sorted(contract.exclusions.headers)
            else:
                pinned, project = (path.read_text(encoding="utf-8").splitlines() for path in parsed.retained_public_headers)
                lines = retained_reference_headers(pinned, project, contract.exclusions)
            sys.stdout.write("".join(f"{line}\n" for line in lines))
            return 0
        if parsed.product is None:
            check(contract, ROOT / "include")
        else:
            check_product(parsed.product, parsed.contract)
    except (PublicSurfaceError, OSError) as error:
        print(f"public surface: ERROR: {error}", file=sys.stderr)
        return 1
    print(f"public surface: PASS ({len(contract.headers)} headers, {len(contract.callables)} callables, "
          f"{len(contract.exclusions.groups)} exclusions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
