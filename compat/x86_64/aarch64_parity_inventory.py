#!/usr/bin/env python3
"""Build and validate the x86-64 view of the AArch64 runtime contract.

This is evidence-accounting infrastructure.  It intentionally derives every
classification from the tracked AArch64 capability ledger, ABI/header oracle,
and the x86 promotion ledger and archive/header ratchets.  It does not infer
runtime support from a symbol count, nor can its report promote x86-64.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import sys
import tomllib
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
LOCAL_MODULE_DIR = ROOT / "compat" / "x86_64"
if str(LOCAL_MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(LOCAL_MODULE_DIR))

from header_callable_disposition import HeaderCallableDispositionError, load_scope_cut_record  # noqa: E402
from header_callable_inventory import public_header_paths  # noqa: E402

INVENTORY_PATH = ROOT / "compat" / "x86_64" / "aarch64_parity_inventory.json"
FROZEN_BASELINE_PATH = ROOT / "compat" / "x86_64" / "aarch64_frozen_baseline.json"
X86_LEDGER_PATH = ROOT / "compat" / "x86_64" / "parity.toml"
BASELINE_CAPABILITIES_PATH = ROOT / "compat" / "crabc-rs" / "coverage.toml"
AARCH64_ABI_MANIFEST_PATH = ROOT / "compat" / "abi" / "musl-1.2.6" / "aarch64" / "manifest.json"
AARCH64_HEADERS_PATH = ROOT / "compat" / "abi" / "musl-1.2.6" / "aarch64" / "headers.tsv"
X86_PUBLIC_HEADERS_PATH = ROOT / "compat" / "x86_64" / "public_headers.txt"
X86_STATIC_EXPORTS_PATH = ROOT / "compat" / "x86_64" / "static_c_abi_exports.txt"
X86_EVIDENCE_DISPATCHER_PATH = ROOT / "scripts" / "dev-x86_64.sh"
CRT_EVIDENCE_DISPATCHER_PATH = ROOT / "crt" / "run-x86_64.sh"
X86_HEADER_ABI_CASES_PATH = ROOT / "compat" / "x86_64" / "header_abi_cases.txt"

SCHEMA = "crabc.x86_64-aarch64-parity-inventory/v1"
FROZEN_BASELINE_SCHEMA = "crabc.x86_64-frozen-aarch64-baseline/v2"
TRANSITION_KEYS = frozenset(
    {"date", "direction", "reason", "scope_cuts", "capability_ledger_sha256", "capability_count"}
)
STATE_IMPLEMENTED = "implemented-foundation"
STATE_SELECTED = "selected-private"
STATE_MISSING = "missing"


class InventoryError(ValueError):
    """The checked-in AArch64-to-x86 inventory is no longer evidence-backed."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise InventoryError(message)


def load_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            value = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise InventoryError(f"cannot load {path.relative_to(ROOT)}: {error}") from error
    require(isinstance(value, dict), f"{path.relative_to(ROOT)} must be a TOML table")
    return value


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


FROZEN_AARCH64_INPUTS = {
    "capability_ledger": BASELINE_CAPABILITIES_PATH,
    "abi_manifest": AARCH64_ABI_MANIFEST_PATH,
    "public_headers": AARCH64_HEADERS_PATH,
}


def load_frozen_baseline() -> dict[str, Any]:
    """Load the reviewed AArch64 comparison target without deriving a new one."""
    try:
        record = json.loads(FROZEN_BASELINE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise InventoryError(f"cannot read frozen AArch64 baseline: {error}") from error
    require(isinstance(record, dict), "frozen AArch64 baseline must be an object")
    require(
        set(record) == {
            "schema",
            "source_commit",
            "platform",
            "capability_count",
            "required_family_count",
            "aarch64_inputs",
            "transitions",
        },
        "frozen AArch64 baseline fields changed",
    )
    require(
        record["schema"] == FROZEN_BASELINE_SCHEMA,
        "frozen AArch64 baseline schema changed",
    )
    source_commit = record["source_commit"]
    require(
        isinstance(source_commit, str) and re.fullmatch(r"[0-9a-f]{40}", source_commit),
        "frozen AArch64 baseline source_commit must be a full lowercase Git commit ID",
    )
    require(
        record["platform"] == "Linux/AArch64 little-endian",
        "frozen AArch64 baseline platform changed",
    )
    for count_name in ("capability_count", "required_family_count"):
        count = record[count_name]
        require(
            isinstance(count, int) and not isinstance(count, bool) and count > 0,
            f"frozen AArch64 baseline {count_name} is invalid",
        )
    inputs = record["aarch64_inputs"]
    require(isinstance(inputs, Mapping), "frozen AArch64 baseline inputs are invalid")
    require(
        set(inputs) == set(FROZEN_AARCH64_INPUTS),
        "frozen AArch64 baseline input roster changed",
    )
    for identifier, live_path in FROZEN_AARCH64_INPUTS.items():
        entry = inputs[identifier]
        require(
            isinstance(entry, Mapping) and set(entry) == {"path", "sha256"},
            f"frozen AArch64 input {identifier} record is invalid",
        )
        require(
            entry["path"] == live_path.relative_to(ROOT).as_posix(),
            f"frozen AArch64 input {identifier} path changed",
        )
        digest = entry["sha256"]
        require(
            isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest),
            f"frozen AArch64 input {identifier} digest is invalid",
        )
    validate_transitions(record)
    return record


def validate_transitions(record: Mapping[str, Any]) -> None:
    """Accept only an append-only chain of owner-directed capability-ledger changes.

    The settlement's own digests never change. Each transition names the
    capability-ledger digest and capability count it settles, the owner
    direction that authorized it, and the recorded scope cuts it applies.
    """

    transitions = record["transitions"]
    require(isinstance(transitions, list), "frozen AArch64 baseline transitions must be an array")
    previous_date: date | None = None
    previous_digest = record["aarch64_inputs"]["capability_ledger"]["sha256"]
    named_cuts: set[str] = set()
    for index, transition in enumerate(transitions):
        location = f"frozen AArch64 baseline transition[{index}]"
        require(
            isinstance(transition, Mapping) and set(transition) == TRANSITION_KEYS,
            f"{location} fields changed",
        )
        transition_date = parse_transition_date(transition["date"], location)
        require(
            previous_date is None or transition_date >= previous_date,
            f"{location}.date is earlier than the previous transition",
        )
        for text_field in ("direction", "reason"):
            value = transition[text_field]
            require(isinstance(value, str) and value.strip() == value and value, f"{location}.{text_field} is invalid")
        digest = transition["capability_ledger_sha256"]
        require(
            isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) is not None,
            f"{location}.capability_ledger_sha256 is invalid",
        )
        count = transition["capability_count"]
        require(
            isinstance(count, int) and not isinstance(count, bool) and count > 0,
            f"{location}.capability_count is invalid",
        )
        cuts = transition["scope_cuts"]
        require(
            isinstance(cuts, list)
            and all(isinstance(cut, str) and cut for cut in cuts)
            and cuts == sorted(set(cuts)),
            f"{location}.scope_cuts must be sorted unique cut identifiers",
        )
        # A transition records a capability-ledger change. A cut of calls the
        # AArch64 measured boundary never exported changes no capability, so it
        # may be recorded against the unchanged ledger; any other cut must change it.
        require(
            digest != previous_digest or (bool(cuts) and all(x86_only_scope_cut(cut) for cut in cuts)),
            f"{location} does not change the capability ledger",
        )
        repeated = named_cuts.intersection(cuts)
        require(not repeated, f"{location} repeats scope cuts: {sorted(repeated)}")
        named_cuts.update(cuts)
        previous_date = transition_date
        previous_digest = digest


def x86_only_scope_cut(identifier: str) -> bool:
    """Whether a recorded cut removes only callables absent from the measured AArch64 boundary."""

    try:
        groups = {group.identifier: group for group in load_scope_cut_record().groups}
    except HeaderCallableDispositionError as error:
        raise InventoryError(f"scope-cut record is invalid: {error}") from error
    group = groups.get(identifier)
    if group is None or group.headers or group.declarations or group.private_exports:
        return False
    candidate = load_toml(BASELINE_CAPABILITIES_PATH).get("dynamic_exports", {}).get("candidate_symbols")
    require(isinstance(candidate, list), "AArch64 dynamic export candidate set is missing")
    return not set(group.members) & set(candidate)


def parse_transition_date(value: object, location: str) -> date:
    message = f"{location}.date must be an ISO date"
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) is not None, message)
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise InventoryError(message) from error


def settled_capability_ledger(record: Mapping[str, Any]) -> tuple[str, int]:
    """Return the capability-ledger digest and capability count the record currently settles."""

    transitions = record["transitions"]
    if transitions:
        return transitions[-1]["capability_ledger_sha256"], transitions[-1]["capability_count"]
    return record["aarch64_inputs"]["capability_ledger"]["sha256"], record["capability_count"]


def validate_frozen_baseline() -> dict[str, Any]:
    """Reject live AArch64 drift; ordinary validation never rewrites this record."""
    record = load_frozen_baseline()
    inputs = record["aarch64_inputs"]
    assert isinstance(inputs, Mapping)
    settled_digest, settled_count = settled_capability_ledger(record)
    for identifier, live_path in FROZEN_AARCH64_INPUTS.items():
        entry = inputs[identifier]
        assert isinstance(entry, Mapping)
        expected = settled_digest if identifier == "capability_ledger" else entry["sha256"]
        require(
            sha256(live_path) == expected,
            f"frozen AArch64 input {identifier} digest drifted",
        )

    try:
        scope_cut = load_scope_cut_record()
    except HeaderCallableDispositionError as error:
        raise InventoryError(f"scope-cut record is invalid: {error}") from error
    recorded = {group.identifier for group in scope_cut.groups}
    named = {cut for transition in record["transitions"] for cut in transition["scope_cuts"]}
    require(
        named == recorded,
        "frozen AArch64 baseline transitions must name exactly the recorded scope cuts",
    )

    baseline = load_toml(BASELINE_CAPABILITIES_PATH)
    capabilities = baseline.get("capability")
    require(isinstance(capabilities, list), "AArch64 capability ledger has no capability list")
    require(
        len(capabilities) == settled_count,
        "frozen AArch64 capability count drifted",
    )
    return record


def sorted_unique_lines(path: Path, *, comments: bool = False) -> list[str]:
    values = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and (not comments or not line.lstrip().startswith("#"))
    ]
    require(values == sorted(values), f"{path.relative_to(ROOT)} must be sorted")
    require(len(values) == len(set(values)), f"{path.relative_to(ROOT)} has duplicate entries")
    return values


def aarch64_public_headers(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    require(lines and lines[0] == "path\tinterface\tbytes\tlines\tsha256", "AArch64 header TSV schema drifted")
    headers: list[str] = []
    for index, line in enumerate(lines[1:], start=2):
        columns = line.split("\t")
        require(len(columns) == 5, f"AArch64 header TSV row {index} has unexpected columns")
        if columns[1] == "public":
            headers.append(columns[0])
    require(headers == sorted(headers), "AArch64 public-header rows must be sorted")
    require(len(headers) == len(set(headers)), "AArch64 public-header rows are duplicated")
    return headers


def family_state(family: Mapping[str, Any]) -> str:
    status = family.get("status")
    if status == "foundation-verified":
        return STATE_IMPLEMENTED
    require(status == "planned", f"family {family.get('id')} has unsupported status {status!r}")
    return STATE_SELECTED if family.get("verified_slice") or family.get("verified_artifact") else STATE_MISSING


def header_abi_case_scripts() -> dict[str, str]:
    cases: dict[str, str] = {}
    for line in X86_HEADER_ABI_CASES_PATH.read_text(encoding="utf-8").splitlines():
        require(
            line.count("\t") == 1,
            f"header-abi case row is malformed: {line!r}",
        )
        case, script = line.split("\t")
        require(bool(case) and bool(script), f"header-abi case row is empty: {line!r}")
        require(case not in cases, f"duplicate header-abi case: {case}")
        require(
            script.startswith("run_") and script.endswith(".sh"),
            f"header-abi case {case} has an invalid runner: {script}",
        )
        cases[case] = script
    require(bool(cases), "header-abi case table is empty")
    return cases


def evidence_commands_from_dispatcher(path: Path, marker: str) -> set[str]:
    """Return final-dispatch commands that run a native verifier."""
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as error:
        raise InventoryError(
            f"cannot read native evidence dispatcher {path.relative_to(ROOT)}: {error}"
        ) from error
    parts = source.split(marker, 1)
    require(
        len(parts) == 2,
        f"native evidence dispatcher {path.relative_to(ROOT)} final command dispatch is missing",
    )
    handlers = parts[1]
    handler_pattern = re.compile(
        r"^    (?P<commands>[a-z0-9-]+(?:\|[a-z0-9-]+)*)\)\n"
        r"(?P<body>.*?)(?=^        ;;\n)",
        re.MULTILINE | re.DOTALL,
    )
    commands = {
        command
        for match in handler_pattern.finditer(handlers)
        if (
            re.search(r"(?m)^\s+run_[a-z0-9_]+(?:\s|$)", match["body"])
            or "header_abi_cases.txt" in match["body"]
        )
        for command in match["commands"].split("|")
    }
    require(
        commands,
        f"native evidence dispatcher {path.relative_to(ROOT)} has no verifier commands",
    )
    return commands


def registered_native_evidence_commands() -> dict[str, set[str]]:
    """Bind inventory evidence to checked-in native verifier dispatchers."""
    return {
        "./scripts/dev-x86_64.sh": evidence_commands_from_dispatcher(
            X86_EVIDENCE_DISPATCHER_PATH,
            'require_native_linux_x86_64_host\n\ncase "$command" in\n',
        ),
        "./crt/run-x86_64.sh": evidence_commands_from_dispatcher(
            CRT_EVIDENCE_DISPATCHER_PATH,
            'require_native_x86_64_host\n\ncase "$1" in\n',
        ),
    }


def require_verified_native_evidence(
    record: Mapping[str, Any],
    location: str,
    registered_commands: Mapping[str, set[str]],
    *,
    unique_commands: bool = False,
) -> None:
    """Prevent an unproven record from entering the selected-private inventory."""
    evidence = record.get("native_evidence")
    require(
        isinstance(evidence, list) and evidence,
        f"{location}.native_evidence is missing",
    )
    commands: set[str] = set()
    for index, entry in enumerate(evidence):
        evidence_location = f"{location}.native_evidence[{index}]"
        require(
            isinstance(entry, Mapping), f"{evidence_location} is not a table"
        )
        require(
            entry.get("state") == "verified",
            f"{location}.native_evidence must be entirely verified",
        )
        require(
            isinstance(entry.get("command"), str) and entry["command"],
            f"{evidence_location}.command is empty",
        )
        command = entry["command"]
        assert isinstance(command, str)
        try:
            words = shlex.split(command)
        except ValueError as error:
            raise InventoryError(
                f"{evidence_location}.command is not a registered native evidence command: {error}"
            ) from error
        if (
            len(words) == 3
            and words[0] == "./scripts/dev-x86_64.sh"
            and words[1] == "header-abi"
        ):
            cases = header_abi_case_scripts()
            require(
                command == " ".join(words)
                and "header-abi" in registered_commands.get(words[0], set()),
                f"{evidence_location}.command is not a registered native evidence command",
            )
            require(
                words[2] in cases,
                f"{evidence_location}.command names unknown header-abi case {words[2]}",
            )
            require(
                (ROOT / "compat" / "x86_64" / cases[words[2]]).is_file(),
                f"{evidence_location}.command maps to missing runner {cases[words[2]]}",
            )
        else:
            require(
                len(words) == 2
                and command == " ".join(words)
                and words[0] in registered_commands
                and words[1] in registered_commands[words[0]],
                f"{evidence_location}.command is not a registered native evidence command",
            )
        if unique_commands:
            require(
                command not in commands,
                f"{evidence_location}.command duplicates a native evidence command",
            )
            commands.add(command)
        require(
            isinstance(entry.get("scope"), str) and entry["scope"],
            f"{evidence_location}.scope is empty",
        )


def build_inventory() -> dict[str, Any]:
    """Derive a canonical report from the actual ledger and oracle inputs."""
    frozen_baseline = validate_frozen_baseline()
    x86 = load_toml(X86_LEDGER_PATH)
    baseline = load_toml(BASELINE_CAPABILITIES_PATH)
    abi_manifest = json.loads(AARCH64_ABI_MANIFEST_PATH.read_text(encoding="utf-8"))
    require(isinstance(abi_manifest, dict), "AArch64 ABI manifest must be an object")

    require(x86.get("baseline_capability_ledger") == "compat/crabc-rs/coverage.toml", "x86 ledger baseline capability source changed")
    require(
        x86.get("baseline_platform") == frozen_baseline["platform"],
        "x86 ledger baseline platform changed",
    )
    # Reuse only the declaration contract. Calling the whole ledger validator
    # here would recurse through its checked inventory boundary.
    local_modules = str(Path(__file__).resolve().parent)
    if local_modules not in sys.path:
        sys.path.insert(0, local_modules)
    import validate_parity_ledger as declarations

    try:
        public_support = declarations.public_support_declaration(x86)
    except declarations.LedgerError as error:
        raise InventoryError(str(error)) from error
    registered_commands = registered_native_evidence_commands()

    capability_entries = baseline.get("capability")
    require(isinstance(capability_entries, list), "AArch64 capability ledger has no capability list")
    baseline_capabilities: dict[str, Mapping[str, Any]] = {}
    for entry in capability_entries:
        require(isinstance(entry, Mapping), "AArch64 capability entry is invalid")
        identifier = entry.get("id")
        require(isinstance(identifier, str) and identifier, "AArch64 capability id is invalid")
        require(identifier not in baseline_capabilities, f"duplicate AArch64 capability {identifier}")
        baseline_capabilities[identifier] = entry

    families = x86.get("family")
    promotion = x86.get("promotion")
    require(isinstance(families, list) and isinstance(promotion, Mapping), "x86 ledger family/promotion contract is invalid")
    required_families = promotion.get("required_families")
    require(isinstance(required_families, list), "x86 promotion family roster is invalid")
    require(
        len(required_families) == frozen_baseline["required_family_count"],
        "x86 promotion roster no longer has the frozen required family count",
    )
    require(
        all(isinstance(identifier, str) and identifier for identifier in required_families),
        "x86 promotion family roster has an invalid identifier",
    )
    require(
        len(required_families) == len(set(required_families)),
        "x86 promotion family roster has duplicate entries",
    )
    require(
        len(families) == frozen_baseline["required_family_count"],
        "x86 family table no longer has the frozen required family count",
    )
    family_ids: list[str] = []
    family_positions: dict[str, int] = {}
    family_orders: dict[str, int] = {}
    for index, family in enumerate(families):
        require(isinstance(family, Mapping), "x86 family entry is invalid")
        identifier = family.get("id")
        require(isinstance(identifier, str) and identifier, "x86 family id is invalid")
        require(identifier not in family_positions, f"duplicate x86 family {identifier}")
        order = family.get("order")
        require(
            isinstance(order, int) and not isinstance(order, bool),
            f"x86 family {identifier} has an invalid order",
        )
        require(order not in family_orders.values(), f"duplicate x86 family order {order}")
        family_ids.append(identifier)
        family_positions[identifier] = index
        family_orders[identifier] = order
    require(
        family_ids == required_families,
        "x86 family order no longer equals the closed promotion roster",
    )

    owners: dict[str, Mapping[str, Any]] = {}
    selected_capabilities: set[str] = set()
    verified_record_ids: set[str] = set()
    family_rows: list[dict[str, Any]] = []
    selected_artifacts: list[dict[str, str]] = []
    for family in families:
        require(isinstance(family, Mapping), "x86 family entry is invalid")
        identifier = family.get("id")
        require(isinstance(identifier, str) and identifier, "x86 family id is invalid")
        dependencies = family.get("depends_on")
        require(
            isinstance(dependencies, list)
            and all(isinstance(dependency, str) and dependency for dependency in dependencies),
            f"x86 family {identifier} dependency list is invalid",
        )
        require(
            len(dependencies) == len(set(dependencies)),
            f"x86 family {identifier} has duplicate dependencies",
        )
        for dependency in dependencies:
            require(
                dependency in family_positions,
                f"x86 family {identifier} depends on an unknown family {dependency}",
            )
            require(
                family_positions[dependency] < family_positions[identifier]
                and family_orders[dependency] < family_orders[identifier],
                f"x86 family {identifier} dependency {dependency} is not earlier in the frozen roster",
            )
        capability_ids = family.get("capabilities")
        require(isinstance(capability_ids, list), f"x86 family {identifier} capability list is invalid")
        for capability in capability_ids:
            require(isinstance(capability, str), f"x86 family {identifier} has non-string capability")
            require(capability in baseline_capabilities, f"x86 family {identifier} references unknown AArch64 capability {capability}")
            require(capability not in owners, f"AArch64 capability {capability} is mapped by two x86 families")
            owners[capability] = family
        family_capability_set = set(capability_ids)
        for record in family.get("verified_slice", []) or []:
            require(isinstance(record, Mapping), f"x86 family {identifier} has invalid verified slice")
            record_id = record.get("id")
            require(
                isinstance(record_id, str) and record_id,
                f"x86 family {identifier} has a verified slice with an invalid id",
            )
            require(
                record_id not in verified_record_ids,
                f"duplicate verified record id: {record_id}",
            )
            verified_record_ids.add(record_id)
            require_verified_native_evidence(
                record, f"x86 verified slice {record_id}", registered_commands
            )
            values = record.get("capabilities")
            require(
                isinstance(values, list) and values,
                f"x86 verified slice {record_id} lacks capabilities",
            )
            require(
                all(isinstance(capability, str) and capability for capability in values),
                f"x86 verified slice {record_id} has an invalid capability",
            )
            require(
                len(values) == len(set(values)),
                f"x86 verified slice {record_id} duplicates a capability",
            )
            outside_family = sorted(set(values) - family_capability_set)
            require(
                not outside_family,
                "x86 verified slice "
                f"{record_id} selects a capability that escapes its owning family: "
                f"{', '.join(outside_family)}",
            )
            duplicate_selection = sorted(set(values) & selected_capabilities)
            require(
                not duplicate_selection,
                "x86 capability is selected by more than one verified slice: "
                f"{', '.join(duplicate_selection)}",
            )
            selected_capabilities.update(values)
        for record in family.get("verified_artifact", []) or []:
            require(isinstance(record, Mapping), f"x86 family {identifier} has invalid verified artifact")
            record_id = record.get("id")
            require(isinstance(record_id, str) and record_id, f"x86 family {identifier} verified artifact id is invalid")
            require(
                record_id not in verified_record_ids,
                f"duplicate verified record id: {record_id}",
            )
            verified_record_ids.add(record_id)
            require(
                "capabilities" not in record,
                f"x86 verified artifact {record_id} must not carry capabilities",
            )
            require_verified_native_evidence(
                record,
                f"x86 verified artifact {record_id}",
                registered_commands,
                unique_commands=True,
            )
            selected_artifacts.append({"family": identifier, "id": record_id})
        family_rows.append(
            {
                "id": identifier,
                "aarch64_gates": family.get("aarch64_gates"),
                "contract_state": family_state(family),
                "capability_count": len(capability_ids),
                "verified_slice_count": len(family.get("verified_slice", []) or []),
                "verified_artifact_count": len(family.get("verified_artifact", []) or []),
            }
        )
    require(set(owners) == set(baseline_capabilities), "x86 ledger no longer maps every AArch64 capability exactly once")
    require(
        len(owners) == settled_capability_ledger(frozen_baseline)[1],
        "x86 ledger no longer maps the frozen AArch64 capability count exactly once",
    )

    capability_rows: list[dict[str, str]] = []
    for identifier, capability in sorted(baseline_capabilities.items()):
        family = owners[identifier]
        if family.get("status") == "foundation-verified":
            state = STATE_IMPLEMENTED
        elif identifier in selected_capabilities:
            state = STATE_SELECTED
        else:
            state = STATE_MISSING
        classification = capability.get("classification")
        require(isinstance(classification, str) and classification, f"AArch64 capability {identifier} classification is invalid")
        capability_rows.append(
            {
                "id": identifier,
                "aarch64_classification": classification,
                "x86_family": str(family["id"]),
                "contract_state": state,
            }
        )

    public_headers = sorted_unique_lines(X86_PUBLIC_HEADERS_PATH)
    baseline_headers = aarch64_public_headers(AARCH64_HEADERS_PATH)
    manifest_headers = abi_manifest.get("headers")
    require(isinstance(manifest_headers, Mapping), "AArch64 ABI manifest headers section is invalid")
    require(manifest_headers.get("public_records") == len(baseline_headers), "AArch64 ABI manifest/header TSV public count differs")
    require(public_headers == baseline_headers, "x86 public-header inventory no longer equals the pinned AArch64 public-header oracle")
    try:
        scope_cut_headers = load_scope_cut_record().headers
    except HeaderCallableDispositionError as error:
        raise InventoryError(f"scope-cut record is invalid: {error}") from error
    require(
        scope_cut_headers <= set(baseline_headers),
        "a recorded scope-cut header is not in the pinned AArch64 public-header oracle",
    )
    project_headers = set(public_header_paths(ROOT / "include"))
    require(
        project_headers & set(baseline_headers) == set(baseline_headers) - scope_cut_headers,
        "project public-header tree differs from the pinned AArch64 public-header oracle minus the recorded scope cuts",
    )

    static_exports = sorted_unique_lines(X86_STATIC_EXPORTS_PATH, comments=True)
    candidate_symbols = baseline.get("dynamic_exports", {}).get("candidate_symbols")
    require(isinstance(candidate_symbols, list), "AArch64 dynamic export candidate set is missing")
    candidate_symbol_set = set(candidate_symbols)
    require(len(candidate_symbol_set) == len(candidate_symbols), "AArch64 dynamic export candidate set has duplicates")

    excluded = x86.get("excluded_surface")
    require(isinstance(excluded, list), "x86 ledger excluded surface is invalid")
    unsupported = []
    for entry in excluded:
        require(isinstance(entry, Mapping), "x86 excluded-surface entry is invalid")
        identifier = entry.get("id")
        reason = entry.get("reason")
        require(isinstance(identifier, str) and isinstance(reason, str), "x86 excluded-surface entry is incomplete")
        unsupported.append({"id": identifier, "reason": reason})

    state_counts = Counter(row["contract_state"] for row in capability_rows)
    family_state_counts = Counter(row["contract_state"] for row in family_rows)
    return {
        "schema": SCHEMA,
        "purpose": "Derived AArch64-to-x86 runtime contract inventory; evidence accounting only, never a promotion decision.",
        "source_digests": {
            "aarch64_abi_manifest": sha256(AARCH64_ABI_MANIFEST_PATH),
            "aarch64_headers": sha256(AARCH64_HEADERS_PATH),
            "aarch64_capability_ledger": sha256(BASELINE_CAPABILITIES_PATH),
            "x86_public_headers": sha256(X86_PUBLIC_HEADERS_PATH),
            "x86_static_c_exports": sha256(X86_STATIC_EXPORTS_PATH),
        },
        "baseline": {
            "platform": x86["baseline_platform"],
            "capability_count": len(capability_rows),
            "aarch64_dynamic_export_count": len(candidate_symbols),
            "aarch64_public_header_count": len(baseline_headers),
        },
        "frozen_baseline": frozen_baseline,
        "x86_boundary": {
            "promotion_ready": False,
            "public_support": public_support,
            "promotion_family_count": len(family_rows),
            "selected_static_export_count": len(static_exports),
            "selected_static_exports_in_aarch64_dynamic_candidate_set": len(set(static_exports) & candidate_symbol_set),
        },
        "family_state_counts": dict(sorted(family_state_counts.items())),
        "capability_state_counts": dict(sorted(state_counts.items())),
        "families": family_rows,
        "capabilities": capability_rows,
        "selected_private_artifacts": sorted(selected_artifacts, key=lambda row: (row["family"], row["id"])),
        "unsupported_contracts": unsupported,
    }


def validate_inventory() -> dict[str, Any]:
    actual = build_inventory()
    try:
        expected = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise InventoryError(f"cannot read checked inventory: {error}") from error
    require(expected == actual, "derived inventory drifted; regenerate it after reviewing the underlying AArch64/x86 contract change")
    require(actual["x86_boundary"]["promotion_ready"] is False, "inventory must retain promotion_ready=false")
    require(isinstance(actual["x86_boundary"]["public_support"], bool),
            "inventory public declaration must be a boolean")
    return actual


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    report = validate_inventory()
    print(
        "x86 AArch64 parity inventory: PASS "
        f"({report['baseline']['capability_count']} capabilities; "
        f"implemented={report['capability_state_counts'].get(STATE_IMPLEMENTED, 0)}; "
        f"selected={report['capability_state_counts'].get(STATE_SELECTED, 0)}; "
        f"missing={report['capability_state_counts'].get(STATE_MISSING, 0)}; "
        f"promotion_ready=False; public_support={report['x86_boundary']['public_support']})"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except InventoryError as error:
        raise SystemExit(f"x86 AArch64 parity inventory: ERROR: {error}") from error
