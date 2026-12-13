#!/usr/bin/env python3
"""Assess finite native x86 header closure without consuming C-ABI closure.

``libc.headers-layouts`` owns installed-header correctness and exact callable
ownership routing.  ``libc.c-abi-compat`` separately owns final provider
selection, archive extraction, and runtime compatibility.  This control keeps
both boundaries visible in one digest-bound report, but its pure header
completion assessment deliberately cannot treat a downstream provider/archive
gap as a header blocker.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import shlex
import subprocess
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
MODULE_DIR = Path(__file__).resolve().parent
for _path in (ROOT, MODULE_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))
from scripts import native_build_tools
FOUNDATION_PATH = ROOT / "compat" / "x86_64" / "headers-layouts-foundation.toml"
DIRECT_MANIFEST_PATH = ROOT / "compat" / "x86_64" / "headers-layouts.toml"
PARITY_PATH = ROOT / "compat" / "x86_64" / "parity.toml"
REPORT_PATH = ROOT / "compat" / "x86_64" / "generated" / "headers_layouts_aggregate" / "report.json"
HEADER_CALLABLE_INVENTORY_PATH = ROOT / "compat" / "x86_64" / "header_callable_inventory.json"
STATIC_C_ABI_EXPORTS_PATH = ROOT / "compat" / "x86_64" / "static_c_abi_exports.txt"
DISPATCHER_PATH = ROOT / "scripts" / "dev-x86_64.sh"
HEADER_ABI_CASES_PATH = ROOT / "compat" / "x86_64" / "header_abi_cases.txt"
ACCOUNTED_INCOMPLETE_LINKAGE_AUDIT_RUNNER = "compat/x86_64/run_header_callable_linkage_audit.sh"
ACCOUNTED_INCOMPLETE_LINKAGE_AUDIT_REPORT = (
    ROOT / "compat" / "reports" / "x86_64" / "header-callable-linkage-audit" / "latest.json"
)

CONTROL_ID = "x86-headers-layouts-accounting-control"
TARGET = "x86_64-unknown-linux-musl"
PLATFORM = "Linux/x86-64 little-endian"
ORACLE = "Pinned musl 1.2.6"
REPORT_SCHEMA = "crabc.x86_64-headers-layouts-aggregate-report/v3"
PRODUCT_PAIR_SCHEMA = "crabc.x86_64-header-product-pair/v1"
FOUNDATION_SCHEMA = "crabc.x86_64-headers-layouts-foundation/v19"
DIRECT_SCHEMA = "crabc.x86_64-headers-layouts/v1"
FAMILY = "libc.headers-layouts"
DISPATCHER = "./scripts/dev-x86_64.sh"
HEADER_COMPLETION_ALGORITHM = "header-foundation-v1"
HEADER_COMPLETION_DIMENSIONS = (
    "installed-surface",
    "declaration-identity",
    "declaration-source-forms",
    "callable-visibility",
    "prototype-or-named-declarations",
    "record-byte-layouts",
    "callable-ownership-routing",
)
HEADER_COMPLETION_NONREQUIREMENTS = (
    "archive-extraction",
    "final-provider-archive-closure",
    "promotion-public-support",
    "runtime-semantics",
    "selected-provider-linkage-audit",
    "static-export-complement",
    "unprovided-callable-count",
)

EVIDENCE_TABLES = (
    "closure_diagnostic",
    "feature_visibility_matrix",
    "callable_feature_visibility_matrix",
    "prototype_layout_matrix",
    "record_layout_matrix",
    "callable_disposition",
    "selected_callable_provider_linkage_audit",
    "selected_header_install_projection",
    "uapi_wrapper_matrix",
    "ioctl_header_profile_matrix",
    "sys_io_header_profile_matrix",
    "epoll_header_profile_matrix",
    "event_descriptors_header_profile_matrix",
    "dirent_header_profile_matrix",
    "stdlib_header_profile_matrix",
    "timeval_transitive_header_profile_matrix",
    "sys_time_direct_header_profile_matrix",
    "access_header_profile_matrix",
    "xattr_header_profile_matrix",
)
SUPPORTING_COMMANDS = (
    "./scripts/dev-x86_64.sh musl-oracle",
    "./scripts/dev-x86_64.sh linux-5-10-uapi",
    "./scripts/dev-x86_64.sh installed-header-tree-closure",
    "./scripts/dev-x86_64.sh header-callable-linkage-audit",
    "./scripts/dev-x86_64.sh project-header-extension-policy",
)
GENERIC_REPORTS = (
    (
        "declaration-macro-visibility",
        "feature_visibility_matrix",
        "crabc.x86_64-header-declaration-macro-feature-visibility-matrix-report/v2",
        "generated_report",
    ),
    (
        "callable-visibility",
        "callable_feature_visibility_matrix",
        "crabc.x86_64-header-callable-feature-visibility-matrix-report/v2",
        "generated_report",
    ),
    (
        "prototype-layout",
        "prototype_layout_matrix",
        "crabc.x86_64-header-abi-matrix-report/v2",
        "generated_report",
    ),
    (
        "record-byte-layout",
        "record_layout_matrix",
        "crabc.x86_64-header-record-layout-matrix-report/v1",
        "generated_report",
    ),
    (
        "callable-disposition",
        "callable_disposition",
        "crabc.x86_64-header-callable-disposition-report/v2",
        "report",
    ),
)
TRACKED_INPUTS = (
    "compat/x86_64/headers-layouts-foundation.toml",
    "compat/x86_64/headers-layouts.toml",
    "compat/x86_64/public_headers.txt",
    "compat/x86_64/static_c_abi_exports.txt",
    "compat/x86_64/header_callable_inventory.json",
    "compat/x86_64/header_callable_disposition.toml",
    "compat/x86_64/header_callable_disposition.py",
    "compat/x86_64/header_callable_extension_contract.toml",
    "compat/x86_64/header_callable_extension_contract.py",
    "compat/x86_64/header_callable_linkage_audit.py",
    "compat/x86_64/native_callable_declarations.py",
    "compat/x86_64/native_callable_declarations.toml",
    "compat/x86_64/header_callable_visibility_matrix.toml",
    "compat/x86_64/header_abi_matrix.toml",
    "compat/x86_64/header_abi_matrix.py",
    "compat/x86_64/header_record_layout_matrix.toml",
    "compat/x86_64/header_record_layout_matrix.py",
    "compat/x86_64/header_declaration_macro_visibility_matrix.toml",
    "compat/x86_64/header_declaration_macro_visibility_matrix.py",
    "compat/x86_64/generated/header_declaration_macro_visibility_matrix/report.json",
    "compat/x86_64/generated/header_callable_visibility_matrix/report.json",
    "compat/x86_64/generated/header_abi_matrix/report.json",
    "compat/x86_64/generated/header_record_layout_matrix/report.json",
    "compat/x86_64/header_callable_disposition.json",
)
EXECUTION_SOURCE_INPUTS = (
    "compat/x86_64/headers_layouts_aggregate.py",
    "compat/x86_64/run_headers_layouts_aggregate.sh",
)


class AggregateError(ValueError):
    """The finite header accounting boundary is stale, incomplete, or unsafe."""


@dataclass(frozen=True)
class HeaderCompletionAssessmentContract:
    """The versioned inputs and exclusions for header-family completion."""

    algorithm: str
    installed_surface_completion_keys: tuple[str, ...]
    required_dimensions: tuple[str, ...]
    deferred_linkage_owner_family: str
    deferred_linkage_owner_obligation: str
    explicit_nonrequirements: tuple[str, ...]


@dataclass(frozen=True)
class DeferredOwnerRouting:
    """One named residual callable group routed to its C-ABI closure owner."""

    identifier: str
    linkage_owner_family: str
    linkage_owner_obligation: str
    members: tuple[str, ...]


@dataclass(frozen=True)
class HeaderFoundationCompletionFacts:
    """Only header correctness and routing facts admitted to the pure predicate."""

    installed_surface_requirements: tuple[tuple[str, bool], ...]
    declaration_identity_mismatch_rows: int
    declaration_source_form_differences: int
    callable_visibility_mismatch_rows: int
    prototype_or_named_declaration_mismatch_rows: int
    record_byte_layout_mismatch_rows: int
    candidate_external_callable_names: tuple[str, ...]
    current_provider_callable_names: tuple[str, ...]
    expected_deferred_callable_names: tuple[str, ...]
    deferred_owner_groups: tuple[DeferredOwnerRouting, ...]
    missing_reference_declaration_name_count: int
    missing_reference_declaration_record_count: int
    undispositioned_candidate_callable_count: int
    undispositioned_missing_reference_name_count: int
    scope_cut_callable_count: int
    reviewed_cpp_linkage_differences: tuple[Mapping[str, Any], ...] = ()


def recorded_scope_cut_comparison_counts(baseline: object, profile_count: int) -> dict[str, int]:
    from header_callable_disposition import HeaderCallableDispositionError, load_scope_cut_record

    require(
        isinstance(baseline, Mapping)
        and all(isinstance(count, int) and not isinstance(count, bool) for count in baseline.values()),
        "header foundation comparison counts are invalid",
    )
    try:
        return load_scope_cut_record().comparison_counts(baseline, profile_count)
    except HeaderCallableDispositionError as error:
        raise AggregateError(f"scope-cut record is invalid: {error}") from error


def recorded_scope_cut_callables(*, external_only: bool = False) -> frozenset[str]:
    from header_callable_disposition import HeaderCallableDispositionError, load_scope_cut_record

    try:
        record = load_scope_cut_record()
        return record.external_callables if external_only else record.callables
    except HeaderCallableDispositionError as error:
        raise AggregateError(f"scope-cut record is invalid: {error}") from error


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AggregateError(message)


def load_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            document = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise AggregateError(f"cannot load {display_path(path)}: {error}") from error
    require(isinstance(document, dict), f"{display_path(path)} must contain a TOML table")
    return document


def load_json(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise AggregateError(f"cannot load {display_path(path)}: {error}") from error
    require(isinstance(document, dict), f"{display_path(path)} must contain a JSON object")
    return document


def display_path(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(65536), b""):
                digest.update(block)
    except OSError as error:
        raise AggregateError(f"cannot hash {display_path(path)}: {error}") from error
    return digest.hexdigest()


def repository_file(value: object, location: str) -> Path:
    require(isinstance(value, str) and value, f"{location} must be a nonempty repository path")
    relative = Path(value)
    require(
        not relative.is_absolute() and ".." not in relative.parts and "\\" not in value,
        f"{location} escapes the repository",
    )
    path = ROOT / relative
    require(path.is_file() and not path.is_symlink(), f"{location} is not a regular repository file: {value}")
    return path


def repository_output(value: object, location: str) -> Path:
    require(isinstance(value, str) and value, f"{location} must be a nonempty repository path")
    relative = Path(value)
    require(
        not relative.is_absolute() and ".." not in relative.parts and "\\" not in value,
        f"{location} escapes the repository",
    )
    parent = ROOT / relative.parent
    require(parent.is_dir() and not parent.is_symlink(), f"{location} has an unsafe parent: {relative.parent}")
    return ROOT / relative


def string_list(value: object, location: str, *, allow_empty: bool = False) -> list[str]:
    require(isinstance(value, list), f"{location} must be an array")
    result: list[str] = []
    for index, item in enumerate(value):
        require(isinstance(item, str) and item, f"{location}[{index}] must be a nonempty string")
        result.append(item)
    require(allow_empty or bool(result), f"{location} must not be empty")
    require(len(result) == len(set(result)), f"{location} contains duplicates")
    return result


def mapping_list(value: object, location: str) -> list[Mapping[str, Any]]:
    require(isinstance(value, list) and value, f"{location} must be a nonempty table array")
    result: list[Mapping[str, Any]] = []
    for index, item in enumerate(value):
        require(isinstance(item, Mapping), f"{location}[{index}] must be a table")
        result.append(item)
    return result


def command_tokens(value: object, location: str) -> tuple[str, ...]:
    require(isinstance(value, str) and value, f"{location} must be a nonempty command")
    try:
        tokens = shlex.split(value)
    except ValueError as error:
        raise AggregateError(f"{location} is not parseable: {error}") from error
    if len(tokens) == 3 and tokens[0] == DISPATCHER and tokens[1] == "header-abi":
        dispatcher = DISPATCHER_PATH.read_text(encoding="utf-8")
        require("    header-abi)" in dispatcher, f"{location} header-abi is absent from the dispatcher")
        cases: dict[str, str] = {}
        for line in HEADER_ABI_CASES_PATH.read_text(encoding="utf-8").splitlines():
            require(line.count("\t") == 1, f"header-abi case row is malformed: {line!r}")
            case, script = line.split("\t")
            require(bool(case) and bool(script), f"header-abi case row is empty: {line!r}")
            require(case not in cases, f"duplicate header-abi case: {case}")
            cases[case] = script
        require(tokens[2] in cases, f"{location} names unknown header-abi case {tokens[2]}")
        require(
            (ROOT / "compat" / "x86_64" / cases[tokens[2]]).is_file(),
            f"{location} maps to missing runner {cases[tokens[2]]}",
        )
        return tuple(tokens)
    require(len(tokens) == 2 and tokens[0] == DISPATCHER, f"{location} must be one direct x86 dispatcher command")
    require(
        tokens[1]
        not in {
            "campaign-status",
            "campaign-family",
            "campaign-static",
            "campaign-dynamic",
            "campaign-qualification",
            "campaign-promotion-check",
            "campaign-all",
            "headers-layouts-aggregate",
        },
        f"{location} must not recurse through an aggregate or campaign command",
    )
    return tokens[0], tokens[1]


def record_file(path: Path) -> dict[str, str]:
    require(path.is_file() and not path.is_symlink(), f"aggregate input is unsafe: {display_path(path)}")
    return {"path": display_path(path)}


def records_for_table(foundation: Mapping[str, Any], table: str) -> list[Mapping[str, Any]]:
    value = foundation.get(table)
    if isinstance(value, Mapping):
        return [value]
    return mapping_list(value, f"header foundation {table}")


def identifier_rows(value: object, location: str) -> list[str]:
    rows = mapping_list(value, location)
    identifiers: list[str] = []
    for index, row in enumerate(rows):
        identifier = row.get("id")
        require(isinstance(identifier, str) and identifier, f"{location}[{index}].id is invalid")
        identifiers.append(identifier)
    require(len(identifiers) == len(set(identifiers)), f"{location} has duplicate ids")
    return identifiers


def header_completion_assessment_contract(
    foundation: Mapping[str, Any],
) -> HeaderCompletionAssessmentContract:
    """Load the closed, versioned set of inputs for header completion.

    Provider audits and runtime results remain separately reportable so that
    installed-header correctness can be assessed when those other forms of
    evidence are unavailable.
    """

    raw = foundation.get("header_completion_assessment")
    require(isinstance(raw, Mapping), "header completion assessment contract is missing")
    expected_keys = {
        "algorithm",
        "installed_surface_completion_keys",
        "required_dimensions",
        "deferred_linkage_owner_family",
        "deferred_linkage_owner_obligation",
        "explicit_nonrequirements",
        "description",
    }
    require(
        set(raw) == expected_keys,
        "header completion assessment contract keys drifted",
    )
    installed_surface_completion_keys = tuple(
        string_list(
            raw.get("installed_surface_completion_keys"),
            "header completion assessment installed_surface_completion_keys",
        )
    )
    require(
        installed_surface_completion_keys == tuple(sorted(installed_surface_completion_keys)),
        "header completion assessment installed surface keys must be sorted",
    )
    required_dimensions = tuple(
        string_list(
            raw.get("required_dimensions"),
            "header completion assessment required_dimensions",
        )
    )
    require(
        required_dimensions == HEADER_COMPLETION_DIMENSIONS,
        "header completion assessment dimensions drifted",
    )
    explicit_nonrequirements = tuple(
        string_list(
            raw.get("explicit_nonrequirements"),
            "header completion assessment explicit_nonrequirements",
        )
    )
    require(
        explicit_nonrequirements == HEADER_COMPLETION_NONREQUIREMENTS,
        "header completion assessment nonrequirements drifted",
    )
    deferred_linkage_owner_family = raw.get("deferred_linkage_owner_family")
    deferred_linkage_owner_obligation = raw.get("deferred_linkage_owner_obligation")
    require(
        deferred_linkage_owner_family == "libc.c-abi-compat",
        "header completion assessment deferred linkage owner drifted",
    )
    require(
        deferred_linkage_owner_obligation
        == "final-callable-provider-archive-closure",
        "header completion assessment deferred linkage obligation drifted",
    )
    require(
        raw.get("algorithm") == HEADER_COMPLETION_ALGORITHM,
        "header completion assessment algorithm drifted",
    )
    require(
        isinstance(raw.get("description"), str)
        and "does not require" in raw["description"]
        and "deferred provider/archive complement" in raw["description"],
        "header completion assessment description drifted",
    )
    return HeaderCompletionAssessmentContract(
        algorithm=HEADER_COMPLETION_ALGORITHM,
        installed_surface_completion_keys=installed_surface_completion_keys,
        required_dimensions=required_dimensions,
        deferred_linkage_owner_family=str(deferred_linkage_owner_family),
        deferred_linkage_owner_obligation=str(deferred_linkage_owner_obligation),
        explicit_nonrequirements=explicit_nonrequirements,
    )


def header_family(parity: Mapping[str, Any]) -> Mapping[str, Any]:
    families = mapping_list(parity.get("family"), "parity family")
    matches = [row for row in families if row.get("id") == FAMILY]
    require(len(matches) == 1, "parity ledger must name libc.headers-layouts exactly once")
    family = matches[0]
    require(family.get("status") == "foundation-verified", "aggregate control requires the verified header foundation")
    return family


def direct_probes(manifest: Mapping[str, Any]) -> list[dict[str, str]]:
    require(manifest.get("schema") == DIRECT_SCHEMA, "direct header manifest schema drifted")
    require(manifest.get("family") == FAMILY, "direct header manifest family drifted")
    require(manifest.get("target") == TARGET, "direct header manifest target drifted")
    require(manifest.get("platform") == PLATFORM, "direct header manifest platform drifted")
    require(manifest.get("oracle") == ORACLE, "direct header manifest oracle drifted")
    require(manifest.get("status") == "planned", "direct header manifest must remain planned")
    probes = mapping_list(manifest.get("probe"), "direct header manifest probe")
    result: list[dict[str, str]] = []
    identifiers: set[str] = set()
    commands: set[str] = set()
    for index, probe in enumerate(probes):
        expected = {"id", "command", "state", "kind", "sources", "headers"}
        require(set(probe) == expected, f"direct header manifest probe[{index}] keys drifted")
        identifier = probe.get("id")
        require(isinstance(identifier, str) and identifier and identifier not in identifiers, f"direct header manifest probe[{index}].id is invalid")
        identifiers.add(identifier)
        command = probe.get("command")
        command_tokens(command, f"direct header manifest probe[{index}].command")
        require(isinstance(command, str) and command not in commands, f"direct header manifest probe[{index}].command is duplicated")
        commands.add(command)
        sources = string_list(probe.get("sources"), f"direct header manifest probe[{index}].sources")
        runners = [source for source in sources if source.endswith(".sh")]
        require(len(runners) == 1, f"direct header manifest probe[{index}] must name one shell runner")
        runner = repository_file(runners[0], f"direct header manifest probe[{index}].runner")
        for source in sources:
            repository_file(source, f"direct header manifest probe[{index}].source")
        headers = string_list(probe.get("headers"), f"direct header manifest probe[{index}].headers")
        for header in headers:
            repository_file(header, f"direct header manifest probe[{index}].header")
        result.append({"id": identifier, "command": command, "runner": display_path(runner)})
    return result


def aggregate_control(foundation: Mapping[str, Any], direct: Mapping[str, Any], parity: Mapping[str, Any]) -> dict[str, Any]:
    require(foundation.get("schema") == FOUNDATION_SCHEMA, "header foundation schema drifted")
    require(foundation.get("family") == FAMILY, "header foundation family drifted")
    require(foundation.get("target") == TARGET, "header foundation target drifted")
    require(foundation.get("platform") == PLATFORM, "header foundation platform drifted")
    require(foundation.get("oracle") == ORACLE, "header foundation oracle drifted")
    require(foundation.get("status") == "foundation-verified", "header foundation must be verified")
    policy = foundation.get("policy")
    require(isinstance(policy, Mapping), "header foundation policy is invalid")
    require(policy.get("public_support") is False, "header foundation must not claim public support")
    assessment_contract = header_completion_assessment_contract(foundation)

    raw_control = foundation.get("aggregate_control")
    require(isinstance(raw_control, Mapping), "header foundation aggregate control is missing")
    expected_keys = {
        "id",
        "state",
        "owner",
        "command",
        "generated_report",
        "required_result",
        "direct_manifest",
        "direct_probe_count",
        "profile_obligation_count",
        "accounting_keys",
        "completion_algorithm",
        "language_profiles",
        "header_classes",
        "abi_facets",
        "linkage_owners",
        "evidence_tables",
        "supporting_commands",
        "source_owners",
        "family_promotion",
        "public_support",
        "description",
        "runner",
    }
    require(set(raw_control) == expected_keys, "header foundation aggregate control keys drifted")
    control = dict(raw_control)
    require(control["id"] == CONTROL_ID, "aggregate control id drifted")
    require(control["state"] == "partial-verified", "aggregate control state must remain partial-verified")
    require(control["owner"] == FAMILY, "aggregate control owner drifted")
    require(control["command"] == f"{DISPATCHER} headers-layouts-aggregate", "aggregate control command drifted")
    require(
        control["required_result"] == "checked-header-foundation-assessment-report",
        "aggregate control result contract drifted",
    )
    require(
        control["completion_algorithm"] == assessment_contract.algorithm,
        "aggregate control completion algorithm drifted",
    )
    require(control["family_promotion"] is False, "aggregate control cannot claim family promotion")
    require(control["public_support"] is False, "aggregate control cannot claim public support")
    require(
        isinstance(control["description"], str)
        and "header-completion assessment" in control["description"]
        and "downstream provider/archive obligations" in control["description"],
        "aggregate control description drifted",
    )
    require(control["direct_manifest"] == display_path(DIRECT_MANIFEST_PATH), "aggregate control direct manifest drifted")
    repository_output(control["generated_report"], "aggregate control generated_report")
    require(int(control["direct_probe_count"]) == len(direct_probes(direct)), "aggregate control direct probe count drifted")

    completion = foundation.get("completion")
    require(isinstance(completion, Mapping), "header foundation completion is invalid")
    accounting_keys = string_list(control["accounting_keys"], "aggregate control accounting_keys")
    require(accounting_keys == sorted(accounting_keys), "aggregate control accounting_keys must be sorted")
    require(accounting_keys == sorted(completion), "aggregate control accounting coverage drifted")
    require(
        set(assessment_contract.installed_surface_completion_keys) <= set(accounting_keys),
        "header completion installed surface inputs are absent from accounting coverage",
    )

    language_profiles = identifier_rows(foundation.get("language_profile"), "header foundation language_profile")
    require(string_list(control["language_profiles"], "aggregate control language_profiles") == language_profiles, "aggregate control language profile coverage drifted")
    header_classes = identifier_rows(foundation.get("header_class"), "header foundation header_class")
    require(string_list(control["header_classes"], "aggregate control header_classes") == header_classes, "aggregate control header class coverage drifted")
    abi_facets = identifier_rows(foundation.get("abi_facet"), "header foundation abi_facet")
    require(string_list(control["abi_facets"], "aggregate control abi_facets") == abi_facets, "aggregate control ABI facet coverage drifted")
    linkage_owners = identifier_rows(foundation.get("linkage_owner"), "header foundation linkage_owner")
    require(string_list(control["linkage_owners"], "aggregate control linkage_owners") == linkage_owners, "aggregate control linkage-owner coverage drifted")

    profile_obligations = mapping_list(foundation.get("profile_obligation"), "header foundation profile_obligation")
    require(int(control["profile_obligation_count"]) == len(profile_obligations), "aggregate control profile obligation count drifted")
    expected_profiles = set(language_profiles)
    expected_classes = set(header_classes)
    actual_pairs: set[tuple[str, str]] = set()
    for index, obligation in enumerate(profile_obligations):
        header_class = obligation.get("header_class")
        profile = obligation.get("profile")
        require(header_class in expected_classes, f"profile obligation {index} header class drifted")
        require(profile in expected_profiles, f"profile obligation {index} profile drifted")
        pair = (str(header_class), str(profile))
        require(pair not in actual_pairs, f"profile obligation {header_class}:{profile} is duplicated")
        actual_pairs.add(pair)
    require(actual_pairs == {(header_class, profile) for header_class in expected_classes for profile in expected_profiles}, "aggregate control profile obligation coverage drifted")

    evidence_tables = string_list(control["evidence_tables"], "aggregate control evidence_tables")
    require(tuple(evidence_tables) == EVIDENCE_TABLES, "aggregate control evidence table coverage drifted")
    evidence_commands: list[str] = []
    for table in evidence_tables:
        for record in records_for_table(foundation, table):
            command = record.get("command")
            command_tokens(command, f"header foundation {table}.command")
            assert isinstance(command, str)
            evidence_commands.append(command)
    require(len(evidence_commands) == len(set(evidence_commands)), "aggregate control evidence commands overlap")

    supporting_commands = string_list(control["supporting_commands"], "aggregate control supporting_commands")
    require(tuple(supporting_commands) == SUPPORTING_COMMANDS, "aggregate control supporting command coverage drifted")
    for index, command in enumerate(supporting_commands):
        command_tokens(command, f"aggregate control supporting_commands[{index}]")
    expected_runner_commands = evidence_commands + supporting_commands
    runners = mapping_list(control["runner"], "aggregate control runner")
    actual_runner_commands: list[str] = []
    runner_scripts: list[str] = []
    for index, runner in enumerate(runners):
        command = runner.get("command")
        expected_keys = (
            {"command", "script", "outcome"}
            if command == "./scripts/dev-x86_64.sh header-callable-linkage-audit"
            else {"command", "script"}
        )
        require(set(runner) == expected_keys, f"aggregate control runner[{index}] keys drifted")
        command_tokens(command, f"aggregate control runner[{index}].command")
        assert isinstance(command, str)
        actual_runner_commands.append(command)
        script = repository_file(runner.get("script"), f"aggregate control runner[{index}].script")
        require(script.suffix == ".sh", f"aggregate control runner[{index}].script must be a shell runner")
        script_text = display_path(script)
        if command == "./scripts/dev-x86_64.sh header-callable-linkage-audit":
            require(script_text == ACCOUNTED_INCOMPLETE_LINKAGE_AUDIT_RUNNER, "aggregate control accounted-incomplete runner drifted")
            require(runner.get("outcome") == "accounted-incomplete", "aggregate control accounted-incomplete outcome drifted")
        runner_scripts.append(script_text)
    require(actual_runner_commands == expected_runner_commands, "aggregate control runner command coverage drifted")
    require(len(runner_scripts) == len(set(runner_scripts)), "aggregate control runner scripts overlap")

    source_owners = string_list(control["source_owners"], "aggregate control source_owners")
    family = header_family(parity)
    family_owners = string_list(family.get("source_owners"), "parity header family source_owners")
    for owner in source_owners:
        require(owner in family_owners, f"aggregate control source owner is absent from parity ledger: {owner}")
    return control


def generic_reports(foundation: Mapping[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for identifier, table, schema, path_key in GENERIC_REPORTS:
        value = foundation.get(table)
        require(isinstance(value, Mapping), f"header foundation {table} is invalid")
        path = repository_file(value.get(path_key), f"header foundation {table}.{path_key}")
        report = load_json(path)
        require(report.get("schema") == schema, f"generic report {identifier} schema drifted")
        require(report.get("target") == TARGET, f"generic report {identifier} target drifted")
        require(report.get("platform") == PLATFORM, f"generic report {identifier} platform drifted")
        require(report.get("oracle") == ORACLE, f"generic report {identifier} oracle drifted")
        summary = report.get("summary")
        require(isinstance(summary, Mapping), f"generic report {identifier} summary is invalid")
        if identifier == "callable-disposition":
            require(
                summary.get("candidate_external_callable_count") == 1526 - len(recorded_scope_cut_callables(external_only=True)),
                "generic report callable-disposition candidate count drifted",
            )
            require(
                summary.get("reviewed_native_callable_extension_provider_route_count") == 1,
                "generic report callable-disposition reviewed extension route drifted",
            )
        else:
            require(summary.get("profile_count") == 7, f"generic report {identifier} profile count drifted")
            require(summary.get("row_count") == 1330, f"generic report {identifier} row count drifted")
        # Each generic matrix deliberately has broader scope than one header
        # dimension (for example, it can mention archive or runtime work).
        # Header completion therefore consumes the checked dimension-specific
        # facts below rather than this report-level convenience flag.
        if "record_count" in value:
            require(summary.get("row_count") == value.get("record_count"), f"generic report {identifier} record count drifted")
        if "comparison_counts" in value:
            require(
                summary.get("comparison_counts")
                == recorded_scope_cut_comparison_counts(value.get("comparison_counts"), 7),
                f"generic report {identifier} comparison counts drifted",
            )
        result.append(
            {
                "id": identifier,
                "path": display_path(path),
                "schema": schema,
                "summary": dict(summary),
                "table": table,
            }
        )
        if identifier in {"declaration-macro-visibility", "prototype-layout"}:
            import header_abi_matrix
            import header_declaration_macro_visibility_matrix

            reader = (header_abi_matrix if identifier == "prototype-layout"
                      else header_declaration_macro_visibility_matrix)
            try:
                reader.validate_checked_report(report, reader.load_contract())
            except ValueError as error:
                raise AggregateError(f"generic report {identifier} rejected: {error}") from error
            rows = report.get("rows")
            require(isinstance(rows, list), f"generic report {identifier} rows are invalid")
            result[-1]["difference_rows"] = [
                {"index": index, "row": copy.deepcopy(row)}
                for index, row in enumerate(rows)
                if isinstance(row, Mapping) and (
                    row.get("separately_accounted_source_form_difference_count", 0) != 0
                    if identifier == "declaration-macro-visibility"
                    else row.get("comparison") == "mismatch"
                )
            ]
    return result


def reviewed_cpp_linkage_differences(reports: Sequence[Mapping[str, Any]]) -> tuple[Mapping[str, Any], ...]:
    """Join the exact reviewed source forms while retaining every raw difference.

    These joins identify compiler declaration spellings only. The absence of a
    matching oracle provider and the candidate's physical linker bindings must
    be proved by the ordinary declaration ABI reader using its owned products.
    """
    from native_callable_declarations import REVIEWED_CPP_LINKAGE_DIFFERENCE, _reviewed_matrix_difference

    by_id = {report["id"]: report for report in reports}
    declaration = by_id["declaration-macro-visibility"]
    prototype = by_id["prototype-layout"]
    source_rows = declaration.get("difference_rows")
    prototype_rows = prototype.get("difference_rows")
    require(isinstance(source_rows, list) and isinstance(prototype_rows, list),
            "header difference rows are missing")
    source_count = sum(nonnegative_count(record["row"].get("separately_accounted_source_form_difference_count"),
                                        "source-form row difference count") for record in source_rows)
    require(source_count == declaration["summary"]["source_form_difference_count"],
            "source-form row count differs from its retained summary")
    require(len(prototype_rows) == prototype["summary"]["mismatch_row_count"],
            "prototype row count differs from its retained summary")
    reviewed = REVIEWED_CPP_LINKAGE_DIFFERENCE
    joins = []
    for profile in reviewed["profiles"]:
        source = [record for record in source_rows if record["row"].get("header") == reviewed["header"]
                  and record["row"].get("profile") == profile]
        prototypes = [record for record in prototype_rows if record["row"].get("header") == reviewed["header"]
                      and record["row"].get("profile") == profile]
        if len(source) != 1 or len(prototypes) != 1:
            continue
        source_row, prototype_row = source[0]["row"], prototypes[0]["row"]
        if not (
            prototype_row.get("difference") == _reviewed_matrix_difference()
            and prototype_row.get("candidate_status") == prototype_row.get("reference_status") == "ok"
            and source_row.get("candidate_status") == source_row.get("reference_status") == "ok"
            and source_row.get("comparison") == "matched"
            and source_row.get("source_form_comparison") == "mismatch"
            and source_row.get("candidate_only") == source_row.get("reference_only") == []
            and source_row.get("matched_identity_count") == 14
            and source_row.get("separately_accounted_source_form_difference_count") == 1
        ):
            continue
        joins.append({
            "header": reviewed["header"], "profile": profile,
            "candidate_signature": reviewed["qual_type"] + "|mangled=" + reviewed["candidate_symbol"],
            "reference_signature": reviewed["qual_type"] + "|mangled=" + reviewed["reference_symbol"],
            "declaration_row": {"report": declaration["path"], **copy.deepcopy(source[0])},
            "prototype_row": {"report": prototype["path"], **copy.deepcopy(prototypes[0])},
        })
    return tuple(joins)


def load_context() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, str]], list[dict[str, Any]]]:
    foundation = load_toml(FOUNDATION_PATH)
    direct = load_toml(DIRECT_MANIFEST_PATH)
    parity = load_toml(PARITY_PATH)
    control = aggregate_control(foundation, direct, parity)
    probes = direct_probes(direct)
    reports = generic_reports(foundation)
    return foundation, direct, parity, control, probes, reports


def runner_contracts() -> list[dict[str, str]]:
    """Return reviewed native runners with their explicit finite outcomes."""
    _foundation, direct, _parity, control, probes, _reports = load_context()
    runners = mapping_list(control["runner"], "aggregate control runner")
    declared = [
        {
            "outcome": str(runner.get("outcome", "pass")),
            "script": str(runner["script"]),
        }
        for runner in runners
    ]
    declared.extend({"outcome": "pass", "script": probe["runner"]} for probe in probes)
    # A direct probe can intentionally be the selected matrix runner already
    # named by the foundation. Execute that reviewed path once while retaining
    # both independent manifest records in the aggregate report.
    result: list[dict[str, str]] = []
    seen: dict[str, str] = {}
    for runner in declared:
        script = runner["script"]
        outcome = runner["outcome"]
        require(outcome in {"pass", "accounted-incomplete"}, "aggregate runner outcome is invalid")
        prior = seen.get(script)
        require(prior is None or prior == outcome, "aggregate runner outcome conflicts with a direct probe")
        if prior is None:
            seen[script] = outcome
            result.append({"outcome": outcome, "script": script})
    for index, runner in enumerate(result):
        path = repository_file(runner["script"], f"aggregate runner[{index}]")
        require(path.suffix == ".sh", f"aggregate runner[{index}] is not a shell script")
    accounted_incomplete = [runner for runner in result if runner["outcome"] == "accounted-incomplete"]
    require(
        accounted_incomplete == [{"outcome": "accounted-incomplete", "script": ACCOUNTED_INCOMPLETE_LINKAGE_AUDIT_RUNNER}],
        "aggregate accounted-incomplete runner coverage drifted",
    )
    # ``direct`` is retained in this function so callers cannot accidentally
    # turn the runner list into a detached static list.
    require(direct.get("family") == FAMILY, "direct header runner source drifted")
    return result


def runner_paths() -> list[str]:
    """Return only reviewed native runner paths, never dispatcher recursion."""
    return [runner["script"] for runner in runner_contracts()]


def tracked_input_paths() -> list[str]:
    paths = [*TRACKED_INPUTS, *EXECUTION_SOURCE_INPUTS, *runner_paths()]
    require(len(paths) == len(set(paths)), "aggregate tracked inputs overlap")
    return paths


def input_records() -> list[dict[str, str]]:
    expected_paths = tracked_input_paths()
    records = [record_file(repository_file(path, "aggregate tracked input")) for path in expected_paths]
    paths = [record["path"] for record in records]
    require(paths == expected_paths, "aggregate tracked input order drifted")
    return records


def evidence_records(foundation: Mapping[str, Any], control: Mapping[str, Any]) -> list[dict[str, str]]:
    tables = string_list(control["evidence_tables"], "aggregate control evidence_tables")
    result: list[dict[str, str]] = []
    for table in tables:
        for record in records_for_table(foundation, table):
            identifier = record.get("id")
            state = record.get("state")
            command = record.get("command")
            require(isinstance(identifier, str) and identifier, f"header foundation {table}.id is invalid")
            require(isinstance(state, str) and state, f"header foundation {table}.state is invalid")
            command_tokens(command, f"header foundation {table}.command")
            assert isinstance(command, str)
            result.append({"command": command, "id": identifier, "state": state, "table": table})
    return result


def validate_accounted_incomplete_linkage_audit_report(report: Mapping[str, Any]) -> None:
    """Require the fresh default-archive audit to retain its finite blocker."""
    # This is a fresh native audit of the current default archive. Provider
    # additions must change its expected counts without reviving earlier
    # gaps or weakening the requirement that every default symbol extracted.
    from header_callable_linkage_audit import (
        LinkageAuditError,
        callable_provider_partition,
        candidate_external_symbols,
        load_static_exports,
    )

    inventory = load_json(HEADER_CALLABLE_INVENTORY_PATH)
    try:
        external = candidate_external_symbols(inventory)
        exports = load_static_exports(STATIC_C_ABI_EXPORTS_PATH)
        _, counts = callable_provider_partition(inventory, external, exports)
    except LinkageAuditError as error:
        raise AggregateError(f"accounted-incomplete linkage inventory is invalid: {error}") from error
    default_count = counts["default_static"]
    complement_count = len(external) - default_count
    require(complement_count > 0, "accounted-incomplete linkage contract has no remaining default archive gap")
    incomplete_reasons = ["static export complement is nonempty"]
    if counts["unprovided"]:
        incomplete_reasons.append("one or more candidate external callables have no declared archive provider")
    require(
        report.get("schema") == "crabc.x86_64-header-callable-linkage-audit/v2",
        "accounted-incomplete linkage audit schema drifted",
    )
    require(
        report.get("inventory_schema") == "crabc.x86_64-header-callable-inventory-report/v2",
        "accounted-incomplete linkage audit inventory schema drifted",
    )
    require(
        report.get("scope")
        == {
            "family_promotion": False,
            "feature_archive_profiles_extracted_here": False,
            "feature_archive_provider_accounting": True,
            "public_support": False,
            "uses_whole_archive": False,
        },
        "accounted-incomplete linkage audit scope drifted",
    )
    require(
        report.get("external_callable_count") == len(external)
        and report.get("ratcheted_external_callable_count") == default_count,
        "accounted-incomplete linkage audit callable counts drifted",
    )
    require(
        report.get("summary")
        == {
            "callable_provider_counts": counts,
            "complete": False,
            "extraction_status_counts": {"extracted": default_count},
            "incomplete_reasons": incomplete_reasons,
            "static_export_complement_count": complement_count,
        },
        "accounted-incomplete linkage audit must remain incomplete with the declared provider gap",
    )


def check_accounted_incomplete_linkage_audit() -> None:
    """Check fresh native evidence without weakening the standalone red audit."""
    require(
        ACCOUNTED_INCOMPLETE_LINKAGE_AUDIT_REPORT.is_file()
        and not ACCOUNTED_INCOMPLETE_LINKAGE_AUDIT_REPORT.is_symlink(),
        "accounted-incomplete linkage audit report is missing or unsafe",
    )
    report = load_json(ACCOUNTED_INCOMPLETE_LINKAGE_AUDIT_REPORT)
    validate_accounted_incomplete_linkage_audit_report(report)

    inventory_path = repository_file(
        display_path(HEADER_CALLABLE_INVENTORY_PATH),
        "accounted-incomplete linkage audit inventory",
    )
    static_exports_path = repository_file(
        display_path(STATIC_C_ABI_EXPORTS_PATH),
        "accounted-incomplete linkage audit static exports",
    )
    inventory = load_json(inventory_path)
    require(
        report.get("static_exports_sha256") == sha256_file(static_exports_path),
        "accounted-incomplete linkage audit static-export digest is stale",
    )
    partition = inventory.get("callable_provider_partition")
    require(
        isinstance(partition, Mapping)
        and report.get("callable_provider_partition") == partition,
        "accounted-incomplete linkage audit provider partition is stale",
    )
    default_static = partition.get("default_static")
    require(isinstance(default_static, Mapping), "accounted-incomplete linkage audit default provider is invalid")
    expected_members = default_static.get("members")
    require(isinstance(expected_members, list), "accounted-incomplete linkage audit default members are invalid")
    extraction = report.get("archive_extraction")
    require(isinstance(extraction, list), "accounted-incomplete linkage audit extraction is invalid")
    require(
        [record.get("symbol") if isinstance(record, Mapping) else None for record in extraction]
        == expected_members
        and all(isinstance(record, Mapping) and record.get("status") == "extracted" for record in extraction),
        "accounted-incomplete linkage audit extraction evidence drifted",
    )


def nonnegative_count(value: object, location: str) -> int:
    require(
        isinstance(value, int) and not isinstance(value, bool) and value >= 0,
        f"{location} must be a nonnegative integer",
    )
    return value


def sorted_unique_names(value: object, location: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    require(isinstance(value, list), f"{location} must be an array")
    names: list[str] = []
    for index, name in enumerate(value):
        require(isinstance(name, str) and name, f"{location}[{index}] is invalid")
        names.append(name)
    require(allow_empty or bool(names), f"{location} must not be empty")
    require(names == sorted(names), f"{location} must be ASCII sorted")
    require(len(names) == len(set(names)), f"{location} contains duplicates")
    return tuple(names)


def candidate_external_callable_names(inventory: Mapping[str, Any]) -> tuple[str, ...]:
    records = inventory.get("callables")
    require(isinstance(records, list), "callable inventory records are missing")
    names: set[str] = set()
    for index, record in enumerate(records):
        require(isinstance(record, Mapping), f"callable inventory record[{index}] is invalid")
        if record.get("tree") != "candidate" or record.get("classification") != "external":
            continue
        require(
            record.get("declaration_kind") == "function",
            f"candidate external callable[{index}] is not a function",
        )
        name = record.get("name")
        require(isinstance(name, str) and name, f"candidate external callable[{index}] has no name")
        names.add(name)
    require(names, "callable inventory has no candidate external names")
    return tuple(sorted(names))


def provider_members(value: object, location: str) -> tuple[str, ...]:
    """Return the declared current-provider names without proving extraction."""

    require(isinstance(value, list), f"{location} must be an array")
    members: list[str] = []
    identifiers: set[str] = set()
    for index, row in enumerate(value):
        require(isinstance(row, Mapping), f"{location}[{index}] is invalid")
        require(set(row) == {"id", "members"}, f"{location}[{index}] keys drifted")
        identifier = row.get("id")
        require(
            isinstance(identifier, str) and identifier and identifier not in identifiers,
            f"{location}[{index}].id is invalid",
        )
        identifiers.add(identifier)
        members.extend(sorted_unique_names(row.get("members"), f"{location}[{index}].members", allow_empty=True))
    return tuple(members)


def disposition_routing_facts(
    foundation: Mapping[str, Any], reports: Sequence[Mapping[str, Any]]
) -> tuple[
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[DeferredOwnerRouting, ...],
    int,
    int,
    int,
    int,
]:
    """Extract independent routing facts after validating the checked report.

    The disposition generator already proves the inventory's primary partition.
    This adapter nevertheless carries the actual provider and deferred member
    sets into the pure assessment so synthetic tests can reject missing,
    overlapping, or mis-owned deferred coverage without invoking any archive
    audit.
    """

    disposition = foundation.get("callable_disposition")
    require(isinstance(disposition, Mapping), "header foundation callable disposition is invalid")
    report_path = repository_file(
        disposition.get("report"), "header foundation callable disposition report"
    )
    contract_path = repository_file(
        disposition.get("contract"), "header foundation callable disposition contract"
    )
    report = load_json(report_path)
    try:
        from header_callable_disposition import (
            load_contract as load_disposition_contract,
            validate_checked_report as validate_disposition_report,
        )

        validate_disposition_report(report, load_disposition_contract(contract_path))
    except (ImportError, ValueError) as error:
        raise AggregateError(f"header callable disposition report is invalid: {error}") from error

    by_id = {str(entry["id"]): entry for entry in reports}
    generic_disposition = by_id.get("callable-disposition")
    require(isinstance(generic_disposition, Mapping), "generic callable disposition report is missing")
    require(
        generic_disposition.get("summary") == report.get("summary"),
        "generic callable disposition summary is stale",
    )

    inventory = load_json(
        repository_file(
            display_path(HEADER_CALLABLE_INVENTORY_PATH),
            "header completion callable inventory",
        )
    )
    partition = inventory.get("callable_provider_partition")
    require(isinstance(partition, Mapping), "callable inventory provider partition is invalid")
    unprovided = partition.get("unprovided")
    require(
        isinstance(unprovided, Mapping) and set(unprovided) == {"members"},
        "callable inventory unprovided partition is invalid",
    )
    expected_deferred = sorted_unique_names(
        unprovided.get("members"),
        "callable inventory unprovided members",
        allow_empty=True,
    )

    primary = report.get("primary_disposition")
    require(isinstance(primary, Mapping), "callable disposition primary routing is invalid")
    require(
        set(primary)
        == {
            "kind",
            "default_static",
            "verified_feature_archives",
            "declared_unverified_feature_archives",
            "deferred_owner_groups",
        },
        "callable disposition primary routing keys drifted",
    )
    require(
        primary.get("kind") == "candidate-external-callable-primary-disposition",
        "callable disposition primary routing kind drifted",
    )
    default_static = primary.get("default_static")
    require(
        isinstance(default_static, Mapping) and set(default_static) == {"members"},
        "callable disposition default-static routing is invalid",
    )
    current_provider_members = list(
        sorted_unique_names(
            default_static.get("members"),
            "callable disposition default-static members",
            allow_empty=True,
        )
    )
    current_provider_members.extend(
        provider_members(
            primary.get("verified_feature_archives"),
            "callable disposition verified-feature providers",
        )
    )
    current_provider_members.extend(
        provider_members(
            primary.get("declared_unverified_feature_archives"),
            "callable disposition declared-unverified-feature providers",
        )
    )

    raw_groups = primary.get("deferred_owner_groups")
    require(isinstance(raw_groups, list), "callable disposition deferred owner groups are invalid")
    groups: list[DeferredOwnerRouting] = []
    for index, raw_group in enumerate(raw_groups):
        require(isinstance(raw_group, Mapping), f"callable disposition deferred group[{index}] is invalid")
        require(
            set(raw_group)
            == {
                "id",
                "linkage_owner_family",
                "linkage_owner_obligation",
                "members",
                "provider_target",
                "resolution",
                "semantic_family",
                "source_oracle",
            },
            f"callable disposition deferred group[{index}] keys drifted",
        )
        identifier = raw_group.get("id")
        require(
            isinstance(identifier, str) and identifier,
            f"callable disposition deferred group[{index}].id is invalid",
        )
        owner = raw_group.get("linkage_owner_family")
        obligation = raw_group.get("linkage_owner_obligation")
        require(
            isinstance(owner, str) and owner,
            f"callable disposition deferred group[{index}].linkage_owner_family is invalid",
        )
        require(
            isinstance(obligation, str) and obligation,
            f"callable disposition deferred group[{index}].linkage_owner_obligation is invalid",
        )
        groups.append(
            DeferredOwnerRouting(
                identifier=identifier,
                linkage_owner_family=owner,
                linkage_owner_obligation=obligation,
                members=sorted_unique_names(
                    raw_group.get("members"),
                    f"callable disposition deferred group[{index}].members",
                ),
            )
        )

    summary = report.get("summary")
    require(isinstance(summary, Mapping), "callable disposition summary is invalid")
    return (
        candidate_external_callable_names(inventory),
        tuple(current_provider_members),
        expected_deferred,
        tuple(groups),
        nonnegative_count(
            summary.get("missing_reference_declaration_name_count"),
            "callable disposition missing reference declaration name count",
        ),
        nonnegative_count(
            summary.get("missing_reference_declaration_record_count"),
            "callable disposition missing reference declaration record count",
        ),
        nonnegative_count(
            summary.get("undispositioned_candidate_callable_count"),
            "callable disposition undispositioned candidate callable count",
        ),
        nonnegative_count(
            summary.get("undispositioned_missing_reference_name_count"),
            "callable disposition undispositioned missing reference name count",
        ),
    )


def header_completion_facts(
    foundation: Mapping[str, Any],
    reports: Sequence[Mapping[str, Any]],
    contract: HeaderCompletionAssessmentContract,
) -> HeaderFoundationCompletionFacts:
    """Convert checked repository evidence into facts for the pure predicate."""

    by_id = {str(report["id"]): report for report in reports}
    declaration = by_id.get("declaration-macro-visibility", {}).get("summary")
    callable_visibility = by_id.get("callable-visibility", {}).get("summary")
    prototype = by_id.get("prototype-layout", {}).get("summary")
    record_layout = by_id.get("record-byte-layout", {}).get("summary")
    require(isinstance(declaration, Mapping), "declaration summary is invalid")
    require(isinstance(callable_visibility, Mapping), "callable visibility summary is invalid")
    require(isinstance(prototype, Mapping), "prototype summary is invalid")
    require(isinstance(record_layout, Mapping), "record byte-layout summary is invalid")
    record_layout_comparisons = record_layout.get("comparison_counts")
    require(
        isinstance(record_layout_comparisons, Mapping),
        "record byte-layout comparison summary is invalid",
    )

    completion = foundation.get("completion")
    require(isinstance(completion, Mapping), "header foundation completion is invalid")
    installed_surface_requirements: list[tuple[str, bool]] = []
    for key in contract.installed_surface_completion_keys:
        value = completion.get(key)
        require(
            isinstance(value, bool),
            f"header completion installed surface input {key} is invalid",
        )
        installed_surface_requirements.append((key, value))

    (
        candidates,
        current_providers,
        expected_deferred,
        deferred_groups,
        missing_reference_names,
        missing_reference_records,
        undispositioned_candidates,
        undispositioned_missing_names,
    ) = disposition_routing_facts(foundation, reports)
    return HeaderFoundationCompletionFacts(
        installed_surface_requirements=tuple(installed_surface_requirements),
        declaration_identity_mismatch_rows=nonnegative_count(
            declaration.get("mismatch_row_count"),
            "declaration identity mismatch row count",
        ),
        declaration_source_form_differences=nonnegative_count(
            declaration.get("source_form_difference_count"),
            "declaration source-form difference count",
        ),
        callable_visibility_mismatch_rows=nonnegative_count(
            callable_visibility.get("mismatch_row_count"),
            "callable visibility mismatch row count",
        ),
        prototype_or_named_declaration_mismatch_rows=nonnegative_count(
            prototype.get("mismatch_row_count"),
            "prototype or named declaration mismatch row count",
        ),
        # A zero-valued category is omitted by the deterministic record
        # report. Its absence is meaningful zero, unlike a missing required
        # row-count field above.
        record_byte_layout_mismatch_rows=nonnegative_count(
            record_layout_comparisons.get("mismatch", 0),
            "record byte-layout mismatch row count",
        ),
        candidate_external_callable_names=candidates,
        current_provider_callable_names=current_providers,
        expected_deferred_callable_names=expected_deferred,
        deferred_owner_groups=deferred_groups,
        missing_reference_declaration_name_count=missing_reference_names,
        missing_reference_declaration_record_count=missing_reference_records,
        undispositioned_candidate_callable_count=undispositioned_candidates,
        undispositioned_missing_reference_name_count=undispositioned_missing_names,
        scope_cut_callable_count=len(recorded_scope_cut_callables()),
        reviewed_cpp_linkage_differences=reviewed_cpp_linkage_differences(reports),
    )


def exact_callable_ownership_routing(
    facts: HeaderFoundationCompletionFacts,
    contract: HeaderCompletionAssessmentContract,
) -> bool:
    """Check routing directly, without requiring a provider or archive member."""

    if (
        facts.missing_reference_declaration_name_count != facts.scope_cut_callable_count
        or (facts.missing_reference_declaration_record_count == 0) != (facts.scope_cut_callable_count == 0)
        or facts.undispositioned_candidate_callable_count != 0
        or facts.undispositioned_missing_reference_name_count != 0
    ):
        return False

    candidates = facts.candidate_external_callable_names
    expected_deferred = facts.expected_deferred_callable_names
    current_providers = facts.current_provider_callable_names
    if (
        candidates != tuple(sorted(candidates))
        or expected_deferred != tuple(sorted(expected_deferred))
        or len(candidates) != len(set(candidates))
        or len(expected_deferred) != len(set(expected_deferred))
    ):
        return False

    group_ids: set[str] = set()
    deferred_members: list[str] = []
    for group in facts.deferred_owner_groups:
        if (
            not group.identifier
            or group.identifier in group_ids
            or not group.members
            or group.members != tuple(sorted(group.members))
            or len(group.members) != len(set(group.members))
            or group.linkage_owner_family != contract.deferred_linkage_owner_family
            or group.linkage_owner_obligation
            != contract.deferred_linkage_owner_obligation
        ):
            return False
        group_ids.add(group.identifier)
        deferred_members.extend(group.members)
    if len(deferred_members) != len(set(deferred_members)):
        return False
    if tuple(sorted(deferred_members)) != expected_deferred:
        return False

    primary_members = [*current_providers, *deferred_members]
    if len(primary_members) != len(set(primary_members)):
        return False
    return tuple(sorted(primary_members)) == candidates


def assess_header_foundation_completion(
    facts: HeaderFoundationCompletionFacts,
    contract: HeaderCompletionAssessmentContract,
) -> dict[str, Any]:
    """Purely evaluate the seven named header-completion dimensions.

    ``facts`` deliberately contains no provider/archive audit, extraction,
    static-export-complement, runtime, promotion, or public-support result.
    A caller cannot make a red header dimension green by supplying a provider
    success record because the predicate has no such input.
    """

    expected_installed = contract.installed_surface_completion_keys
    actual_installed = tuple(key for key, _value in facts.installed_surface_requirements)
    installed_surface_complete = (
        actual_installed == expected_installed
        and all(isinstance(value, bool) and value for _key, value in facts.installed_surface_requirements)
    )
    accounted = accounted_cpp_linkage_difference_count(facts)
    requirements = (
        ("installed-surface", installed_surface_complete),
        ("declaration-identity", facts.declaration_identity_mismatch_rows == 0),
        ("declaration-source-forms", facts.declaration_source_form_differences == accounted),
        ("callable-visibility", facts.callable_visibility_mismatch_rows == 0),
        (
            "prototype-or-named-declarations",
            facts.prototype_or_named_declaration_mismatch_rows == accounted,
        ),
        ("record-byte-layouts", facts.record_byte_layout_mismatch_rows == 0),
        (
            "callable-ownership-routing",
            exact_callable_ownership_routing(facts, contract),
        ),
    )
    require(
        tuple(identifier for identifier, _complete in requirements)
        == contract.required_dimensions,
        "header completion requirement order drifted",
    )
    blockers = [identifier for identifier, complete in requirements if not complete]
    return {
        "algorithm": contract.algorithm,
        "blockers": blockers,
        "complete": not blockers,
        "explicit_nonrequirements": list(contract.explicit_nonrequirements),
        "requirements": [
            {"complete": complete, "id": identifier}
            for identifier, complete in requirements
        ],
    }


def accounted_cpp_linkage_difference_count(facts: HeaderFoundationCompletionFacts) -> int:
    """Count only exact, nonduplicated reviewed joins in the supplied facts."""
    joins = facts.reviewed_cpp_linkage_differences
    if not joins:
        return 0
    try:
        source = [{"index": row["declaration_row"]["index"], "row": row["declaration_row"]["row"]} for row in joins]
        prototype = [{"index": row["prototype_row"]["index"], "row": row["prototype_row"]["row"]} for row in joins]
        reports = [
            {"id": "declaration-macro-visibility", "path": joins[0]["declaration_row"]["report"],
             "difference_rows": source, "summary": {"source_form_difference_count": len(source)}},
            {"id": "prototype-layout", "path": joins[0]["prototype_row"]["report"],
             "difference_rows": prototype, "summary": {"mismatch_row_count": len(prototype)}},
        ]
        return len(joins) if reviewed_cpp_linkage_differences(reports) == joins else 0
    except (AggregateError, KeyError, TypeError):
        return 0


def build_header_completion_assessment(
    foundation: Mapping[str, Any], reports: Sequence[Mapping[str, Any]]
) -> tuple[HeaderFoundationCompletionFacts, dict[str, Any]]:
    """Build header-only facts and their assessment from checked evidence.

    This boundary intentionally does not load the provider audit or its final
    archive-closure metadata.  Missing or unavailable downstream evidence can
    therefore be reported separately, but cannot prevent a valid header
    assessment from being built.  The callable disposition remains mandatory
    because it supplies the header-owned exact-routing facts.
    """

    contract = header_completion_assessment_contract(foundation)
    facts = header_completion_facts(foundation, reports, contract)
    return facts, assess_header_foundation_completion(facts, contract)


def header_blocker_counts(
    facts: HeaderFoundationCompletionFacts,
    contract: HeaderCompletionAssessmentContract,
) -> dict[str, int]:
    """Expose diagnostic counts without importing downstream closure gaps."""

    unmet_installed = sum(
        1
        for key, value in facts.installed_surface_requirements
        if key not in contract.installed_surface_completion_keys or value is not True
    )
    accounted = accounted_cpp_linkage_difference_count(facts)
    return {
        "callable_ownership_routing_invalid": int(
            not exact_callable_ownership_routing(facts, contract)
        ),
        "callable_visibility_mismatch_rows": facts.callable_visibility_mismatch_rows,
        "declaration_identity_mismatch_rows": facts.declaration_identity_mismatch_rows,
        "declaration_source_form_differences": facts.declaration_source_form_differences,
        "installed_surface_unmet_requirement_count": unmet_installed,
        "prototype_or_named_declaration_mismatch_rows": facts.prototype_or_named_declaration_mismatch_rows,
        "unaccounted_declaration_source_form_differences": max(0, facts.declaration_source_form_differences - accounted),
        "unaccounted_prototype_or_named_declaration_mismatch_rows": max(0, facts.prototype_or_named_declaration_mismatch_rows - accounted),
        "record_byte_layout_mismatch_rows": facts.record_byte_layout_mismatch_rows,
    }


def downstream_provider_archive_obligations(
    foundation: Mapping[str, Any],
    facts: HeaderFoundationCompletionFacts,
    contract: HeaderCompletionAssessmentContract,
) -> dict[str, Any]:
    """Report the deferred C-ABI closure without admitting it to assessment.

    The header-owned disposition table is still mandatory: it is the source
    of the exact ownership-routing facts above.  Its downstream final-closure
    field and the separate selected-provider audit are intentionally optional
    observations here.  An absent, stale, or malformed downstream observation
    must render this downstream view explicitly unavailable, never invalidate
    a header assessment that was already built from valid header evidence.
    """

    disposition = foundation.get("callable_disposition")
    provider_audit = foundation.get("selected_callable_provider_linkage_audit")
    require(isinstance(disposition, Mapping), "header foundation callable disposition is invalid")
    final_provider_archive_closure = disposition.get(
        "final_provider_archive_closure_complete"
    )
    selected_provider_linkage_audit = (
        provider_audit.get("full_callable_closure")
        if isinstance(provider_audit, Mapping)
        else None
    )
    final_provider_archive_closure_available = isinstance(
        final_provider_archive_closure, bool
    )
    selected_provider_linkage_audit_available = isinstance(
        selected_provider_linkage_audit, bool
    )
    final_provider_archive_closure_complete = (
        final_provider_archive_closure
        if final_provider_archive_closure_available
        else False
    )
    selected_provider_linkage_audit_complete = (
        selected_provider_linkage_audit
        if selected_provider_linkage_audit_available
        else False
    )
    if not (
        final_provider_archive_closure_available
        and selected_provider_linkage_audit_available
    ):
        state = "unavailable"
    elif (
        final_provider_archive_closure_complete
        and selected_provider_linkage_audit_complete
    ):
        state = "complete"
    else:
        state = "incomplete"
    return {
        "archive_extraction_is_header_completion_requirement": False,
        "deferred_callable_count": len(facts.expected_deferred_callable_names),
        "deferred_owner_group_count": len(facts.deferred_owner_groups),
        "final_provider_archive_closure_available": final_provider_archive_closure_available,
        "final_provider_archive_closure_complete": final_provider_archive_closure_complete,
        "linkage_owner_family": contract.deferred_linkage_owner_family,
        "linkage_owner_obligation": contract.deferred_linkage_owner_obligation,
        "provider_archive_evidence_state": state,
        "routing_exact": exact_callable_ownership_routing(facts, contract),
        "runtime_semantics_are_header_completion_requirement": False,
        "selected_provider_linkage_audit_available": selected_provider_linkage_audit_available,
        "selected_provider_linkage_audit_complete": selected_provider_linkage_audit_complete,
        "static_export_complement_is_header_completion_requirement": False,
        "unprovided_callable_count_is_header_completion_requirement": False,
    }


def build_report() -> dict[str, Any]:
    """Build the deterministic header assessment and downstream obligation view."""
    foundation, _direct, _parity, control, probes, reports = load_context()
    completion = foundation.get("completion")
    require(isinstance(completion, Mapping), "header foundation completion is invalid")
    assessment_contract = header_completion_assessment_contract(foundation)
    facts, header_completion = build_header_completion_assessment(foundation, reports)
    return {
        "abi_facet_count": len(string_list(control["abi_facets"], "aggregate control abi_facets")),
        "accounting_complete": True,
        "blocker_counts": header_blocker_counts(facts, assessment_contract),
        "blockers": header_completion["blockers"],
        "accounting_coverage": [
            {"key": key, "value": completion[key]}
            for key in string_list(control["accounting_keys"], "aggregate control accounting_keys")
        ],
        "control": {
            "completion_algorithm": assessment_contract.algorithm,
            "id": control["id"],
            "required_result": control["required_result"],
            "state": control["state"],
        },
        "downstream_provider_archive_obligations": downstream_provider_archive_obligations(
            foundation, facts, assessment_contract
        ),
        "direct_probe_count": len(probes),
        "direct_probes": probes,
        "evidence": evidence_records(foundation, control),
        "family": FAMILY,
        "family_completion": header_completion["complete"],
        "generic_reports": reports,
        "header_completion": header_completion,
        "header_classes": string_list(control["header_classes"], "aggregate control header_classes"),
        "inputs": input_records(),
        "language_profile_count": len(string_list(control["language_profiles"], "aggregate control language_profiles")),
        "language_profiles": string_list(control["language_profiles"], "aggregate control language_profiles"),
        "linkage_owner_count": len(string_list(control["linkage_owners"], "aggregate control linkage_owners")),
        "linkage_owners": string_list(control["linkage_owners"], "aggregate control linkage_owners"),
        "oracle": ORACLE,
        "platform": PLATFORM,
        "profile_obligation_count": int(control["profile_obligation_count"]),
        "promotion_ready": False,
        "public_support": False,
        "reviewed_cpp_linkage_differences": list(facts.reviewed_cpp_linkage_differences),
        "schema": REPORT_SCHEMA,
        "scope": "finite native x86 header accounting with a pure header-completion assessment; downstream C-ABI provider/archive closure is separately reported and does not gate header completion, promotion, or public support",
        "target": TARGET,
    }


def report_inputs_are_current(value: object) -> None:
    records = value
    require(isinstance(records, list) and records, "aggregate report inputs are invalid")
    actual_paths: list[str] = []
    for index, record in enumerate(records):
        require(isinstance(record, Mapping) and set(record) == {"path"}, f"aggregate report input[{index}] is invalid")
        path = record.get("path")
        require(isinstance(path, str), f"aggregate report input[{index}] path is invalid")
        repository_file(path, f"aggregate report input[{index}].path")
        actual_paths.append(path)
    require(actual_paths == tracked_input_paths(), "aggregate report input coverage drifted")


def validate_report(report: Mapping[str, Any]) -> None:
    """Reject stale input digests and every accidental completion implication."""
    expected_keys = {
        "abi_facet_count",
        "accounting_complete",
        "blocker_counts",
        "blockers",
        "accounting_coverage",
        "control",
        "downstream_provider_archive_obligations",
        "direct_probe_count",
        "direct_probes",
        "evidence",
        "family",
        "family_completion",
        "generic_reports",
        "header_completion",
        "header_classes",
        "inputs",
        "language_profile_count",
        "language_profiles",
        "linkage_owner_count",
        "linkage_owners",
        "oracle",
        "platform",
        "profile_obligation_count",
        "promotion_ready",
        "public_support",
        "reviewed_cpp_linkage_differences",
        "schema",
        "scope",
        "target",
    }
    require(set(report) == expected_keys, "aggregate report top-level keys drifted")
    require(report.get("schema") == REPORT_SCHEMA, "aggregate report schema drifted")
    require(report.get("family") == FAMILY, "aggregate report family drifted")
    require(report.get("target") == TARGET, "aggregate report target drifted")
    require(report.get("platform") == PLATFORM, "aggregate report platform drifted")
    require(report.get("oracle") == ORACLE, "aggregate report oracle drifted")
    require(report.get("accounting_complete") is True, "aggregate report must retain finite accounting")
    header_completion = report.get("header_completion")
    require(isinstance(header_completion, Mapping), "aggregate report header completion is invalid")
    require(
        report.get("family_completion") == header_completion.get("complete"),
        "aggregate report family completion must derive from header assessment",
    )
    require(report.get("promotion_ready") is False, "aggregate report cannot claim promotion readiness")
    require(report.get("public_support") is False, "aggregate report cannot claim public support")
    require(
        isinstance(report.get("scope"), str)
        and "pure header-completion assessment" in report["scope"]
        and "does not gate header completion" in report["scope"],
        "aggregate report scope drifted",
    )
    report_inputs_are_current(report.get("inputs"))

    _foundation, _direct, _parity, control, probes, expected_reports = load_context()
    control_value = report.get("control")
    require(isinstance(control_value, Mapping), "aggregate report control is invalid")
    require(
        dict(control_value)
        == {
            "completion_algorithm": HEADER_COMPLETION_ALGORITHM,
            "id": CONTROL_ID,
            "required_result": "checked-header-foundation-assessment-report",
            "state": "partial-verified",
        },
        "aggregate report control drifted",
    )
    require(report.get("direct_probe_count") == len(probes), "aggregate report direct probe count drifted")
    require(report.get("direct_probes") == probes, "aggregate report direct probe coverage drifted")
    require(report.get("profile_obligation_count") == control["profile_obligation_count"], "aggregate report profile obligation count drifted")
    require(report.get("language_profiles") == control["language_profiles"], "aggregate report language profile coverage drifted")
    require(report.get("language_profile_count") == len(control["language_profiles"]), "aggregate report language profile count drifted")
    require(report.get("header_classes") == control["header_classes"], "aggregate report header class coverage drifted")
    require(report.get("abi_facet_count") == len(control["abi_facets"]), "aggregate report ABI facet count drifted")
    require(report.get("linkage_owners") == control["linkage_owners"], "aggregate report linkage owner coverage drifted")
    require(report.get("linkage_owner_count") == len(control["linkage_owners"]), "aggregate report linkage owner count drifted")

    generic = report.get("generic_reports")
    require(isinstance(generic, list), "aggregate report generic reports are invalid")
    expected_ids = [item["id"] for item in expected_reports]
    actual_ids = [item.get("id") if isinstance(item, Mapping) else None for item in generic]
    require(actual_ids == expected_ids, "aggregate report generic report coverage drifted")
    require(generic == expected_reports, "aggregate report generic report content drifted")

    expected = build_report()
    require(
        report.get("accounting_coverage") == expected["accounting_coverage"],
        "aggregate report accounting coverage drifted",
    )
    require(report.get("evidence") == expected["evidence"], "aggregate report evidence coverage drifted")
    require(
        report.get("header_completion") == expected["header_completion"],
        "aggregate report header completion assessment drifted",
    )
    require(
        report.get("downstream_provider_archive_obligations")
        == expected["downstream_provider_archive_obligations"],
        "aggregate report downstream provider/archive obligations drifted",
    )
    require(
        report.get("family_completion") == expected["family_completion"],
        "aggregate report family completion drifted",
    )
    require(report.get("blockers") == expected["blockers"], "aggregate report blockers drifted")
    require(report.get("blocker_counts") == expected["blocker_counts"], "aggregate report blocker counts drifted")
    require(report.get("reviewed_cpp_linkage_differences") == expected["reviewed_cpp_linkage_differences"],
            "aggregate report reviewed C++ linkage joins drifted")


def render_report(report: Mapping[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def check_output(expected: Mapping[str, Any], path: Path = REPORT_PATH) -> None:
    """Require the committed output to equal current inputs byte-for-byte."""
    try:
        actual = load_json(path)
        validate_report(actual)
    except AggregateError as error:
        raise AggregateError(f"aggregate output drifted: {error}") from error
    require(render_report(actual) == render_report(expected), "aggregate output drifted")


def write_output(report: Mapping[str, Any], path: Path = REPORT_PATH) -> None:
    require(path.parent.is_dir() and not path.parent.is_symlink(), "aggregate report parent is unsafe")
    path.write_text(render_report(report), encoding="utf-8")


def pair_file_identity(path: Path) -> dict[str, Any]:
    """Name retained bytes only through physical files in this checkout."""
    require(path.is_file() and not path.is_symlink() and path.resolve() == path
            and path.is_relative_to(ROOT), "header pair artifact is not a physical checkout file")
    return {"path": path.relative_to(ROOT).as_posix(),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "size": path.stat().st_size}


def supplied_header_product_inputs(
    static_product: Path, dynamic_product: Path, source: Mapping[str, str],
) -> dict[str, Any]:
    """Authenticate installed payloads before borrowing their header trees.

    All project include files must match source. Installed private kernel headers
    remain covered by product payload validation and the complete compiler-tree
    digest. Matching source and allocator selections bind the runtime pair.
    """
    import header_abi_matrix
    import owned_posix_product_evidence as products
    import owned_posix_static_products as static_products

    source_include = ROOT / "include"
    # Validate the entire physical source tree before comparing file projections.
    header_abi_matrix.header_tree_digest(source_include)
    source_files = {
        path.relative_to(source_include).as_posix(): header_abi_matrix.sha256_file(path)
        for path in source_include.rglob("*") if path.is_file()
    }
    records, headers = {}, {}
    for kind, path, validator in (
        ("static", static_product, products._validate_static_product),
        ("dynamic", dynamic_product, products._validate_dynamic_product),
    ):
        require(path.is_dir() and path.resolve() == path and path.is_relative_to(ROOT / ".work"),
                "supplied header product is not a physical checkout .work directory")
        try:
            manifest, _payload = validator(path)
        except products.ProductEvidenceError as error:
            raise AggregateError(f"supplied {kind} header product rejected: {error}") from error
        state_path = manifest if kind == "static" else path / "share/crabc/dynamic-product-state.json"
        state = load_json(state_path)
        require(state.get("source_sha256") == source["content_sha256"],
                f"supplied {kind} header product source differs")
        require(state.get("allocator_backend") in static_products.ALLOCATOR_BACKENDS,
                f"supplied {kind} header product allocator is invalid")
        include = path / "usr/include"
        tree_digest = header_abi_matrix.header_tree_digest(include)
        project_files = {
            entry.relative_to(include).as_posix(): header_abi_matrix.sha256_file(entry)
            for entry in include.rglob("*")
            if entry.is_file() and entry.relative_to(include).parts[0] != "crabc-linux-uapi"
        }
        require(project_files == source_files, f"supplied {kind} installed project include bytes differ from source")
        records[kind] = {
            "path": path.relative_to(ROOT).as_posix(), "manifest": pair_file_identity(manifest),
            "source_state": pair_file_identity(state_path), "source_sha256": state["source_sha256"],
            "allocator_backend": state["allocator_backend"],
        }
        headers[kind] = {"path": include.relative_to(ROOT).as_posix(), "tree_sha256": tree_digest}
    require(records["static"]["allocator_backend"] == records["dynamic"]["allocator_backend"],
            "supplied header product allocator selections differ")
    require(headers["static"]["tree_sha256"] == headers["dynamic"]["tree_sha256"],
            "supplied header product compiler trees differ")
    return {"products": records, "installed_headers": headers}


def pair_linker_identity() -> dict[str, Any]:
    """Seal the native linker independently of each application link receipt."""
    path = native_build_tools.MOLD
    require(path.is_file(), "native header pair linker is absent")
    return {"linker": {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}}


def collect_supplied_header_pair(static_product: Path, dynamic_product: Path, output: Path) -> Path:
    """Execute installed-header and sealed-link evidence for one supplied pair."""
    import header_declaration_inventory as declarations
    import owned_posix_static_products as static_products
    import source_seal
    from owned_posix_product_evidence import validate_link

    source_before = source_seal.seal(ROOT)
    inputs_before = supplied_header_product_inputs(static_product, dynamic_product, source_before)
    require(output.resolve() == output and output.is_relative_to(ROOT / ".work/x86_64/header-declaration-inventory")
            and not output.exists(), "header pair output must be a fresh physical declaration evidence directory")
    output.mkdir(parents=True)
    tools_before = pair_linker_identity()
    declarations.collect_report(
        output=output / "declarations", compiler="clang", project_include=static_product / "usr/include",
        musl_include=Path("/opt/musl-1.2.6/include"), linux_uapi_include=Path("/opt/linux-5.10-uapi/include"),
        workers=declarations.DEFAULT_WORKERS, timeout_seconds=declarations.DEFAULT_TIMEOUT_SECONDS,
    )
    links_root = output / "links"
    with (output / "links.stdout").open("xb") as stdout, (output / "links.stderr").open("xb") as stderr:
        subprocess.run(["bash", str(MODULE_DIR / "run_project_header_extension_policy.sh"),
                        "--static-sysroot", str(static_product), "--output", str(links_root), str(dynamic_product)],
                       cwd=ROOT, stdout=stdout, stderr=stderr, check=True)
    links = []
    for mode, linkage, product in (
        ("static-et-exec", "static", static_product), ("static-pie", "static-pie", static_product),
        ("dynamic-et-exec", "non-pie", dynamic_product), ("dynamic-pie", "pie", dynamic_product),
    ):
        static = linkage in {"static", "static-pie"}
        workload = links_root / ("cxx-addresses.o" if static else "cxx-dynamic-addresses.o")
        executable = links_root / f"{linkage}-consumer"
        receipt = links_root / (f"{linkage}.receipt.json" if static else f"{linkage}-consumer.crabc-link.json")
        map_path = links_root / (f"{linkage}.receipt.map" if static else f"{linkage}-consumer.crabc-link.map")
        trace = links_root / f"{linkage}.receipt.trace"
        if not static:
            trace.write_text("\n".join(load_json(receipt)["link_trace"]) + "\n", encoding="utf-8")
        result = validate_link(product, workload, executable, receipt, linkage)
        require(load_json(receipt)["resolved_linker"] == tools_before["linker"],
                "header pair link used a different linker")
        links.append({"mode": mode, "linkage": linkage, "workload": pair_file_identity(workload),
                      "executable": pair_file_identity(executable), "map": pair_file_identity(map_path),
                      "trace": pair_file_identity(trace), "receipt": pair_file_identity(receipt), "result": result})
    source_after = source_seal.seal(ROOT)
    inputs_after = supplied_header_product_inputs(static_product, dynamic_product, source_after)
    tools_after = pair_linker_identity()
    require(source_before == source_after and inputs_before == inputs_after and tools_before == tools_after,
            "header pair source, products, or linker changed during collection")
    checked = build_report()
    check_output(checked)
    report = {"schema": PRODUCT_PAIR_SCHEMA, "target": TARGET, "source_mount": "/workspace",
              "source_before": source_before, "source_after": source_after,
              "aggregate_report": pair_file_identity(REPORT_PATH), **inputs_before,
              "header_declaration_report": pair_file_identity(output / "declarations/report.json"),
              "reviewed_cpp_linkage_differences": copy.deepcopy(checked["reviewed_cpp_linkage_differences"]),
              "tools_before": tools_before, "tools_after": tools_after, "links": links}
    path = output / "pair.json"
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return path


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    raw_arguments = list(sys.argv[1:] if arguments is None else arguments)
    for option in ("--static-product", "--dynamic-product", "--pair-output"):
        if sum(value == option or value.startswith(option + "=") for value in raw_arguments) > 1:
            parser.error(f"{option} is repeated")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="validate the committed aggregate report")
    mode.add_argument("--write", action="store_true", help="write the aggregate report from current checked inputs")
    mode.add_argument("--collect-pair", action="store_true", help="collect raw installed-header evidence from supplied products")
    mode.add_argument("--runner-list", action="store_true", help="emit reviewed native runner paths")
    mode.add_argument("--runner-contract-list", action="store_true", help="emit reviewed native runner paths with outcomes")
    mode.add_argument(
        "--check-accounted-incomplete-linkage-audit",
        action="store_true",
        help="validate the one deliberate incomplete native linkage report",
    )
    mode.add_argument("--print", action="store_true", help="print the current aggregate report")
    parser.add_argument("--static-product", type=Path)
    parser.add_argument("--dynamic-product", type=Path)
    parser.add_argument("--pair-output", type=Path)
    parsed = parser.parse_args(raw_arguments)
    try:
        pair_arguments = (parsed.static_product, parsed.dynamic_product, parsed.pair_output)
        require(all(value is not None for value in pair_arguments) if parsed.collect_pair
                else all(value is None for value in pair_arguments),
                "supplied header pair collection requires both products and one output")
        if parsed.collect_pair:
            paths = tuple(path if path.is_absolute() else ROOT / path for path in pair_arguments)
            print(collect_supplied_header_pair(*paths))
            return 0
        if parsed.runner_list:
            print("\n".join(runner_paths()))
            return 0
        if parsed.runner_contract_list:
            print("\n".join(f"{runner['script']}\t{runner['outcome']}" for runner in runner_contracts()))
            return 0
        if parsed.check_accounted_incomplete_linkage_audit:
            check_accounted_incomplete_linkage_audit()
            print("x86 headers/layouts aggregate: ACCOUNTED-INCOMPLETE (declared callable-provider gap)")
            return 0
        report = build_report()
        if parsed.write:
            write_output(report)
            print("x86 headers/layouts aggregate: wrote checked header-foundation report")
            return 0
        if parsed.check:
            check_output(report)
            print("x86 headers/layouts aggregate: PASS (completed header foundation; C-ABI closure remains downstream)")
            return 0
        print(render_report(report), end="")
        return 0
    except AggregateError as error:
        print(f"x86 headers/layouts aggregate: ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
