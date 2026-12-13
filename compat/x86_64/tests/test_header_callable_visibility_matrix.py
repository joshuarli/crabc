#!/usr/bin/env python3
"""Focused contracts for the x86 all-header callable visibility matrix."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from dataclasses import replace
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
MATRIX_PATH = ROOT / "compat" / "x86_64" / "header_callable_visibility_matrix.py"
CHECKED_REPORT = (
    ROOT
    / "compat"
    / "x86_64"
    / "generated"
    / "header_callable_visibility_matrix"
    / "report.json"
)
CHECKED_INVENTORY = ROOT / "compat" / "x86_64" / "header_callable_inventory.json"
RUNNER = ROOT / "compat" / "x86_64" / "run_header_callable_visibility_matrix.sh"


# Musl's GNU/BSD direct <sys/types.h> tail imports these public endian/select
# callables.  A type-consuming root must request its own alltypes vocabulary,
# not inherit this convenience tail by including <sys/types.h>.
SYS_TYPES_GNU_BSD_TAIL_PROFILES = (
    "c11-gnu",
    "cxx17-gnu",
    "c11-bsd",
    "cxx17-strict",
)
SYS_TYPES_GNU_BSD_TAIL_CALLABLES = frozenset(
    {
        ("external", "pselect"),
        ("external", "select"),
        ("macro", "FD_CLR"),
        ("macro", "FD_ISSET"),
        ("macro", "FD_SET"),
        ("macro", "FD_ZERO"),
        ("macro", "be16toh"),
        ("macro", "be32toh"),
        ("macro", "be64toh"),
        ("macro", "betoh16"),
        ("macro", "betoh32"),
        ("macro", "betoh64"),
        ("macro", "htobe16"),
        ("macro", "htobe32"),
        ("macro", "htobe64"),
        ("macro", "htole16"),
        ("macro", "htole32"),
        ("macro", "htole64"),
        ("macro", "le16toh"),
        ("macro", "le32toh"),
        ("macro", "le64toh"),
        ("macro", "letoh16"),
        ("macro", "letoh32"),
        ("macro", "letoh64"),
    }
)
SYS_TYPES_GNU_BSD_NON_OWNER_ROOTS = frozenset(
    {
        "dirent.h",
        "fcntl.h",
        "mqueue.h",
        "spawn.h",
        "sys/fsuid.h",
        "sys/ipc.h",
        "sys/msg.h",
        "sys/sem.h",
        "sys/shm.h",
        "sys/mman.h",
        "sys/timeb.h",
        "utime.h",
    }
)


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


MATRIX = load_module("header_callable_visibility_matrix_test", MATRIX_PATH)


class HeaderCallableVisibilityMatrixTests(unittest.TestCase):
    def test_checked_matrix_ratchets_the_full_comparable_callable_surface(self) -> None:
        contract = MATRIX.load_contract()
        report = MATRIX.build_file_report(contract)
        checked = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))

        self.assertEqual(checked, report)
        self.assertEqual(contract.profiles, MATRIX.PROFILES)
        self.assertEqual(
            tuple(header.path for header in contract.project_only_headers),
            MATRIX.PROJECT_ONLY_PATHS,
        )
        self.assertEqual(tuple(contract.oracle_not_applicable), (("aio.h", "c11-strict"),))
        self.assertTrue(
            all(
                header.disposition == "retained-reviewed-project-c-abi-extension"
                and header.removal_requires_abi_decision
                for header in contract.project_only_headers
            )
        )
        headers = {header.path: header for header in contract.project_only_headers}
        self.assertEqual(
            {path for path, header in headers.items() if header.provider_state == "owned-runtime"},
            {"daemon.h", "linux/capability.h", "sys/module.h"},
        )
        self.assertTrue(
            all(
                headers[path].cxx_linkage == "extern-c"
                for path in ("daemon.h", "pthread_atfork.h")
            )
        )
        self.assertEqual(headers["stdatomic.h"].cxx_linkage, "no-callable-surface")
        self.assertEqual(
            report["summary"]["comparison_counts"],
            MATRIX.load_scope_cut_record().comparison_counts(
                {
                    "candidate-only-reviewed-project-c-abi-extension": 49,
                    "candidate-only-reviewed-native-callable-extension": 28,
                    "matched": 1252,
                    "oracle-not-applicable": 1,
                },
                7,
            ),
        )
        self.assertEqual(report["summary"]["candidate_only_callable_count"], 28)
        self.assertEqual(report["summary"]["reference_only_callable_count"], 0)
        self.assertEqual(report["summary"]["reviewed_native_callable_extension_callable_count"], 28)
        self.assertEqual(report["summary"]["reviewed_native_callable_extension_row_count"], 28)
        self.assertEqual(report["summary"]["mismatch_row_count"], 0)
        self.assertFalse(report["summary"]["complete"])
        self.assertFalse(report["scope"]["prototype_or_macro_replacement_equality"])
        self.assertTrue(report["scope"]["reviewed_native_callable_extensions"])
        self.assertFalse(report["scope"]["noncallable_abi"])
        self.assertFalse(report["scope"]["linkage_or_runtime"])
        aio_row = next(
            row
            for row in report["rows"]
            if row["header"] == "aio.h" and row["profile"] == "c11-strict"
        )
        self.assertEqual(aio_row["comparison"], "oracle-not-applicable")
        self.assertEqual(len(aio_row["candidate_visible"]), aio_row["candidate_callable_count"])
        self.assertTrue(aio_row["candidate_visible"])
        self.assertEqual(
            report["summary"]["oracle_not_applicable_candidate_visible_callable_count"],
            aio_row["candidate_callable_count"],
        )
        tgkill_rows = [
            row
            for row in report["rows"]
            if row["comparison"] == "candidate-only-reviewed-native-callable-extension"
        ]
        self.assertEqual(len(tgkill_rows), 28)
        self.assertTrue(
            all(
                row["candidate_only"] == [{"classification": "external", "name": "tgkill"}]
                and row["reference_only"] == []
                for row in tgkill_rows
            )
        )
        stdatomic_cxx_rows = [
            row
            for row in report["rows"]
            if row["header"] == "stdatomic.h" and row["profile"].startswith("cxx17")
        ]
        self.assertEqual(len(stdatomic_cxx_rows), 2)
        self.assertTrue(all(row["candidate_callable_count"] == 0 for row in stdatomic_cxx_rows))
        stdatomic_header = next(
            header
            for header in report["project_only_headers"]
            if header["path"] == "stdatomic.h"
        )
        self.assertEqual(stdatomic_header["provider_state"], "default-static")
        self.assertEqual(
            stdatomic_header["evidence"],
            [
                "include/stdatomic.h",
                "ISO C11 7.17",
                "compat/x86_64/atomic_addressable_abi_probe.c",
                "compat/x86_64/run_atomic_addressable_abi.sh",
            ],
        )
        runner = RUNNER.read_text(encoding="utf-8")
        for phrase in (
            "header_callable_inventory.py",
            "header_callable_visibility_matrix.py",
            "--check",
            "checked finite report",
        ):
            self.assertIn(phrase, runner)

    def test_unistd_and_sendfile_keep_the_exact_musl_callable_surface(self) -> None:
        """The process/file ownership repair cannot leave callable leakage."""
        checked = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        rows = {
            (row["header"], row["profile"]): row
            for row in checked["rows"]
        }
        profiles = (
            "c11-bsd",
            "c11-gnu",
            "c11-posix-2008",
            "c11-strict",
            "c11-xopen-700",
            "cxx17-gnu",
            "cxx17-strict",
        )
        for header in ("unistd.h", "sys/sendfile.h"):
            for profile in profiles:
                row = rows[(header, profile)]
                self.assertEqual(row["candidate_status"], "ok")
                self.assertEqual(row["reference_status"], "ok")
                self.assertEqual(row["comparison"], "matched")
                self.assertEqual(row["candidate_only"], [])
                self.assertEqual(row["reference_only"], [])
                self.assertEqual(
                    row["candidate_callable_count"] + len(row["scope_cut"]),
                    row["reference_callable_count"],
                )
                self.assertEqual(
                    row["matched_callable_count"],
                    row["candidate_callable_count"],
                )

    def test_build_report_uses_direct_consumer_visibility_and_keeps_red_rows_explicit(self) -> None:
        contract = MATRIX.MatrixContract(
            inventory=ROOT / "compat" / "x86_64" / "header_callable_inventory.json",
            public_headers=ROOT / "compat" / "x86_64" / "public_headers.txt",
            generated_report=ROOT / "compat" / "x86_64" / "generated" / "header_callable_visibility_matrix" / "report.json",
            profiles=("c11-gnu",),
            oracle_not_applicable={
                ("beta.h", "c11-gnu"): "synthetic pinned-oracle limitation",
            },
            project_only_headers=(
                MATRIX.ProjectOnlyHeader(
                    path="extension.h",
                    disposition="retained-reviewed-project-c-abi-extension",
                    declared_symbols=("extension_only",),
                ),
            ),
            callable_extension_contract=ROOT / "compat" / "x86_64" / "header_callable_extension_contract.toml",
            reviewed_callable_extensions=MATRIX.callable_extension_contract.CallableExtensionContract(
                profiles=("c11-gnu",),
                extensions=(),
            ),
        )
        inventory = {
            "schema": MATRIX.INVENTORY_SCHEMA,
            "profiles": [{"id": "c11-gnu"}],
            "profile_runs": [
                {"tree": "candidate", "header": "alpha.h", "profile": "c11-gnu", "status": "ok"},
                {"tree": "candidate", "header": "beta.h", "profile": "c11-gnu", "status": "ok"},
                {"tree": "candidate", "header": "extension.h", "profile": "c11-gnu", "status": "ok"},
                {"tree": "reference", "header": "alpha.h", "profile": "c11-gnu", "status": "ok"},
                {"tree": "reference", "header": "beta.h", "profile": "c11-gnu", "status": "oracle-not-applicable"},
            ],
            "callables": [
                {
                    "tree": "candidate",
                    "profile": "c11-gnu",
                    "classification": "external",
                    "name": "common",
                    "declaring_header": "bits/internal.h",
                    "visible_from_headers": ["alpha.h"],
                },
                {
                    "tree": "candidate",
                    "profile": "c11-gnu",
                    "classification": "macro",
                    "name": "candidate_only",
                    "visible_from_headers": ["alpha.h"],
                },
                {
                    "tree": "candidate",
                    "profile": "c11-gnu",
                    "classification": "external",
                    "name": "candidate_visible_only",
                    "visible_from_headers": ["beta.h"],
                },
                {
                    "tree": "reference",
                    "profile": "c11-gnu",
                    "classification": "external",
                    "name": "common",
                    "visible_from_headers": ["alpha.h"],
                },
                {
                    "tree": "reference",
                    "profile": "c11-gnu",
                    "classification": "inline",
                    "name": "reference_only",
                    "visible_from_headers": ["alpha.h"],
                },
                {
                    "tree": "candidate",
                    "profile": "c11-gnu",
                    "classification": "inline",
                    "name": "extension_only",
                    "visible_from_headers": ["extension.h"],
                },
            ],
        }

        report = MATRIX.build_report(
            contract=contract,
            inventory=inventory,
            pinned_headers=("alpha.h", "beta.h"),
            candidate_headers=("alpha.h", "beta.h", "extension.h"),
        )

        rows = {(row["header"], row["profile"]): row for row in report["rows"]}
        self.assertEqual(rows[("alpha.h", "c11-gnu")]["comparison"], "mismatch")
        self.assertEqual(
            rows[("alpha.h", "c11-gnu")]["candidate_only"],
            [{"classification": "macro", "name": "candidate_only"}],
        )
        self.assertEqual(
            rows[("alpha.h", "c11-gnu")]["reference_only"],
            [{"classification": "inline", "name": "reference_only"}],
        )
        self.assertEqual(rows[("beta.h", "c11-gnu")]["comparison"], "oracle-not-applicable")
        self.assertEqual(
            rows[("beta.h", "c11-gnu")]["candidate_visible"],
            [{"classification": "external", "name": "candidate_visible_only"}],
        )
        self.assertEqual(
            rows[("extension.h", "c11-gnu")]["comparison"],
            "candidate-only-reviewed-project-c-abi-extension",
        )
        self.assertEqual(report["summary"]["row_count"], 3)
        self.assertEqual(report["summary"]["comparable_row_count"], 1)
        self.assertEqual(report["summary"]["candidate_only_callable_count"], 1)
        self.assertEqual(
            report["summary"]["oracle_not_applicable_candidate_visible_callable_count"], 1
        )
        self.assertFalse(report["summary"]["complete"])

        stale_inventory = json.loads(json.dumps(inventory))
        stale_inventory["profile_runs"][-1]["status"] = "ok"
        with self.assertRaisesRegex(MATRIX.MatrixError, "oracle exception roster is stale"):
            MATRIX.build_report(
                contract=contract,
                inventory=stale_inventory,
                pinned_headers=("alpha.h", "beta.h"),
                candidate_headers=("alpha.h", "beta.h", "extension.h"),
            )

        stale_metadata_contract = replace(
            contract,
            project_only_headers=(
                replace(contract.project_only_headers[0], declared_symbols=("missing_symbol",)),
            ),
        )
        with self.assertRaisesRegex(MATRIX.MatrixError, "declared symbols are absent"):
            MATRIX.build_report(
                contract=stale_metadata_contract,
                inventory=inventory,
                pinned_headers=("alpha.h", "beta.h"),
                candidate_headers=("alpha.h", "beta.h", "extension.h"),
            )

    def test_recorded_scope_cuts_leave_the_matrix_without_counting_as_differences(self) -> None:
        import header_callable_disposition as disposition

        contract = MATRIX.MatrixContract(
            inventory=ROOT / "compat" / "x86_64" / "header_callable_inventory.json",
            public_headers=ROOT / "compat" / "x86_64" / "public_headers.txt",
            generated_report=ROOT / "compat" / "x86_64" / "generated" / "header_callable_visibility_matrix" / "report.json",
            profiles=("c11-gnu",),
            oracle_not_applicable={},
            project_only_headers=(),
            callable_extension_contract=ROOT / "compat" / "x86_64" / "header_callable_extension_contract.toml",
            reviewed_callable_extensions=MATRIX.callable_extension_contract.CallableExtensionContract(
                profiles=("c11-gnu",),
                extensions=(),
            ),
        )

        def unit(tree: str, name: str, header: str) -> dict[str, object]:
            return {
                "tree": tree,
                "profile": "c11-gnu",
                "classification": "external",
                "name": name,
                "visible_from_headers": [header],
            }

        inventory = {
            "schema": MATRIX.INVENTORY_SCHEMA,
            "profiles": [{"id": "c11-gnu"}],
            "profile_runs": [
                {"tree": "candidate", "header": "alpha.h", "profile": "c11-gnu", "status": "ok"},
                {"tree": "reference", "header": "alpha.h", "profile": "c11-gnu", "status": "ok"},
                {"tree": "reference", "header": "gamma.h", "profile": "c11-gnu", "status": "ok"},
            ],
            "callables": [
                unit("candidate", "kept", "alpha.h"),
                unit("reference", "kept", "alpha.h"),
                unit("reference", "cut_callable", "alpha.h"),
                unit("reference", "gamma_callable", "gamma.h"),
            ],
        }

        def record(headers: tuple[str, ...], members: tuple[str, ...]):
            return disposition.ScopeCutRecord(
                (
                    disposition.MissingReferenceDeclarationGroup(
                        identifier="synthetic-cut",
                        semantic_family="libc.headers-layouts",
                        resolution="scope-cut",
                        source_oracle="synthetic",
                        reason="synthetic",
                        headers=headers,
                        members=members,
                    ),
                )
            )

        def build(scope_cut, candidate=("alpha.h",), callables=None):
            return MATRIX.build_report(
                contract=contract,
                inventory={**inventory, "callables": callables or inventory["callables"]},
                pinned_headers=("alpha.h", "gamma.h"),
                candidate_headers=candidate,
                scope_cut=scope_cut,
            )

        report = build(record(("gamma.h",), ("cut_callable", "gamma_callable")))
        rows = {row["header"]: row for row in report["rows"]}
        self.assertEqual(rows["alpha.h"]["comparison"], "matched")
        self.assertEqual(rows["alpha.h"]["reference_only"], [])
        self.assertEqual(rows["alpha.h"]["scope_cut"], [{"classification": "external", "name": "cut_callable"}])
        self.assertEqual(rows["gamma.h"]["comparison"], "scope-cut")
        self.assertEqual(rows["gamma.h"]["scope_cut"], [{"classification": "external", "name": "gamma_callable"}])
        self.assertEqual(report["summary"]["matched_callable_count"], 1)
        self.assertEqual(report["summary"]["scope_cut_callable_count"], 2)
        self.assertEqual(report["summary"]["mismatch_row_count"], 0)
        self.assertEqual(report["summary"]["row_count"], 2)

        with self.assertRaisesRegex(MATRIX.MatrixError, "minus recorded cuts"):
            build(disposition.ScopeCutRecord())
        unrecorded = build(record(("gamma.h",), ("gamma_callable",)))
        alpha = next(row for row in unrecorded["rows"] if row["header"] == "alpha.h")
        self.assertEqual(alpha["comparison"], "mismatch")
        self.assertEqual(alpha["reference_only"], [{"classification": "external", "name": "cut_callable"}])
        with self.assertRaisesRegex(MATRIX.MatrixError, "still visible"):
            build(
                record(("gamma.h",), ("cut_callable", "gamma_callable")),
                callables=[*inventory["callables"], unit("candidate", "cut_callable", "alpha.h")],
            )

    def test_reviewed_native_callable_extension_keeps_exact_raw_rows(self) -> None:
        """A shared header exception cannot become a path-wide waiver."""

        extension_contract = MATRIX.callable_extension_contract.load_contract()
        extension = extension_contract.extensions[0]
        headers = extension.visible_from_headers
        profiles = extension_contract.profiles
        contract = MATRIX.MatrixContract(
            inventory=ROOT / "compat" / "x86_64" / "header_callable_inventory.json",
            public_headers=ROOT / "compat" / "x86_64" / "public_headers.txt",
            generated_report=ROOT / ".work" / "x86_64" / "header-callable-extension" / "synthetic-visibility.json",
            profiles=profiles,
            oracle_not_applicable={},
            project_only_headers=(),
            callable_extension_contract=ROOT
            / "compat"
            / "x86_64"
            / "header_callable_extension_contract.toml",
            reviewed_callable_extensions=extension_contract,
        )
        profile_runs = [
            {"tree": tree, "profile": profile, "header": header, "status": "ok"}
            for tree in ("candidate", "reference")
            for profile in profiles
            for header in headers
        ]
        target_records = [
            {
                "classification": extension.classification,
                "declaration_kind": extension.declaration_kind,
                "declaring_header": extension.header,
                "line": 275,
                "name": extension.name,
                "origin_resolution": "physical",
                "profile": profile,
                "storage_class": "extern",
                "tree": "candidate",
                "type": extension.signature,
                "visible_from_headers": list(headers),
            }
            for profile in extension.visible_profiles
        ]
        inventory = {
            "schema": MATRIX.INVENTORY_SCHEMA,
            "profiles": [{"id": profile} for profile in profiles],
            "profile_runs": profile_runs,
            "callables": target_records,
        }

        report = MATRIX.build_report(
            contract=contract,
            inventory=inventory,
            pinned_headers=headers,
            candidate_headers=headers,
        )

        reviewed_rows = [
            row
            for row in report["rows"]
            if row["comparison"]
            == "candidate-only-reviewed-native-callable-extension"
        ]
        self.assertEqual(len(reviewed_rows), 28)
        self.assertTrue(
            all(
                row["candidate_only"]
                == [{"classification": "external", "name": "tgkill"}]
                and row["reference_only"] == []
                for row in reviewed_rows
            )
        )
        self.assertEqual(report["summary"]["mismatch_row_count"], 0)
        self.assertEqual(
            report["summary"]["reviewed_native_callable_extension_callable_count"],
            28,
        )

        extra_raw_record = dict(target_records[0])
        extra_raw_record["name"] = "unreviewed"
        extra_raw_record["visible_from_headers"] = ["signal.h"]
        with self.assertRaisesRegex(MATRIX.MatrixError, "additional raw candidate-only"):
            MATRIX.build_report(
                contract=contract,
                inventory={**inventory, "callables": [*target_records, extra_raw_record]},
                pinned_headers=headers,
                candidate_headers=headers,
            )

    def test_statx_has_no_remaining_gnu_callable_visibility_gap(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        rows = {
            (row["header"], row["profile"]): row
            for row in report["rows"]
        }
        for header in ("sys/stat.h", "ftw.h"):
            for profile in ("c11-gnu", "cxx17-gnu", "cxx17-strict"):
                row = rows[(header, profile)]
                for field in ("candidate_only", "reference_only"):
                    self.assertNotIn(
                        {"classification": "external", "name": "statx"},
                        row[field],
                        f"{header}:{profile} retains a statx visibility gap",
                    )

    def test_sys_types_gnu_bsd_tail_stays_with_its_direct_owner(self) -> None:
        """The source-faithful types tail must not turn type consumers into umbrellas."""
        inventory = json.loads(CHECKED_INVENTORY.read_text(encoding="utf-8"))
        callables = inventory["callables"]
        assert isinstance(callables, list)

        for tree in ("candidate", "reference"):
            for profile in SYS_TYPES_GNU_BSD_TAIL_PROFILES:
                tail = {
                    (row["classification"], row["name"]): row
                    for row in callables
                    if row.get("tree") == tree
                    and row.get("profile") == profile
                    and (row.get("classification"), row.get("name"))
                    in SYS_TYPES_GNU_BSD_TAIL_CALLABLES
                    and "sys/types.h" in row.get("visible_from_headers", ())
                }
                self.assertEqual(
                    set(tail),
                    SYS_TYPES_GNU_BSD_TAIL_CALLABLES,
                    f"{tree}:{profile} no longer exposes the direct sys/types.h GNU/BSD tail",
                )
                for callable_id, row in tail.items():
                    leaked_roots = set(row["visible_from_headers"]) & SYS_TYPES_GNU_BSD_NON_OWNER_ROOTS
                    self.assertEqual(
                        leaked_roots,
                        set(),
                        f"{tree}:{profile}:{callable_id} leaked the sys/types.h tail into "
                        f"{sorted(leaked_roots)}",
                    )


if __name__ == "__main__":
    unittest.main()
