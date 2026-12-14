#!/usr/bin/env python3
"""Focused contracts for finite x86 header-callable ownership routing."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from collections import Counter
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "compat" / "x86_64" / "header_callable_disposition.py"
CHECKED_REPORT = ROOT / "compat" / "x86_64" / "header_callable_disposition.json"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


DISPOSITION = load_module("header_callable_disposition_test", SCRIPT)


class HeaderCallableDispositionTests(unittest.TestCase):
    def test_reviewed_native_callable_extension_provider_route_is_exact(self) -> None:
        """Provider routing is separate from the candidate-only header fact."""

        contract = DISPOSITION.load_contract()
        routes = DISPOSITION.reviewed_provider_routes(
            contract,
            candidate_external=("kill", "tgkill"),
            static_exports=("kill", "tgkill"),
            default_static=("kill", "tgkill"),
        )
        self.assertEqual(
            routes,
            [
                {
                    "candidate_external_present": True,
                    "header": "signal.h",
                    "name": "tgkill",
                    "provider_route": "default-static",
                }
            ],
        )
        with self.assertRaisesRegex(
            DISPOSITION.HeaderCallableDispositionError, "default static"
        ):
            DISPOSITION.reviewed_provider_routes(
                contract,
                candidate_external=("kill", "tgkill"),
                static_exports=("kill",),
                default_static=("kill",),
            )

    def test_rand_state_apis_are_owned_by_the_installed_runtime(self) -> None:
        primary = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))["primary_disposition"]
        owned = next(row for row in primary["declared_unverified_feature_archives"]
                     if row["id"] == "x86-owned-static-runtime")
        names = {"rand", "srand"}
        self.assertTrue(names <= set(owned["members"]))
        self.assertFalse(names & set(primary["default_static"]["members"]))
        deferred = {name for row in primary["deferred_owner_groups"] for name in row["members"]}
        self.assertFalse(names & deferred)
        self.assertFalse(names & deferred)

    def test_aio_additions_belong_to_the_owned_runtime(self) -> None:
        primary = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))["primary_disposition"]
        owned = next(row for row in primary["declared_unverified_feature_archives"]
                     if row["id"] == "x86-owned-static-runtime")
        names = {"aio_cancel", "aio_fsync", "aio_read", "aio_return",
                 "aio_suspend", "aio_write", "lio_listio"}
        self.assertTrue(names <= set(owned["members"]))
        self.assertFalse(names & set(primary["default_static"]["members"]))
        self.assertFalse(names & {name for row in primary["deferred_owner_groups"]
                                  for name in row["members"]})
        self.assertIn("aio_error", primary["default_static"]["members"])

    def test_account_file_callables_belong_to_the_owned_runtime_provider(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        primary = report["primary_disposition"]
        owned = next(row for row in primary["declared_unverified_feature_archives"]
                     if row["id"] == "x86-owned-static-runtime")
        names = {"endspent", "fgetspent", "getspent",
                 "getspnam", "getspnam_r", "lckpwdf", "putspent",
                 "setspent", "ulckpwdf"}
        self.assertTrue(names <= set(owned["members"]))
        self.assertFalse(names & set(primary["default_static"]["members"]))
        self.assertFalse(names & {name for row in primary["deferred_owner_groups"]
                                  for name in row["members"]})

    def test_priority_ceiling_attributes_are_declared_without_an_oracle_provider(self) -> None:
        contract = DISPOSITION.load_contract()
        for name in ("pthread_mutexattr_getprioceiling", "pthread_mutexattr_setprioceiling"):
            with self.subTest(name=name):
                owners = [group for group in contract.deferred_owner_groups if name in group.members]
                self.assertEqual(len(owners), 1)
                self.assertEqual(owners[0].resolution, "oracle-declared-no-provider")
                self.assertEqual(owners[0].linkage_owner_family, "libc.c-abi-compat")

    def test_checked_report_routes_every_current_external_without_claiming_linkage(self) -> None:
        contract = DISPOSITION.load_contract()
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))

        DISPOSITION.validate_checked_report(report, contract)

        summary = report["summary"]
        primary = report["primary_disposition"]
        verified = primary["verified_feature_archives"]
        planned = primary["declared_unverified_feature_archives"]
        deferred = primary["deferred_owner_groups"]
        provider_counts = {
            "candidate_external_callable_count": sum(
                (
                    len(primary["default_static"]["members"]),
                    sum(len(row["members"]) for row in verified),
                    sum(len(row["members"]) for row in planned),
                    sum(len(row["members"]) for row in deferred),
                )
            ),
            "default_static_callable_count": len(primary["default_static"]["members"]),
            "verified_feature_callable_count": sum(len(row["members"]) for row in verified),
            "declared_unverified_feature_callable_count": sum(
                len(row["members"]) for row in planned
            ),
            "unprovided_callable_count": sum(len(row["members"]) for row in deferred),
        }
        for field, expected in provider_counts.items():
            self.assertEqual(summary[field], expected)
        self.assertEqual(
            summary["deferred_resolution_counts"],
            dict(
                sorted(
                    Counter(
                        row["resolution"]
                        for row in deferred
                        for _member in row["members"]
                    ).items()
                )
            ),
        )
        self.assertEqual(
            sum(summary["deferred_resolution_counts"].values()),
            summary["unprovided_callable_count"],
        )
        self.assertEqual(summary["undispositioned_candidate_callable_count"], 0)
        scope_cut = DISPOSITION.load_scope_cut_record()
        self.assertEqual(summary["missing_reference_declaration_name_count"], len(scope_cut.callables))
        self.assertEqual(summary["missing_reference_declaration_record_count"] == 0, not scope_cut.callables)
        self.assertEqual(summary["undispositioned_missing_reference_name_count"], 0)
        self.assertTrue(summary["missing_reference_declaration_routing_complete"])
        self.assertTrue(summary["header_ownership_routing_complete"])
        self.assertFalse(summary["header_declaration_parity_complete"])
        self.assertFalse(summary["final_provider_archive_closure_complete"])
        self.assertEqual(
            report["reviewed_callable_extension_provider_routes"],
            [
                {
                    "candidate_external_present": True,
                    "header": "signal.h",
                    "name": "tgkill",
                    "provider_route": "default-static",
                }
            ],
        )
        self.assertEqual(
            summary["reviewed_native_callable_extension_provider_route_count"], 1
        )

    def test_classic_netdb_names_have_the_planned_owned_static_provider(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        names = {"gethostbyaddr", "gethostbyaddr_r", "gethostbyname", "gethostbyname2",
                 "gethostbyname2_r", "gethostbyname_r", "gethostent", "getnetbyaddr",
                 "getnetbyname", "getnetent", "getservbyname", "getservbyname_r",
                 "getservbyport", "getservbyport_r", "herror"}
        providers = {row["id"]: set(row["members"])
                     for row in report["primary_disposition"]["declared_unverified_feature_archives"]}
        deferred = {name for row in report["primary_disposition"]["deferred_owner_groups"]
                    for name in row["members"]}
        self.assertTrue(names <= providers["x86-owned-static-runtime"])
        self.assertFalse(names & deferred)

    def test_inverse_trig_names_are_planned_owned_static_not_deferred(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        inverse_trig = {"asin", "acos", "atan", "atan2", "asinf", "acosf", "atanf", "atan2f"}

        self.assertTrue(inverse_trig <= providers["x86-owned-static-runtime"])
        self.assertFalse(inverse_trig & deferred)

    def test_scalar_math_completion_is_planned_owned_static_not_deferred(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        scalar_math = {"fma", "fmaf", "hypot", "hypotf", "log1p", "log1pf"}

        self.assertTrue(scalar_math <= providers["x86-owned-static-runtime"])
        self.assertFalse(scalar_math & deferred)

    def test_owned_vm_mechanisms_are_planned_owned_static_not_deferred(self) -> None:
        """The installed product owns this four-entry ABI slice together."""
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        owned_vm = {"brk", "mremap", "remap_file_pages", "sbrk"}

        self.assertTrue(owned_vm <= providers["x86-owned-static-runtime"])
        self.assertFalse(owned_vm & deferred)

    def test_owned_group_callables_are_planned_owned_static_not_deferred(self) -> None:
        """The local conventional-file ABI is one selected product provider."""
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        owned_group = {
            "endgrent",
            "fgetgrent",
            "getgrent",
            "getgrgid",
            "getgrgid_r",
            "getgrnam",
            "getgrnam_r",
            "getgrouplist",
            "initgroups",
            "putgrent",
            "setgrent",
        }

        self.assertTrue(owned_group <= providers["x86-owned-static-runtime"])
        self.assertFalse(owned_group & deferred)

    def test_memory_stream_and_cookie_names_are_planned_owned_static_not_deferred(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        stream_backend = {"fmemopen", "open_memstream", "fopencookie"}

        self.assertTrue(stream_backend <= providers["x86-owned-static-runtime"])
        self.assertFalse(stream_backend & deferred)

    def test_owned_process_stream_and_shell_names_are_planned_owned_static_not_deferred(self) -> None:
        """Keep the selected popen/pclose/system source beneath its aggregate owner."""
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        process_streams = {"pclose", "popen", "system"}

        self.assertTrue(process_streams <= providers["x86-owned-static-runtime"])
        self.assertFalse(process_streams & deferred)

    def test_integrated_owned_component_providers_are_not_deferred(self) -> None:
        """Keep installed implementation ownership distinct from family qualification."""
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        components = {
            "pthread scheduling": {
                "pthread_getattr_default_np", "pthread_getschedparam",
                "pthread_setattr_default_np", "pthread_setschedparam", "pthread_setschedprio",
            },
            "process creation": {"clone", "daemon", "vfork"},
            "syslog": {"closelog", "openlog", "setlogmask", "syslog", "vsyslog"},
            "assert": {"__assert_fail"},
            "Linux control": {
                "acct", "capget", "capset", "delete_module", "init_module",
                "klogctl", "process_vm_readv",
                "process_vm_writev", "ptrace", "quotactl", "reboot", "setns",
                "swapoff", "swapon", "unshare",
            },
        }
        for component, names in components.items():
            with self.subTest(component=component):
                self.assertTrue(names <= providers["x86-owned-static-runtime"])
                self.assertFalse(names & deferred)

    def test_pty_and_error_reporting_names_are_planned_owned_static_not_deferred(self) -> None:
        """Keep PTY and error reporting beneath the selected aggregate."""
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        error_reporting = {
            "err", "errx", "perror", "verr", "verrx", "vwarn", "vwarnx", "warn", "warnx",
            "posix_openpt", "ptsname_r", "ptsname", "openpty", "login_tty", "forkpty", "ttyname", "tcgetsid",
        }

        self.assertTrue(error_reporting <= providers["x86-owned-static-runtime"])
        self.assertFalse(error_reporting & deferred)

    def test_owned_wide_and_stdio_extension_names_are_planned_owned_static_not_deferred(self) -> None:
        """Route the composed wide/FILE source surface without claiming the family closed."""
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        owned_wide_streams = {
            "fgetwc",
            "fgetwc_unlocked",
            "fgetws",
            "fgetws_unlocked",
            "fputwc",
            "fputwc_unlocked",
            "fputws",
            "fputws_unlocked",
            "fwide",
            "getwc",
            "getwc_unlocked",
            "getwchar",
            "getwchar_unlocked",
            "putwc",
            "putwc_unlocked",
            "putwchar",
            "putwchar_unlocked",
            "ungetwc",
        }
        owned_wide_format = {
            "fwprintf",
            "fwscanf",
            "swprintf",
            "swscanf",
            "vfwprintf",
            "vfwscanf",
            "vswprintf",
            "vswscanf",
            "vwprintf",
            "vwscanf",
            "wprintf",
            "wscanf",
        }
        owned_stdio_extensions = {
            "__fpending",
            "__fpurge",
            "__freadahead",
            "__freadptr",
            "__freadptrinc",
            "__fwriting",
            "_flushlbf",
            "fgetln",
            "gets",
            "getw",
            "putw",
            "setbuf",
            "setbuffer",
            "setlinebuf",
            "clearerr_unlocked",
            "fflush_unlocked",
            "fgets_unlocked",
            "fputs_unlocked",
        }
        owned_stream_surface = owned_wide_streams | owned_wide_format | owned_stdio_extensions | {
            "open_wmemstream"
        }

        self.assertEqual(len(owned_stream_surface), 49)
        self.assertTrue(owned_stream_surface <= providers["x86-owned-static-runtime"])
        self.assertFalse(owned_stream_surface & deferred)
        self.assertFalse(
            {"feof_unlocked", "ferror_unlocked", "fileno_unlocked"} & providers["x86-owned-static-runtime"]
        )
        self.assertTrue(
            {"feof_unlocked", "ferror_unlocked", "fileno_unlocked"}
            <= set(report["primary_disposition"]["default_static"]["members"])
        )

    def test_pattern_names_are_planned_owned_static_not_deferred(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        pattern = {"fnmatch", "glob", "globfree"}

        self.assertTrue(pattern <= providers["x86-owned-static-runtime"])
        self.assertFalse(pattern & deferred)
        self.assertFalse(
            pattern & set(report["primary_disposition"]["default_static"]["members"])
        )

    def test_owned_unix_mechanisms_are_planned_owned_static_not_deferred(self) -> None:
        """The source-mapped Linux/filesystem/terminal block has one provider."""
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        unix_mechanisms = {
            "get_current_dir_name",
            "isastream",
            "mount",
            "tcdrain",
            "umount",
            "umount2",
            "vhangup",
            "vmsplice",
        }

        self.assertTrue(unix_mechanisms <= providers["x86-owned-static-runtime"])
        self.assertFalse(unix_mechanisms & deferred)

    def test_owned_filesystem_mechanisms_are_planned_owned_static_providers(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))

        filesystem_mechanisms = {
            "fallocate",
            "fchmodat",
            "fchown",
            "fchownat",
            "lockf",
            "mknod",
            "mknodat",
            "preadv2",
            "pwritev2",
            "renameat",
            "statx",
            "symlinkat",
        }
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        self.assertTrue(filesystem_mechanisms <= providers["x86-owned-static-runtime"])
        self.assertFalse(filesystem_mechanisms & deferred)
        self.assertFalse(filesystem_mechanisms & DISPOSITION.load_scope_cut_record().callables)
        self.assertFalse(
            filesystem_mechanisms
            & set(report["primary_disposition"]["default_static"]["members"])
        )
        self.assertIn("lchmod", report["primary_disposition"]["default_static"]["members"])

    def test_owned_quick_exit_is_a_planned_owned_static_provider(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: set(row["members"])
            for row in report["primary_disposition"]["declared_unverified_feature_archives"]
        }
        deferred = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        quick_exit = {"at_quick_exit", "quick_exit"}

        self.assertTrue(quick_exit <= providers["x86-owned-static-runtime"])
        self.assertFalse(quick_exit & deferred)

    def test_folded_process_exec_is_default_static(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        default_static = set(report["primary_disposition"]["default_static"]["members"])
        verified = {
            row["id"]: row
            for row in report["primary_disposition"]["verified_feature_archives"]
        }
        deferred_members = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        self.assertTrue(
            {"execl", "execv", "execve", "execvp", "execvpe", "fexecve"}
            <= default_static
        )
        self.assertNotIn("x86-process-exec", verified)
        self.assertFalse(
            {"execve", "fexecve"} & deferred_members
        )

    def test_temporary_names_are_verified_opt_in_providers_not_deferred_defaults(
        self,
    ) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: row
            for row in report["primary_disposition"]["verified_feature_archives"]
        }
        temporary_names = providers["x86-temporary-names"]
        self.assertEqual(temporary_names["members"], ["tempnam", "tmpnam"])
        deferred_members = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        self.assertNotIn("tempnam", deferred_members)
        self.assertNotIn("tmpnam", deferred_members)

    def test_spawn_file_actions_are_verified_opt_in_providers_not_deferred_defaults(
        self,
    ) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        providers = {
            row["id"]: row
            for row in report["primary_disposition"]["verified_feature_archives"]
        }
        actions = providers["x86-posix-spawn-file-actions"]
        self.assertEqual(
            actions["members"],
            [
                "posix_spawn_file_actions_addchdir_np",
                "posix_spawn_file_actions_addclose",
                "posix_spawn_file_actions_adddup2",
                "posix_spawn_file_actions_addfchdir_np",
                "posix_spawn_file_actions_addopen",
                "posix_spawn_file_actions_destroy",
            ],
        )
        deferred_members = {
            member
            for row in report["primary_disposition"]["deferred_owner_groups"]
            for member in row["members"]
        }
        self.assertFalse(set(actions["members"]) & deferred_members)

    def test_structural_dispositions_and_atomic_providers_stay_distinct(self) -> None:
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        deferred = {
            row["id"]: row
            for row in report["primary_disposition"]["deferred_owner_groups"]
        }

        self.assertEqual(
            deferred["x86-header-callable-builtin-v1"]["resolution"],
            "compiler-builtin",
        )
        self.assertEqual(
            deferred["x86-header-callable-consumer-supplied-v1"]["resolution"],
            "consumer-supplied",
        )
        self.assertEqual(
            deferred["x86-header-callable-oracle-no-provider-v1"]["resolution"],
            "oracle-declared-no-provider",
        )
        self.assertNotIn("x86-header-callable-atomic-policy-v1", deferred)
        self.assertIn("alloca", deferred["x86-header-callable-builtin-v1"]["members"])
        self.assertIn(
            "seqbuf_dump",
            deferred["x86-header-callable-consumer-supplied-v1"]["members"],
        )
        self.assertNotIn(
            "tgkill",
            deferred["x86-header-callable-oracle-no-provider-v1"]["members"],
        )
        default_static = report["primary_disposition"]["default_static"]["members"]
        for symbol in (
            "atomic_flag_clear",
            "atomic_flag_clear_explicit",
            "atomic_flag_test_and_set",
            "atomic_flag_test_and_set_explicit",
            "atomic_signal_fence",
            "atomic_thread_fence",
        ):
            self.assertIn(symbol, default_static)

    def test_cut_headers_move_their_matched_rows_to_the_scope_cut_comparison(self) -> None:
        group = DISPOSITION.MissingReferenceDeclarationGroup(
            identifier="scope-cut-example",
            semantic_family="libc.c-abi-compat",
            resolution="scope-cut",
            source_oracle="Pinned musl 1.2.6 example.h",
            reason="No consumer references the entry points.",
            headers=("example.h",),
            members=("example_call",),
        )
        record = DISPOSITION.ScopeCutRecord((group,))
        baseline = {"matched": 1252, "oracle-not-applicable": 1}

        self.assertEqual(
            record.comparison_counts(baseline, 7),
            {"matched": 1245, "oracle-not-applicable": 1, "scope-cut": 7},
        )
        self.assertEqual(DISPOSITION.ScopeCutRecord().comparison_counts(baseline, 7), baseline)
        with self.assertRaises(DISPOSITION.HeaderCallableDispositionError):
            record.comparison_counts({"matched": 6}, 7)

    def test_retained_public_headers_accept_a_recorded_cut_and_reject_an_unrecorded_one(self) -> None:
        group = DISPOSITION.MissingReferenceDeclarationGroup(
            identifier="scope-cut-example",
            semantic_family="libc.c-abi-compat",
            resolution="scope-cut",
            source_oracle="Pinned musl 1.2.6 example.h",
            reason="No consumer references the entry points.",
            headers=("example.h",),
            members=("example_call",),
        )
        recorded = DISPOSITION.ScopeCutRecord((group,))
        pinned = ("a.h", "b.h", "example.h")

        self.assertEqual(
            DISPOSITION.retained_public_headers(pinned, ("a.h", "b.h", "project-only.h"), recorded),
            ("a.h", "b.h"),
        )
        self.assertEqual(
            DISPOSITION.retained_public_headers(pinned, pinned, DISPOSITION.ScopeCutRecord()),
            pinned,
        )
        with self.assertRaisesRegex(DISPOSITION.HeaderCallableDispositionError, "no recorded scope cut"):
            DISPOSITION.retained_public_headers(pinned, ("a.h", "b.h"), DISPOSITION.ScopeCutRecord())
        with self.assertRaisesRegex(DISPOSITION.HeaderCallableDispositionError, "still in the project tree"):
            DISPOSITION.retained_public_headers(pinned, pinned, recorded)
        with self.assertRaisesRegex(DISPOSITION.HeaderCallableDispositionError, "not pinned public headers"):
            DISPOSITION.retained_public_headers(("a.h",), ("a.h",), recorded)

    @staticmethod
    def declaration_group(**overrides: object) -> dict[str, object]:
        raw: dict[str, object] = {
            "id": "scope-cut-example",
            "semantic_family": "libc.c-abi-compat",
            "resolution": "scope-cut",
            "source_oracle": "Pinned musl 1.2.6 example.h",
            "reason": "No consumer references the declarations.",
            "headers": [],
            "members": ["example_call"],
            "declarations": [
                {"kind": "record", "name": "example_data"},
                {"kind": "typedef", "name": "EXAMPLE"},
            ],
        }
        raw.update(overrides)
        return raw

    def test_declaration_cuts_cover_exactly_the_recorded_non_callable_facts(self) -> None:
        record = DISPOSITION.ScopeCutRecord(
            DISPOSITION.missing_reference_groups([self.declaration_group()], None)
        )

        self.assertEqual(
            record.declarations, frozenset({("record", "example_data"), ("typedef", "EXAMPLE")})
        )
        self.assertTrue(record.covers_fact("typedef", "EXAMPLE"))
        self.assertTrue(record.covers_fact("record", "example_data"))
        self.assertTrue(record.covers_fact("function", "example_call"))
        self.assertFalse(record.covers_fact("typedef", "example_data"), "the kind is part of the identity")
        self.assertFalse(record.covers_fact("typedef", "OTHER"), "an unrecorded declaration stays retained")
        self.assertFalse(record.covers_fact("record", "example_call"), "a callable name cuts only callable kinds")
        self.assertTrue(record.covers_record("example_data", None))
        self.assertFalse(record.covers_record("other_data", None))
        self.assertTrue(record.covers_record(None, "EXAMPLE"), "an anonymous record is cut by the typedef naming it")
        self.assertFalse(record.covers_record("other_data", "EXAMPLE"), "a named record needs its own record cut")
        self.assertEqual(
            record.groups[0].as_report()["declarations"],
            [{"kind": "record", "name": "example_data"}, {"kind": "typedef", "name": "EXAMPLE"}],
        )

    def test_private_exports_are_recorded_sorted_and_reported(self) -> None:
        parse = DISPOSITION.missing_reference_groups
        group = parse([self.declaration_group(private_exports=["__example_a", "__example_b"])], None)[0]
        self.assertEqual(DISPOSITION.ScopeCutRecord((group,)).private_exports, frozenset({"__example_a", "__example_b"}))
        self.assertEqual(group.as_report()["private_exports"], ["__example_a", "__example_b"])
        self.assertEqual(parse([self.declaration_group()], None)[0].private_exports, ())
        with self.assertRaisesRegex(DISPOSITION.HeaderCallableDispositionError, "sorted"):
            parse([self.declaration_group(private_exports=["__example_b", "__example_a"])], None)

    def test_macro_members_are_cut_callables_but_not_external_functions(self) -> None:
        parse = DISPOSITION.missing_reference_groups
        group = parse([self.declaration_group(members=["EXAMPLE_PUT", "example_call"], macro_members=["EXAMPLE_PUT"])], None)[0]
        record = DISPOSITION.ScopeCutRecord((group,))
        self.assertEqual(record.callables, frozenset({"EXAMPLE_PUT", "example_call"}))
        self.assertEqual(record.external_callables, frozenset({"example_call"}))
        self.assertEqual(group.as_report()["macro_members"], ["EXAMPLE_PUT"])
        self.assertEqual(parse([self.declaration_group()], None)[0].macro_members, ())
        with self.assertRaisesRegex(DISPOSITION.HeaderCallableDispositionError, "must be members"):
            parse([self.declaration_group(macro_members=["EXAMPLE_OTHER"])], None)

    def test_missing_reference_names_include_cut_function_like_macros(self) -> None:
        def row(name: str, reference: str, kind: str, **overrides: str) -> dict[str, str]:
            return {
                "name": name,
                "tree": "comparison",
                "classification": "missing",
                "reference_classification": reference,
                "declaration_kind": kind,
                **overrides,
            }

        inventory = {
            "callables": [
                row("example_put", "external", "function"),
                row("EXAMPLE_PUT", "macro", "macro"),
                row("example_kept", "external", "function", classification="matched"),
            ]
        }
        records, names = DISPOSITION.missing_reference_records(inventory)
        self.assertEqual(names, ["EXAMPLE_PUT", "example_put"])
        self.assertEqual(len(records), 2)
        inventory["callables"][1]["declaration_kind"] = "function"
        with self.assertRaisesRegex(DISPOSITION.HeaderCallableDispositionError, "kind drifted"):
            DISPOSITION.missing_reference_records(inventory)

    def test_declaration_cuts_reject_an_unreviewable_record(self) -> None:
        parse = DISPOSITION.missing_reference_groups
        declarations = self.declaration_group()["declarations"]

        self.assertEqual(parse([self.declaration_group(members=["example_call"], declarations=[])], None)[0].declarations, ())
        group = parse([self.declaration_group(members=[], declarations=declarations)], None)[0]
        self.assertEqual((group.members, len(group.declarations)), ((), 2), "a declaration-only cut needs no callable")
        for label, overrides, message in (
            ("a cut with nothing to remove", {"members": [], "declarations": []}, "must not be empty"),
            ("unsorted declarations", {"declarations": list(reversed(declarations))}, "sorted by kind then name"),
            ("repeated declarations", {"declarations": [declarations[0], declarations[0]]}, "duplicates"),
            ("a callable recorded as a declaration", {"declarations": [{"kind": "function", "name": "example_call"}]}, "callables go in members"),
            ("an unknown kind", {"declarations": [{"kind": "label", "name": "EXAMPLE"}]}, "kind must be one of"),
            ("a non-identifier name", {"declarations": [{"kind": "typedef", "name": "not an identifier"}]}, "not a C identifier"),
            ("an extra key", {"declarations": [{"kind": "typedef", "name": "EXAMPLE", "header": "a.h"}]}, "kind and name"),
        ):
            with self.subTest(label), self.assertRaisesRegex(DISPOSITION.HeaderCallableDispositionError, message):
                parse([self.declaration_group(**overrides)], None)
        repeated = [self.declaration_group(), self.declaration_group(id="scope-cut-other", members=["other_call"])]
        with self.assertRaisesRegex(DISPOSITION.HeaderCallableDispositionError, "repeat a removed declaration"):
            parse(repeated, None)

    def test_zero_missing_reference_names_do_not_complete_header_declaration_parity(self) -> None:
        contract = DISPOSITION.load_contract()
        inventory = json.loads(contract.callable_inventory.read_text(encoding="utf-8"))
        callables = inventory["callables"]
        assert isinstance(callables, list)
        inventory["callables"] = [
            row
            for row in callables
            if not (
                isinstance(row, dict)
                and row.get("classification") == "missing"
                and row.get("reference_classification") in {"external", "macro"}
            )
        ]

        with TemporaryDirectory() as temporary:
            fixture = Path(temporary) / "no-missing-reference-names.json"
            fixture.write_text(json.dumps(inventory), encoding="utf-8")
            no_missing_contract = replace(
                contract,
                callable_inventory=fixture,
                missing_reference_declaration_groups=(),
            )
            report = DISPOSITION.build_report(no_missing_contract)

        summary = report["summary"]
        self.assertEqual(summary["missing_reference_declaration_name_count"], 0)
        self.assertTrue(summary["missing_reference_declaration_routing_complete"])
        self.assertFalse(summary["header_declaration_parity_complete"])

    def test_checked_report_rejects_an_omitted_deferred_name(self) -> None:
        contract = DISPOSITION.load_contract()
        report = json.loads(CHECKED_REPORT.read_text(encoding="utf-8"))
        deferred = report["primary_disposition"]["deferred_owner_groups"]
        assert isinstance(deferred, list)
        first = deferred[0]
        assert isinstance(first, dict)
        members = first["members"]
        assert isinstance(members, list)
        members.pop()

        with self.assertRaisesRegex(
            DISPOSITION.HeaderCallableDispositionError,
            "stale or malformed",
        ):
            DISPOSITION.validate_checked_report(report, contract)


if __name__ == "__main__":
    unittest.main()
