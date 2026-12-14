#!/usr/bin/env python3
"""Contracts for the installed owned-syslog family witness."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

TEST_ENVIRONMENT = "linux-x86_64"


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat" / "x86_64" / "run_owned_syslog.sh"
EVIDENCE_MODULE = ROOT / "compat" / "x86_64" / "owned_syslog_evidence.py"


class OwnedSyslogTests(unittest.TestCase):
    def assert_replay_parser_usage(self, *arguments: str) -> None:
        scratch = ROOT / ".work" / "x86_64" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="owned-syslog-parser.", dir=scratch
        ) as temporary:
            tools = Path(temporary) / "tools"
            tools.mkdir()
            python = tools / "python3"
            python.write_text("#!/bin/sh\nexit 79\n", encoding="utf-8")
            python.chmod(0o755)
            result = subprocess.run(
                ["bash", str(RUNNER), *arguments],
                cwd=ROOT,
                env={**os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"},
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(
            result.stderr,
            f"usage: {RUNNER} [--static-sysroot STATIC_SYSROOT] [DYNAMIC_SYSROOT]\n",
        )

    def test_replay_parser_rejects_ambiguous_product_paths(self) -> None:
        for label, arguments in (
            ("missing static", ("--static-sysroot",)),
            ("empty static", ("--static-sysroot", "")),
            ("empty dynamic", ("",)),
            ("option static", ("--static-sysroot", "--not-a-sysroot")),
            ("short option static", ("--static-sysroot", "-e")),
            ("option dynamic", ("--not-a-sysroot",)),
            ("short option dynamic", ("-e",)),
            ("duplicate static", ("--static-sysroot", "/one", "--static-sysroot", "/two")),
            ("duplicate dynamic", ("/one", "/two")),
        ):
            with self.subTest(label=label):
                self.assert_replay_parser_usage(*arguments)

    def test_one_installed_driver_object_binds_every_link_receipt(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        evidence = EVIDENCE_MODULE.read_text(encoding="utf-8")
        link_product = runner.split("link_product() {", 1)[1].split("\n}\n", 1)[0]

        self.assertIn('"$installed/bin/crabc-cc-dynamic" --dynamic-pie', runner)
        self.assertIn('"$work/workload.o"', runner)
        self.assertIn('"$oracle_cc" -static', runner)
        self.assertNotIn('-c "$probe"', link_product)
        self.assertIn("capture-header-translation", runner)
        self.assertIn("shared.compiler()", evidence)
        self.assertIn("contract.clean_environment()", evidence)
        self.assertIn('"source_translation_command"', evidence)
        self.assertIn('"selected_path"', evidence)
        self.assertIn("R_X86_64_(32|32S)", runner)
        self.assertIn("owned_posix_product_evidence", runner)
        self.assertIn("validate_link", runner)
        self.assertIn("workload-object-binding.json", runner)
        self.assertIn("oracle-kernel-$scenario.status", runner)
        self.assertIn("provided static/static-PIE plus provided dynamic", runner)

    @unittest.skipUnless(
        Path("/opt/musl-1.2.6/.crabc-oracle").is_file(),
        "requires the pinned native image",
    )
    def test_static_authority_rejects_unselected_weak_vsyslog(self) -> None:
        compiler, linker, archiver = (
            shutil.which("cc"),
            shutil.which("mold"),
            shutil.which("ar"),
        )
        if compiler is None or linker is None or archiver is None:
            self.skipTest("native compiler, mold, and ar are required")
        scratch = ROOT / ".work" / "x86_64" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="owned-syslog-static-authority.", dir=scratch
        ) as temporary:
            root = Path(temporary)
            start_source = root / "start.s"
            weak_source = root / "weak.s"
            strong_source = root / "strong.s"
            start_object = root / "start.o"
            weak_object = root / "weak.o"
            strong_object = root / "strong.o"
            archive = root / "libc.a"
            executable = root / "probe"
            link_map = root / "link.map"
            start_source.write_text(
                ".text\n.globl _start\n.type _start,@function\n_start:\n"
                "call vsyslog\nmov $60,%eax\nxor %edi,%edi\nsyscall\n"
                ".size _start,.-_start\n",
                encoding="utf-8",
            )
            weak_source.write_text(
                ".text\n.weak vsyslog\n.type vsyslog,@function\nvsyslog:\n"
                "ret\n.size vsyslog,.-vsyslog\n",
                encoding="utf-8",
            )
            strong_source.write_text(
                ".text\n.globl vsyslog\n.type vsyslog,@function\nvsyslog:\n"
                "ret\n.size vsyslog,.-vsyslog\n",
                encoding="utf-8",
            )
            for source, target in (
                (start_source, start_object),
                (weak_source, weak_object),
                (strong_source, strong_object),
            ):
                subprocess.run(
                    [compiler, "-c", str(source), "-o", str(target)],
                    check=True,
                    capture_output=True,
                )
            subprocess.run(
                [archiver, "rcs", str(archive), str(weak_object)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    linker,
                    "-static",
                    "-e",
                    "_start",
                    "-Map=" + str(link_map),
                    str(start_object),
                    str(strong_object),
                    str(archive),
                    "-o",
                    str(executable),
                ],
                check=True,
                capture_output=True,
            )

            sys.path.insert(0, str(ROOT / "compat" / "x86_64"))
            from owned_static_link_authority import (
                StaticFunctionContract,
                StaticLinkAuthorityError,
                require_static_functions,
            )
            from owned_syscall_alias_authority import archive_members

            weak_member = dict(archive_members(archive.read_bytes()))["weak.o"]
            owner = f"{archive}(weak.o)"
            with self.assertRaisesRegex(
                StaticLinkAuthorityError, "wrong selected object/archive"
            ):
                require_static_functions(
                    link_map,
                    executable,
                    {
                        str(start_object): start_object,
                        str(strong_object): strong_object,
                        owner: weak_member,
                    },
                    [
                        StaticFunctionContract(
                            "vsyslog", owner, "WEAK", "DEFAULT", "LOCAL", "DEFAULT"
                        )
                    ],
                )

    def test_relocation_audit_captures_before_matching_to_survive_sigpipe(self) -> None:
        """A matching grep can close a pipe before a large readelf stream ends."""
        scratch = ROOT / ".work" / "x86_64" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="owned-syslog-relocations.", dir=scratch
        ) as temporary:
            root = Path(temporary)
            readelf = root / "readelf"
            readelf.write_text(
                "#!/usr/bin/python3\n"
                "import sys\n"
                "sys.stdout.write('0000000000000000 R_X86_64_32 forbidden\\n')\n"
                "sys.stdout.write('filler\\n' * 1000000)\n",
                encoding="utf-8",
            )
            readelf.chmod(0o755)
            pipeline = subprocess.run(
                [
                    "bash",
                    "-o",
                    "pipefail",
                    "-c",
                    f'"{readelf}" -rW ignored | grep -Eq "R_X86_64_(32|32S)"',
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(pipeline.returncode, 0)

            report = root / "relocations"
            with report.open("w", encoding="utf-8") as stream:
                subprocess.run(
                    [str(readelf), "-rW", "ignored"],
                    stdout=stream,
                    check=True,
                )
            found = subprocess.run(
                ["grep", "-Eq", "R_X86_64_(32|32S)", str(report)],
                check=False,
            )
            self.assertEqual(found.returncode, 0)

        runner = RUNNER.read_text(encoding="utf-8")
        self.assertIn(
            'readelf -rW "$work/workload.o" >"$work/workload.relocations"',
            runner,
        )
        self.assertIn(
            'grep -Eq \'R_X86_64_(32|32S)\' "$work/workload.relocations"',
            runner,
        )
        self.assertNotIn('readelf -rW "$work/workload.o" | grep', runner)

    def test_workload_binding_rejects_boolean_schema(self) -> None:
        """JSON booleans must not pass the integer binding schema comparison."""
        import importlib.util

        specification = importlib.util.spec_from_file_location(
            "owned_syslog_evidence_test", EVIDENCE_MODULE
        )
        assert specification is not None and specification.loader is not None
        evidence = importlib.util.module_from_spec(specification)
        sys.modules[specification.name] = evidence
        specification.loader.exec_module(evidence)

        scratch = ROOT / ".work" / "x86_64" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="owned-syslog-binding.", dir=scratch
        ) as temporary:
            root = Path(temporary)
            source = root / "probe.c"
            workload = root / "workload.o"
            relocation_report = root / "workload.relocations"
            translation = root / "installed-header-translation.json"
            identity = root / "link-evidence.json"
            binding = root / "workload-object-binding.json"
            source.write_bytes(b"owned syslog source\n")
            workload.write_bytes(b"one installed object\n")
            relocation_report.write_bytes(b"There are no relocations in this file.\n")
            translation.write_text('{"schema": 1}\n', encoding="utf-8")
            identity_record = {
                "linkage": "pie",
                "product": "/owned/product",
                "product_format": "crabc-x86-64-owned-dynamic-sysroot-v1",
                "product_manifest_sha256": "0" * 64,
                "workload_sha256": evidence.sha256_file(workload),
                "executable_sha256": "0" * 64,
                "receipt_sha256": "0" * 64,
            }
            identity.write_text(
                json.dumps(identity_record, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            source_sha256 = evidence.sha256_file(source)
            evidence.bind_workload_object(
                source,
                workload,
                source_sha256,
                identity,
                binding,
                relocation_report,
                translation,
            )
            record = json.loads(binding.read_text(encoding="utf-8"))
            record["schema"] = True
            binding.write_text(
                json.dumps(record, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                evidence.WorkloadBindingError, "binding drifted"
            ):
                evidence.bind_workload_object(
                    source,
                    workload,
                    source_sha256,
                    identity,
                    binding,
                    relocation_report,
                    translation,
                )

    def test_installed_dynamic_compiler_contract_binds_default_translation_shape(self) -> None:
        """The header witness replays the installed driver's empty option plan."""
        import importlib.util

        specification = importlib.util.spec_from_file_location(
            "owned_syslog_evidence_compiler_contract_test", EVIDENCE_MODULE
        )
        assert specification is not None and specification.loader is not None
        evidence = importlib.util.module_from_spec(specification)
        sys.modules[specification.name] = evidence
        specification.loader.exec_module(evidence)

        scratch = ROOT / ".work" / "x86_64" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="owned-syslog-compiler-contract.", dir=scratch
        ) as temporary:
            installed = Path(temporary) / "installed"
            driver = installed / "bin" / "crabc-cc-dynamic"
            helper = installed / "share" / "crabc" / "crabc_cc_static.py"
            driver.parent.mkdir(parents=True)
            helper.parent.mkdir(parents=True)
            dynamic_driver = (
                ROOT / "compat" / "x86_64" / "crabc_cc_owned_dynamic.py"
            ).read_text(encoding="utf-8")
            driver.write_text(dynamic_driver, encoding="utf-8")
            helper.write_text(
                "HOSTED_TRANSLATION_FLAGS = ('-fstack-protector-strong',)\n"
                "def compiler():\n    return '/bin/true'\n"
                "def clean_environment():\n    return {}\n",
                encoding="utf-8",
            )

            _, observed_driver, observed_helper = evidence._installed_compiler_contract(
                installed
            )
            self.assertEqual(observed_driver, driver.resolve())
            self.assertEqual(observed_helper, helper.resolve())

            source = Path(temporary) / "probe.c"
            workload = Path(temporary) / "workload.o"
            header_trace = Path(temporary) / "header.trace"
            translation = Path(temporary) / "translation.json"
            source.write_text("#include <syslog.h>\n", encoding="utf-8")
            evidence.capture_installed_header_translation(
                installed, source, workload, header_trace, translation
            )
            record = json.loads(translation.read_text(encoding="utf-8"))
            self.assertEqual(
                record["source_translation_command"],
                [
                    "/bin/true",
                    "-nostdinc",
                    "-isystem",
                    str(installed / "usr/include"),
                    "-fstack-protector-strong",
                    "-std=c11",
                    "-fno-builtin",
                    "-fno-stack-protector",
                    "-fPIE",
                    "-c",
                    str(source),
                    "-o",
                    str(workload),
                ],
            )

            driver.write_text(
                dynamic_driver.replace(
                    '*(item for directory in quote_include_dirs for item in ("-iquote", str(directory))),',
                    "*(),",
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                evidence.WorkloadBindingError,
                "installed dynamic compiler composition drifted",
            ):
                evidence._installed_compiler_contract(installed)

    def test_replay_products_must_stay_below_the_checkout_work_boundary(self) -> None:
        scratch = ROOT / ".work" / "x86_64" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        for label, arguments, expected in (
            (
                "static",
                ("--static-sysroot", str(ROOT)),
                "owned syslog static product must be a checkout .work directory",
            ),
            (
                "dynamic",
                (str(ROOT),),
                "owned syslog product must be a checkout .work directory",
            ),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory(dir=scratch) as temporary:
                result = subprocess.run(
                    ["bash", str(RUNNER), *arguments],
                    cwd=ROOT,
                    env={**os.environ, "TMPDIR": temporary},
                    capture_output=True,
                    text=True,
                    check=False,
                )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)
            self.assertNotIn("evidence:", result.stdout)


if __name__ == "__main__":
    unittest.main()
