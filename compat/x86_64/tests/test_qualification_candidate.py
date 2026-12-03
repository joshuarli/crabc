"""Behavior tests for the one-command native x86 qualification candidate run."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
import native_arch  # noqa: E402
with mock.patch.object(native_arch, "native_arch", return_value=native_arch.native_arch("x86_64")):
    import qualification_candidate as candidate  # noqa: E402
import qualification_gates as gates  # noqa: E402


SOURCE = {"revision": "a" * 40, "content_sha256": "c" * 64}
HARNESS_FIX = {**SOURCE, "revision": "b" * 40}


class PlanTests(unittest.TestCase):
    def test_arm64_preflight_selects_native_image_and_reports_corpus(self) -> None:
        arch = native_arch.native_arch("aarch64")
        context = candidate.Context(ROOT, ROOT / ".work/aarch64/candidate", {}, dry_run=True)
        inspected = subprocess.CompletedProcess([], 0, arch["image"] + " linux/arm64\n", "")
        with mock.patch.object(candidate, "ARCH", arch), \
                mock.patch.object(candidate, "WORK_PARENT", Path(".work/aarch64")), \
                mock.patch.object(candidate.subprocess, "run", return_value=inspected) as run, \
                mock.patch.object(candidate.source_seal, "seal", return_value={}), \
                mock.patch.object(candidate, "_validate_package_corpus", side_effect=ValueError("missing pinned APK archives: gzip.apk")):
            blockers = candidate.preflight(ROOT, context, candidate.plan(through="static-products"))
        self.assertEqual(run.call_args.args[0][-1], arch["image"])
        self.assertFalse(any("core image is absent" in blocker for blocker in blockers))
        self.assertTrue(any("missing pinned APK archives: gzip.apk" in blocker for blocker in blockers))

    def test_families_run_in_ledger_dependency_order(self) -> None:
        steps = candidate.plan()
        rows = candidate._ledger_rows(ROOT)
        # Gate producers only publish; the chain step evaluates gates in order.
        first = {}
        for index, step in enumerate(steps):
            if step.family not in gates.CHAIN:
                first.setdefault(step.family, index)
        for family, index in first.items():
            for dependency in rows.get(family, {}).get("depends_on", []):
                if dependency in first:
                    self.assertLess(first[dependency], index, f"{dependency} must precede {family}")
        self.assertEqual([step.id for step in steps][-2:], ["qualification-chain", "parity-ledger"])

    def test_every_publication_and_attachment_names_a_registered_contract(self) -> None:
        steps = candidate.plan(profile="full")
        for step in steps:
            if step.publishes is not None:
                gate, publication = step.publishes
                registered = gates.PUBLICATIONS[publication]
                self.assertEqual(registered.gate, gate)
                self.assertEqual(Path(step.outputs[0].fixed or "").name, registered.receipt_name, step.id)
        published = {step.id for step in steps if step.id.startswith("publish-")}
        expected_publications = {f"publish-{publication}" for publication in gates.PUBLICATIONS}
        self.assertIn("publish-resolver-network", published)
        self.assertEqual(published, expected_publications | {"publish-dynamic-product", "publish-static-product"})
        context = candidate.Context(ROOT, ROOT / ".work/x86_64/candidate-test", {}, dry_run=True)
        attached = candidate.attachments(ROOT, context, steps)
        self.assertEqual({record["family"] for record in attached},
                         {"libc.posix-runtime", "libc.pthread-tls", "libc.resolver", "libc.c-abi-compat"})

    def test_product_publications_follow_their_validated_cohorts(self) -> None:
        steps = candidate.plan()
        identifiers = [step.id for step in steps]
        context = candidate.Context(ROOT, ROOT / ".work/x86_64/publication-test", {}, dry_run=True)
        for producer, publication in (("dynamic-products", "publish-dynamic-product"),
                                      ("static-sysroot", "publish-static-product")):
            self.assertEqual(identifiers.index(publication), identifiers.index(producer) + 1)
            step = steps[identifiers.index(publication)]
            self.assertEqual(candidate.fresh_paths(context, step), [])
            receipt = f"<{producer}:qualification>" if producer == "dynamic-products" else "<static-sysroot:receipt>"
            reader = ("owned_dynamic_qualification.py" if producer == "dynamic-products"
                      else "static_product_contract.py")
            self.assertEqual(step.argv(context), ["python3", "-B", f"compat/x86_64/{reader}", "publish",
                                                  "--receipt", receipt])

    def test_a_resolver_family_retry_sets_aside_the_previous_public_network_report(self) -> None:
        import owned_resolver_family

        work = ROOT / ".work/x86_64/candidate-resolver-retry"
        context = candidate.Context(ROOT, work, {}, dry_run=True)
        step = next(step for step in candidate.plan(profile="correctness") if step.id == "resolver-family")
        output = Path(".work/x86_64/candidate-resolver-retry/out/resolver-family")
        self.assertEqual(candidate.fresh_paths(context, step), [
            ROOT / output,
            ROOT / owned_resolver_family.execution_layout(output)["network_report"],
        ])

    def test_default_profile_defers_performance_steps_and_reaches_the_chain(self) -> None:
        steps = candidate.plan()
        identifiers = [step.id for step in steps]
        self.assertNotIn("performance-release", identifiers)
        self.assertNotIn("publish-performance-release", identifiers)
        chain = next(step for step in steps if step.id == "qualification-chain")
        self.assertEqual(chain.argv(candidate.Context(ROOT, ROOT / ".work/x86_64/profile", {}, dry_run=True)),
                         ["./scripts/dev-x86_64.sh", "qualification-manifest", "--profile", "correctness"])
        report = candidate.dry_run(ROOT, ROOT / ".work/x86_64/profile", {})
        self.assertEqual(report["profile"], "correctness")
        self.assertFalse(any("performance_release" in blocker for blocker in report["preflight_blockers"]))

    def test_cli_defaults_to_correctness_and_keeps_full_explicit(self) -> None:
        work = ROOT / ".work/x86_64/profile-cli"
        for arguments, expected in (([], "correctness"), (["--profile", "full"], "full")):
            with self.subTest(arguments=arguments), contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch.object(candidate, "_work", return_value=work), \
                    mock.patch.object(candidate, "_load_inputs", return_value={}), \
                    mock.patch.object(candidate, "dry_run", return_value={}) as run:
                self.assertEqual(candidate.main(["--work", str(work), "--dry-run", *arguments]), 0)
                run.assert_called_once_with(ROOT, work, {}, None, expected, "accepted-c")

    def test_performance_release_candidate_uses_only_runtime_and_facade_inputs(self) -> None:
        self.assertEqual(candidate.INPUT_KEYS["performance_release"], (
            "runtime_c_collector", "native_facade_report", "rustybench_source", "rustix_source"))
        step = next(step for step in candidate.plan(profile="full") if step.id == "performance-release")
        inputs = {"performance_release": {key: key for key in candidate.INPUT_KEYS["performance_release"]}}
        argv = step.argv(candidate.Context(ROOT, ROOT / ".work/x86_64/performance-release-plan", inputs, dry_run=True))
        self.assertFalse(any(argument.startswith("--allocator-report") for argument in argv))
        self.assertEqual(argv[-2:], ["--output", ".work/x86_64/performance-release-plan/out/performance-release"])

    def test_preflight_checks_package_corpus_inputs_against_the_manifest(self) -> None:
        context = candidate.Context(ROOT, ROOT / ".work/x86_64/corpus-preflight", {}, dry_run=True)
        with mock.patch.object(candidate, "_validate_package_corpus",
                                side_effect=ValueError("APK archive digest differs: sample.apk")) as check:
            blockers = candidate.preflight(ROOT, context, candidate.plan(through="static-products"))
        check.assert_called_once()
        self.assertTrue(any("package corpus input does not match its manifest" in blocker
                            and "sample.apk" in blocker for blocker in blockers))

    def test_candidate_work_cannot_be_inside_disposable_tmp(self) -> None:
        with mock.patch.object(candidate, "WORK_PARENT", Path(".work/x86_64")):
            with self.assertRaises(candidate.CandidateError):
                candidate._work(ROOT, Path(".work/x86_64/tmp/candidate"))

    def test_dry_run_resolves_placeholders_and_names_blockers_without_writing(self) -> None:
        work = ROOT / ".work/x86_64/candidate-dry-run-test"
        report = candidate.dry_run(ROOT, work, {})
        self.assertFalse(work.exists())
        by_step = {step["step"]: step for step in report["steps"]}
        self.assertIn("<static-products:preparation>", by_step["posix-family"]["argv"])
        self.assertIn("--report", by_step["text-family"]["argv"])
        self.assertIn("<input:rust_std_lto.provider_vendor>", by_step["rust-std-lto"]["argv"])
        self.assertTrue(any("rust_std_lto is not supplied" in blocker for blocker in report["preflight_blockers"]))
        prefix = candidate.dry_run(ROOT, work, {}, "posix-admission")
        self.assertEqual(prefix["steps"][-1]["step"], "posix-admission")
        self.assertFalse(any("rust_std_lto" in blocker for blocker in prefix["preflight_blockers"]))

    def test_parity_ledger_replays_receipts_in_the_pinned_native_image(self) -> None:
        context = candidate.Context(ROOT, ROOT / ".work/x86_64/candidate-ledger-test", {}, dry_run=True)
        argv = next(step for step in candidate.plan() if step.id == "parity-ledger").argv(context)
        self.assertEqual(argv[0], candidate.DISPATCHER, "receipt replay reads image-only tool and oracle paths")
        host = native_arch.native_arch()
        scratch = ROOT / ".work" / host["work_name"] / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            directory = Path(temporary)
            log = directory / "docker.jsonl"
            fakes = {
                "docker": (
                    f"#!{sys.executable}\n"
                    "import json, os, sys\n"
                    "args = sys.argv[1:]\n"
                    "with open(os.environ['LEDGER_DOCKER_LOG'], 'a') as log:\n"
                    "    log.write(json.dumps(args) + '\\n')\n"
                    "if args[:2] == ['image', 'inspect'] and '--format' in args:\n"
                    "    form = args[args.index('--format') + 1]\n"
                    f"    print(args[-1] if form == '{{{{with .Descriptor}}}}{{{{.Digest}}}}{{{{else}}}}{{{{.Id}}}}{{{{end}}}}' else {host['platform']!r})\n"
                ),
                "uname": f'#!/bin/sh\n[ "$*" = -s ] && echo Linux && exit 0\nexec {shutil.which("uname")} "$@"\n',
            }
            for name, text in fakes.items():
                (directory / name).write_text(text, encoding="utf-8")
                (directory / name).chmod(0o755)
            environment = {key: value for key, value in os.environ.items() if not key.startswith("CRABC_")}
            environment.update(PATH=str(directory) + os.pathsep + os.environ["PATH"], LEDGER_DOCKER_LOG=str(log),
                               CRABC_X86_64_WORK_DIR=str(directory))
            result = subprocess.run(argv, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            runs = [call for call in map(json.loads, log.read_text(encoding="utf-8").splitlines()) if call[0] == "run"]
        self.assertEqual(len(runs), 1, runs)
        run = runs[0]
        self.assertIn(host["image"], run)
        self.assertEqual(run[run.index("--platform") + 1], host["platform"])
        mounts = [run[index + 1] for index, item in enumerate(run) if item == "--volume"]
        self.assertIn(f"{ROOT}:/workspace", mounts)
        self.assertEqual(run[-3:], ["python3", "/workspace/compat/x86_64/validate_parity_ledger.py", "--require-receipts"])

    def test_lua_consumers_receive_the_existing_cohort_and_explicit_reports(self) -> None:
        work = ROOT / ".work/x86_64/candidate-lua-cohort-test"
        report = candidate.dry_run(ROOT, work, {})
        steps = {step["step"]: step["argv"] for step in report["steps"]}
        for name in ("lua-static", "lua-dynamic"):
            self.assertIn("--cohort-checkout", steps[name])
            self.assertIn("--archive-seed", steps[name])
        self.assertIn("<static-products:preparation>", steps["lua-static"])
        self.assertIn("<dynamic-products:qualification>", steps["lua-dynamic"])
        self.assertIn("<lua-static:report>", steps["lua-admission"])
        self.assertIn("<lua-dynamic:report>", steps["lua-admission"])

    def test_dynamic_cohort_is_planned_below_candidate_work(self) -> None:
        work = ROOT / ".work/x86_64/candidate-durable-cohort-test"
        report = candidate.dry_run(ROOT, work, {}, "dynamic-products")
        dynamic = report["steps"][-1]
        self.assertEqual(dynamic["argv"], ["./scripts/dev-x86_64.sh", "materialized-dynamic-sysroot",
                                           "--work", ".work/x86_64/candidate-durable-cohort-test/out/dynamic"])
        self.assertEqual(dynamic["outputs"],
                         [".work/x86_64/candidate-durable-cohort-test/out/dynamic/qualification.json"])

    def test_mallocng_candidate_selects_the_same_allocator_in_both_product_commands(self) -> None:
        context = candidate.Context(ROOT, ROOT / ".work/x86_64/feature-complete", {},
                                    dry_run=True, allocator_backend="mallocng")
        steps = candidate.plan("dynamic-products")
        self.assertEqual([step.argv(context)[-2:] for step in steps],
                         [["--allocator-backend", "mallocng"], ["--allocator-backend", "mallocng"]])

    def test_abi_evidence_binds_the_remaining_leaves_and_runs_plain_behavior(self) -> None:
        work = ROOT / ".work/x86_64/candidate-abi-plan"
        steps = candidate.plan(profile="correctness")
        identifiers = [step.id for step in steps]
        abi_steps = identifiers[identifiers.index("abi-inventory"):identifiers.index("abi-evidence") + 1]
        self.assertEqual(abi_steps, ["abi-inventory", "abi-elf-facts", "abi-declarations",
                                     "abi-public-data", "abi-evidence"])
        self.assertNotIn("abi-companions", identifiers)

        context = candidate.Context(ROOT, work, {}, dry_run=True)
        context.outputs.update({
            "static-products": {"preparation": ".work/x86_64/candidate-abi-plan/out/static/preparation.json"},
            "dynamic-products": {"qualification": ".work/x86_64/candidate-abi-plan/out/dynamic/qualification.json"},
            "abi-inventory": {"report": ".work/x86_64/native-abi-inventory/candidate-candidate-abi-plan/report.json"},
            "abi-elf-facts": {"report": ".work/x86_64/candidate-abi-plan/out/abi-elf-facts/report.json"},
            "abi-declarations": {"report": ".work/x86_64/header-declaration-inventory/candidate-candidate-abi-plan/report.json"},
            "abi-public-data": {"report": ".work/x86_64/public-data-ordinary-link/candidate-candidate-abi-plan/report.json"},
        })
        reports = ["--native-abi-inventory", context.out("abi-inventory", "report"),
                   "--native-abi-elf-facts", context.out("abi-elf-facts", "report"),
                   "--header-declaration-inventory", context.out("abi-declarations", "report"),
                   "--public-data-ordinary-link", context.out("abi-public-data", "report")]
        assembly = next(step for step in steps if step.id == "abi-evidence")
        self.assertEqual(assembly.argv(context), ["./scripts/dev-x86_64.sh", "abi-differential-evidence", "assemble",
                                                  *context.products(), *reports,
                                                  "--output", ".work/x86_64/abi-differential/candidate-candidate-abi-plan"])

        plain = {
            "abi-bootstrap-primitives", "abi-binary80-math", "abi-compiler-helper-aggregate",
            "abi-errno-storage", "abi-bsd-random", "abi-pthread-timed-feature",
            "abi-public-data-runtime", "abi-feature-alias-passwd", "abi-feature-alias-exec",
            "abi-feature-alias-temporary", "abi-feature-alias-signal", "abi-feature-alias-netdb",
            "abi-runtime-private-facades", "abi-utmpx", "abi-pthread-alias", "abi-stdio-alias",
            "abi-syscall-alias", "abi-locale-alias",
        }
        self.assertEqual(set(identifiers) & plain, plain)
        for identifier in plain:
            step = next(step for step in steps if step.id == identifier)
            self.assertEqual(step.outputs, (), identifier)
            self.assertIsNone(step.publishes, identifier)
            self.assertIsNone(step.attaches, identifier)
            self.assertTrue(step.argv(context), identifier)
        self.assertEqual(
            next(step for step in steps if step.id == "abi-bootstrap-primitives").argv(context),
            ["./scripts/dev-x86_64.sh", "abi-behavior", "bootstrap-primitives",
             "--static-product", context.static_pair("primary"),
             "--dynamic-product", context.dynamic_pair("primary")],
        )


FAKE_DOCKER = """\
import json, os, sys
state = os.environ["FAKE_DOCKER_STATE"]
with open(os.path.join(state, "log"), "a", encoding="utf-8") as log:
    log.write(" ".join(sys.argv[1:]) + "\\n")
with open(os.path.join(state, "running"), encoding="utf-8") as handle:
    running = dict(line.split(" ", 1) for line in handle.read().splitlines())
command, ids = sys.argv[1], sys.argv[2:]
if command == "ps":
    print("\\n".join(running))
elif command == "inspect":
    print(json.dumps([{"Id": id, "Mounts": [{"Source": running[id]}]} for id in ids if id in running]))
elif command == "stop":
    with open(os.path.join(state, "running"), "w", encoding="utf-8") as handle:
        handle.writelines(f"{id} {source}\\n" for id, source in running.items() if id not in ids)
"""
FAKE_DISPATCHER = """\
echo "new $CANDIDATE_ROOT" >> "$FAKE_DOCKER_STATE/running"
(trap '' TERM; exec sleep 300) &
echo $! > "$FAKE_DOCKER_STATE/grandchild.tmp"
mv "$FAKE_DOCKER_STATE/grandchild.tmp" "$FAKE_DOCKER_STATE/grandchild"
wait
"""
CANDIDATE_CHILD = """\
import os, sys
from pathlib import Path
from unittest import mock
sys.path.insert(0, sys.argv[1])
import native_arch
with mock.patch.object(native_arch, "native_arch", return_value=native_arch.native_arch("x86_64")):
    import qualification_candidate as candidate
root, work, dispatcher = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
source = {"revision": "a" * 40, "content_sha256": "c" * 64}
with mock.patch.object(candidate, "preflight", return_value=[]), \\
        mock.patch.object(candidate, "STOP_GRACE", 1.0, create=True):
    candidate.execute(root, work, {}, through="static-products", source=lambda _root: source,
                      runner=lambda _argv, stdout, stderr, env: candidate._run(["bash", dispatcher], stdout, stderr, env))
"""


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, check=False)
    return not state.stdout.strip().startswith("Z")


class ExecutionTests(unittest.TestCase):
    """Run the real plan against a runner that fakes each producer's outputs."""

    def setUp(self) -> None:
        (ROOT / ".work").mkdir(exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix="candidate-test.", dir=ROOT / ".work"))
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "compat/x86_64").mkdir(parents=True)
        shutil.copy(ROOT / "compat/x86_64/parity.toml", self.root / "compat/x86_64/parity.toml")
        (self.root / ".work/x86_64").mkdir(parents=True)
        self.work = self.root / ".work/x86_64/run"
        self.calls: list[str] = []
        self.fail: set[str] = set()
        self.inputs = {"lua_source_build": {"archive_seed": "lua.tar.gz"}, "rust_std_lto": {"provider_vendor": "v", "dependency_vendor": "d"},
                       "performance_release": {key: "x" for key in candidate.INPUT_KEYS["performance_release"]}}
        for path in {value for group in self.inputs.values() for value in group.values() if isinstance(value, str)}:
            (self.root / path).write_text(path, encoding="utf-8")
        patcher = mock.patch.object(candidate, "preflight", return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)
        self.real_validate_products = candidate._validate_products
        products = mock.patch.object(candidate, "_validate_products", create=True)
        products.start()
        self.addCleanup(products.stop)

    def _runner(self, argv: list[str], stdout: Path, stderr: Path, environment: dict[str, str]) -> int:
        identifier = stdout.parent.name.split("-", 1)[1]
        self.calls.append(identifier)
        step = next(step for step in candidate.plan(profile="full") if step.id == identifier)
        context = candidate.Context(self.root, self.work, self.inputs, dry_run=True)
        printed = []
        if identifier in self.fail:
            stdout.write_text("", encoding="utf-8")
            stderr.write_text("simulated failure\n", encoding="utf-8")
            return 1
        for output in step.outputs:
            if output.fixed is not None:
                path = self.root / context.template(output.fixed)
            elif output.glob is not None:
                path = self.root / context.template(output.glob).replace("*", "x")
            else:
                parent = Path(environment["CRABC_QUALIFICATION_EVIDENCE_PARENT"]) if step.retain_evidence else self.root / ".work/x86_64/tmp" / identifier
                path = parent / (output.printed or "")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"step": identifier}), encoding="utf-8")
            printed.append(f"{identifier} evidence: /workspace/{path.relative_to(self.root).as_posix()}")
        stdout.write_text("\n".join(printed) + "\n", encoding="utf-8")
        stderr.write_text("", encoding="utf-8")
        return 0

    def _execute(self, source: dict[str, str] = SOURCE, **keywords: object) -> dict[str, object]:
        return candidate.execute(self.root, self.work, self.inputs, runner=self._runner,
                                 source=lambda _root: source, **keywords)

    def test_complete_run_writes_one_summary_and_a_restart_skips_every_step(self) -> None:
        summary = self._execute()
        self.assertTrue(summary["complete"], summary.get("error"))
        steps = [step.id for step in candidate.plan() if step.internal is None]
        self.assertEqual(self.calls, steps)
        written = json.loads((self.work / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(written["complete"], True)
        resolver = next(record for record in written["steps"] if record["step"] == "resolver-family")
        self.assertEqual(resolver["outputs"]["network"],
                         ".work/x86_64/run/out/resolver-family/network/run-x/report.json")
        publish = next(record for record in written["steps"] if record["step"] == "publish-resolver-network")
        self.assertEqual(publish["status"], "complete")
        request = json.loads((self.work / "out/loader-family/request.json").read_text(encoding="utf-8"))
        self.assertEqual(request["qualification"], ".work/x86_64/run/out/dynamic/qualification.json")

        self.assertTrue(written["fresh"])

        self.calls.clear()
        again = self._execute()
        self.assertTrue(again["complete"])
        self.assertTrue(again["fresh"])
        self.assertEqual(self.calls, [])
        self.assertTrue(all(record.get("resumed") for record in again["steps"]))

    def test_dynamic_cohort_receipt_survives_tmp_cleanup(self) -> None:
        summary = self._execute(through="dynamic-products")
        self.assertNotIn("error", summary)
        dynamic = next(record for record in summary["steps"] if record["step"] == "dynamic-products")
        receipt = self.root / dynamic["outputs"]["qualification"]
        self.assertEqual(receipt, self.work / "out/dynamic/qualification.json")
        temporary = self.root / ".work/x86_64/tmp"
        shutil.rmtree(temporary, ignore_errors=True)
        self.assertTrue(receipt.is_file())
        self.calls.clear()
        resumed = self._execute(through="dynamic-products")
        self.assertNotIn("error", resumed)
        self.assertEqual(self.calls, [])

    def test_companion_reports_survive_scratch_cleanup_and_resume(self) -> None:
        summary = self._execute(through="text-family")
        self.assertNotIn("error", summary)
        retained_steps = [step for step in candidate.plan(through="text-family") if step.retain_evidence]
        records = {record["step"]: record for record in summary["steps"]}
        self.assertTrue(retained_steps)
        for step in retained_steps:
            for path in records[step.id]["outputs"].values():
                self.assertTrue((self.root / path).is_relative_to(self.work), (step.id, path))
        shutil.rmtree(self.root / ".work/x86_64/tmp", ignore_errors=True)
        for step in retained_steps:
            for path in records[step.id]["outputs"].values():
                self.assertTrue((self.root / path).is_file())
        self.calls.clear()
        resumed = self._execute(through="text-family")
        self.assertNotIn("error", resumed)
        self.assertEqual(self.calls, [])

    def test_resume_refuses_legacy_tmp_companion_without_changing_evidence(self) -> None:
        summary = self._execute(through="crypt-profile")
        self.assertNotIn("error", summary)
        record_path = next((self.work / "steps").glob("*-crypt-profile/record.json"))
        record = json.loads(record_path.read_text())
        current = self.root / record["outputs"]["profile"]["path"]
        old = self.root / ".work/x86_64/tmp/old/crypt-profile.json"
        old.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(current, old)
        record["outputs"]["profile"]["path"] = old.relative_to(self.root).as_posix()
        record_path.write_text(json.dumps(record), encoding="utf-8")
        before_record, before_output = record_path.read_bytes(), old.read_bytes()
        for present in (True, False):
            if not present:
                old.unlink()
            self.calls.clear()
            resumed = self._execute(through="crypt-profile")
            self.assertIn("generate a fresh candidate", resumed["error"])
            self.assertEqual(self.calls, [])
            self.assertEqual(record_path.read_bytes(), before_record)
            if present:
                self.assertEqual(old.read_bytes(), before_output)

    def test_printed_receipt_is_discovered_after_large_json_diagnostics(self) -> None:
        step = next(step for step in candidate.plan()
                    if len(step.outputs) == 1 and step.outputs[0].printed is not None
                    and step.outputs[0].fixed is None and step.outputs[0].glob is None)
        output = step.outputs[0]
        receipt = (self.work / "evidence" if step.retain_evidence else self.root / ".work/x86_64/tmp/leaf") / output.printed
        receipt.parent.mkdir(parents=True)
        receipt.write_text("{}\n", encoding="utf-8")
        context = candidate.Context(self.root, self.work, self.inputs)
        relative_path = receipt.relative_to(self.root).as_posix()
        for printed_path in ("/workspace/" + relative_path, relative_path):
            with self.subTest(printed_path=printed_path):
                diagnostic = json.dumps({"product": printed_path, "details": "x" * 5000}, separators=(",", ":"))
                stdout = diagnostic + "\nretained evidence: " + printed_path + "\n"
                self.assertEqual(candidate._discover(self.root, context, step, stdout),
                                 {output.name: relative_path})

    def test_failure_stops_closed_and_a_restart_resumes_from_the_failed_step(self) -> None:
        self.fail = {"pthread-family"}
        summary = self._execute()
        self.assertFalse(summary["complete"])
        self.assertIn("pthread-family failed", summary["error"])
        self.assertEqual(summary["steps"][-1]["status"], "failed")
        self.assertIn("text-family", summary["not_run"])
        self.assertEqual(self.calls[-1], "pthread-family")

        self.fail = set()
        self.calls.clear()
        resumed = self._execute()
        self.assertTrue(resumed["complete"], resumed.get("error"))
        self.assertEqual(self.calls[0], "pthread-family")
        self.assertNotIn("posix-native", self.calls)
        failed = [path.name for path in (self.work / "steps").iterdir() if ".failed-" in path.name]
        self.assertEqual(len(failed), 1)

    def test_a_stopped_candidate_ends_its_dispatcher_group_and_containers(self) -> None:
        state = self.root / "docker"
        bin_directory = state / "bin"
        bin_directory.mkdir(parents=True)
        docker = bin_directory / "docker"
        docker.write_text(f"#!{sys.executable}\n" + FAKE_DOCKER, encoding="utf-8")
        docker.chmod(0o755)
        (state / "running").write_text(f"old {ROOT}\nother /elsewhere\n", encoding="utf-8")
        dispatcher = state / "dispatcher.sh"
        dispatcher.write_text(FAKE_DISPATCHER, encoding="utf-8")
        environment = {**os.environ, "PATH": f"{bin_directory}{os.pathsep}{os.environ['PATH']}",
                       "FAKE_DOCKER_STATE": str(state), "CANDIDATE_ROOT": str(ROOT)}
        child = subprocess.Popen([sys.executable, "-B", "-c", CANDIDATE_CHILD, str(ROOT / "compat/x86_64"),
                                  str(self.root), str(self.work), str(dispatcher)],
                                 cwd=ROOT, env=environment, start_new_session=True)
        self.addCleanup(lambda: child.poll() is None and os.killpg(child.pid, signal.SIGKILL))
        pidfile = state / "grandchild"
        deadline = time.monotonic() + 30
        while not pidfile.exists() and time.monotonic() < deadline and child.poll() is None:
            time.sleep(0.05)
        self.assertTrue(pidfile.exists(), "fake dispatcher never started")
        grandchild = int(pidfile.read_text(encoding="ascii"))
        self.addCleanup(lambda: _alive(grandchild) and os.kill(grandchild, signal.SIGKILL))

        child.send_signal(signal.SIGTERM)
        child.wait(timeout=30)
        self.assertFalse(_alive(grandchild), "dispatcher grandchild outlived the candidate")
        stops = [line.split()[1:] for line in (state / "log").read_text(encoding="utf-8").splitlines()
                 if line.startswith("stop")]
        self.assertEqual(stops, [["new"]])

        summary = json.loads((self.work / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["steps"][-1]["status"], "failed")
        self.assertEqual(summary["steps"][-1]["exit_status"], 128 + signal.SIGTERM)
        self.assertFalse((self.work / "steps/00-static-products/record.json").exists())
        resumed = self._execute(through="static-products")
        self.assertNotIn("error", resumed)
        self.assertEqual(self.calls, ["static-products"])
        self.assertTrue((self.work / "steps/00-static-products.failed-1/stdout").is_file())

    def test_changed_output_or_another_product_source_fails_closed(self) -> None:
        self.assertTrue(self._execute(through="posix-family")["steps"])
        (self.work / "out/posix-family/execution.json").write_text("changed", encoding="utf-8")
        summary = self._execute(through="posix-native")
        self.assertIn("changed after completion", summary["error"])
        self.calls.clear()
        with self.assertRaisesRegex(candidate.CandidateError, "another product source"):
            self._execute({**SOURCE, "content_sha256": "d" * 64}, through="posix-native")
        self.assertEqual(self.calls, [])

    def test_a_harness_only_revision_resumes_completed_steps_and_is_not_fresh(self) -> None:
        first = self._execute(through="posix-family")
        self.assertTrue(first["fresh"])
        self.calls.clear()
        resumed = self._execute(HARNESS_FIX, through="posix-native")
        self.assertNotIn("error", resumed)
        ran = [step.id for step in candidate.plan(through="posix-native") if step.internal is None]
        self.assertEqual(self.calls, ran[ran.index("posix-family") + 1:])
        revisions = {record["step"]: record["revision"] for record in resumed["steps"]}
        self.assertEqual(revisions["static-products"], SOURCE["revision"])
        self.assertEqual(revisions["posix-family"], SOURCE["revision"])
        self.assertEqual(revisions["posix-native"], HARNESS_FIX["revision"])
        self.assertFalse(resumed["fresh"])
        record = json.loads((self.work / "steps/00-static-products/record.json").read_text(encoding="utf-8"))
        self.assertEqual(record["source"], SOURCE)

    def test_a_complete_run_on_reused_steps_is_not_acceptance(self) -> None:
        self._execute(through="posix-family")
        summary = self._execute(HARNESS_FIX)
        self.assertTrue(summary["complete"], summary.get("error"))
        self.assertFalse(summary["fresh"])
        errors = io.StringIO()
        with mock.patch.object(candidate, "execute", return_value=summary), \
                mock.patch.object(candidate, "_work", return_value=self.work), \
                contextlib.redirect_stderr(errors):
            self.assertEqual(candidate.main(["--work", str(self.work)]), 1)
        self.assertIn("NOT FRESH", errors.getvalue())
        self.assertIn(SOURCE["revision"], errors.getvalue())

    def test_a_dirty_checkout_is_a_candidate_error(self) -> None:
        def dirty(_root: Path) -> dict[str, str]:
            raise candidate.source_seal.SourceSealError("qualification requires clean committed source")

        with self.assertRaisesRegex(candidate.CandidateError, "clean committed source"):
            candidate.execute(self.root, self.work, self.inputs, runner=self._runner, source=dirty)
        self.assertEqual(self.calls, [])

    def test_a_revision_change_during_one_invocation_stops_the_run(self) -> None:
        seals = iter([SOURCE, SOURCE, SOURCE, HARNESS_FIX])
        summary = candidate.execute(self.root, self.work, self.inputs, runner=self._runner,
                                    source=lambda _root: next(seals, HARNESS_FIX), through="dynamic-products")
        self.assertIn("candidate source changed during execution", summary["error"])

    def test_restart_rejects_changed_inputs_before_reusing_steps(self) -> None:
        self._execute(through="rust-std-lto")
        self.inputs["rust_std_lto"]["provider_vendor"] = "different-vendor"
        with self.assertRaisesRegex(candidate.CandidateError, "candidate input group rust_std_lto changed after sealing"):
            self._execute(through="rust-std-lto")

    def test_restart_rejects_the_previous_candidate_state_schema(self) -> None:
        self._execute(through="static-products")
        state_path = self.work / "candidate.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["schema"] = "crabc.x86_64-qualification-candidate/v2"
        state_path.write_text(json.dumps(state), encoding="utf-8")

        with self.assertRaisesRegex(candidate.CandidateError, "another product source, candidate inputs or environment"):
            self._execute(through="static-products")

    def test_restart_rejects_replaced_input_at_the_same_path(self) -> None:
        vendor = self.root / ".work/vendor"
        vendor.mkdir()
        (vendor / "crate.rs").write_text("original")
        self.inputs["rust_std_lto"]["provider_vendor"] = ".work/vendor"
        self._execute(through="rust-std-lto")
        (vendor / "crate.rs").write_text("changed")
        with self.assertRaisesRegex(candidate.CandidateError, "candidate input group rust_std_lto changed after sealing"):
            self._execute(through="rust-std-lto")

    def test_performance_inputs_can_be_added_after_their_consumers_and_resumed(self) -> None:
        self.inputs.pop("performance_release")
        prefix = self._execute(through="lua-admission", profile="full")
        self.assertNotIn("error", prefix)
        state = json.loads((self.work / "candidate.json").read_text(encoding="utf-8"))
        self.assertNotIn("performance_release", state["input_seals"])

        self.inputs["performance_release"] = {
            key: "x" for key in candidate.INPUT_KEYS["performance_release"]
        }
        self.calls.clear()
        resumed = self._execute(profile="full")
        self.assertTrue(resumed["complete"], resumed.get("error"))
        self.assertTrue(self.calls and self.calls[0] == "publish-lua-source-build", self.calls)
        self.assertEqual(self.calls[1], "performance-release")
        self.assertIn("publish-performance-release", self.calls)
        state = json.loads((self.work / "candidate.json").read_text(encoding="utf-8"))
        self.assertIn("performance_release", state["input_seals"])

    def test_restart_rejects_changed_completed_invocation(self) -> None:
        self._execute(through="static-products")
        path = self.work / "steps/00-static-products/record.json"
        record = json.loads(path.read_text())
        record["argv"].append("--different-backend")
        path.write_text(json.dumps(record))
        summary = self._execute(through="static-products")
        self.assertIn("invocation changed", summary["error"])
        self.assertEqual(self.calls, ["static-products"])

    def test_resume_requires_the_original_allocator_selection(self) -> None:
        summary = self._execute(through="static-products", allocator_backend="mallocng")
        self.assertNotIn("error", summary)
        self.assertEqual(summary["steps"][-1]["status"], "complete")
        self.calls.clear()
        with self.assertRaisesRegex(candidate.CandidateError, "fresh --work"):
            self._execute(through="static-products")
        self.assertEqual(self.calls, [])

    def test_resume_revalidates_live_product_payload(self) -> None:
        self._execute(through="dynamic-products")
        self.calls.clear()
        with mock.patch.object(candidate, "_validate_products",
                               side_effect=candidate.CandidateError("retained payload changed")):
            summary = self._execute(through="dynamic-products")
        self.assertIn("retained payload changed", summary["error"])
        self.assertEqual(self.calls, [])

    def test_resume_rejects_output_symlink_even_when_bytes_match(self) -> None:
        self._execute(through="posix-family")
        path = self.work / "out/posix-family/execution.json"
        saved = path.with_name("saved.json")
        path.rename(saved)
        path.symlink_to(saved)
        summary = self._execute(through="posix-family")
        self.assertIn("physical checkout .work file", summary["error"])

    def test_prefix_is_never_reported_complete(self) -> None:
        summary = self._execute(through="static-products")
        self.assertFalse(summary["complete"])
        self.assertNotIn("error", summary)
        self.assertEqual(self.calls, ["static-products"])


class AttachmentTests(unittest.TestCase):
    def test_arm64_maps_only_the_x86_work_prefix(self) -> None:
        context = candidate.Context(ROOT, ROOT / ".work/aarch64/feature-complete", {}, dry_run=True)
        steps = candidate.plan()
        with mock.patch.object(candidate, "ARCH", native_arch.native_arch("aarch64")), \
                mock.patch.object(candidate, "WORK_PARENT", Path(".work/aarch64")):
            records = candidate.attachments(ROOT, context, steps)
        self.assertEqual(len(records), 4)
        self.assertTrue(all(record["state"] == "attached" for record in records))
        self.assertTrue(all(record["row_receipt"].startswith(".work/x86_64/") for record in records))
        with mock.patch.object(candidate, "ARCH", native_arch.native_arch("x86_64")):
            self.assertTrue(all(record["state"] == "mismatch" for record in candidate.attachments(ROOT, context, steps)))

    def test_a_row_naming_another_receipt_is_a_preflight_blocker(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT / ".work") as temporary:
            root = Path(temporary)
            (root / "compat/x86_64").mkdir(parents=True)
            text = (ROOT / "compat/x86_64/parity.toml").read_text(encoding="utf-8")
            receipt = 'receipt = ".work/x86_64/feature-complete/out/c-abi-compat-family/assessment.json"'
            self.assertEqual(text.count(receipt), 1)
            (root / "compat/x86_64/parity.toml").write_text(
                text.replace(receipt, 'receipt = ".work/x86_64/elsewhere/assessment.json"'),
                encoding="utf-8")
            context = candidate.Context(root, root / ".work/x86_64/feature-complete", {}, dry_run=True)
            records = {record["family"]: record for record in candidate.attachments(root, context, candidate.plan())}
            self.assertEqual(records["libc.c-abi-compat"]["state"], "mismatch")
            self.assertEqual(records["libc.resolver"]["state"], "attached")
            blockers = candidate.preflight(root, context, candidate.plan())
            self.assertTrue(any("elsewhere/assessment.json" in blocker for blocker in blockers))


class DynamicWorkPathTests(unittest.TestCase):
    def test_materialized_dynamic_full_run_dispatches_each_product_roster(self) -> None:
        from owned_dynamic_qualification import CASES, MALLOCNG_CASES

        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        for arch, failed_case in ((arch, failed) for arch in ("x86_64", "aarch64") for failed in ("", "package-corpus", "cross-dso")):
            with self.subTest(arch=arch, failed_case=failed_case), tempfile.TemporaryDirectory(prefix="materialized-full.", dir=scratch) as temporary:
                result = subprocess.run(
                    ["bash", "-c", r'''
set -T
uname() { printf 'Linux %s\n' "$CASE_ARCH"; }
function /usr/local/bin/crabc-x86_64-musl-gcc() { :; }
function /usr/local/bin/crabc-aarch64-musl-gcc() { :; }
timeout() { :; }
cmp() { :; }
trap 'check_basic_product() { mkdir -p "$1/share/crabc"; backend=accepted-c; if [ "$CASE_ARCH" = x86_64 ] && [ "${1##*/}" = second ]; then backend=mallocng; fi; printf "{\"allocator_backend\":\"%s\"}\n" "$backend" > "$1/share/crabc/dynamic-product-state.json"; }' DEBUG
python3() {
    if [ "$2" = - ]; then
        command python3 "$@"
    elif [ "${3:-}" = run ]; then
        printf 'case %s %s\n' "$7" "$9"
        if [ "$9" = "$FAILED_CASE" ] && [ "$7" = second ]; then return 1; fi
    elif [ "${3:-}" = finish ]; then
        printf 'finish\n'
    fi
}
source "$1" --work "$2"
''', str(ROOT / "compat/x86_64/run_materialized_dynamic_sysroot.sh"),
                     str(ROOT / "compat/x86_64/run_materialized_dynamic_sysroot.sh"),
                     str(Path(temporary) / "products")], cwd=ROOT,
                    env={**os.environ, "TMPDIR": str(scratch), "CASE_ARCH": arch, "FAILED_CASE": failed_case},
                    capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 1 if failed_case else 0, result.stdout + result.stderr)
                self.assertEqual("finish" in result.stdout.splitlines(), not failed_case)
                expected = []
                for product in ("installed", "second", "extracted"):
                    cases = MALLOCNG_CASES if arch == "x86_64" and product == "second" else CASES
                    cases = {case: value for case, value in cases.items() if case != "package-corpus"}
                    expected.extend(f"case {product} {case}" for case in cases)
                actual = [line for line in result.stdout.splitlines() if line.startswith("case ")]
                if arch == "x86_64" and failed_case == "cross-dso":
                    self.assertFalse(any(line.endswith(" package-corpus") for line in actual))
                else:
                    products = ("installed", "second") if arch == "x86_64" and failed_case else ("installed", "second", "extracted")
                    expected.extend(f"case {product} package-corpus" for product in products)
                    self.assertEqual(actual, expected)

    def test_materialized_dynamic_prepare_propagates_final_validation_failure(self) -> None:
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="materialized-prepare.", dir=scratch) as temporary:
            result = subprocess.run(
                ["bash", "-c", r'''
set -T
function /usr/local/bin/crabc-x86_64-musl-gcc() { :; }
timeout() { :; }
cmp() { :; }
trap 'check_basic_product() { :; }' DEBUG
python3() {
    if [ "$2" = - ]; then
        command python3 "$@"
    elif [ "${3:-}" = next ]; then
        printf 'dynamic qualification: installed product source is stale\n' >&2
        return 7
    fi
}
source "$1" --work "$2" --prepare
''', str(ROOT / "compat/x86_64/run_materialized_dynamic_sysroot.sh"),
                 str(ROOT / "compat/x86_64/run_materialized_dynamic_sysroot.sh"),
                 str(Path(temporary) / "prepared")], cwd=ROOT,
                env={**os.environ, "TMPDIR": str(scratch)},
                capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
            self.assertIn("installed product source is stale", result.stderr)
            self.assertNotIn("materialized dynamic products prepared", result.stdout)

    def test_candidate_work_rejects_existing_symlink(self) -> None:
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            parent = Path(temporary)
            target = parent / "physical"
            target.mkdir()
            link = parent / "link"
            link.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(candidate.CandidateError, "candidate --work must be physical"):
                candidate._work(ROOT, link)

    def test_new_cohort_rejects_existing_symlink_and_escape_paths_before_build(self) -> None:
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="materialized-paths.", dir=scratch) as temporary:
            parent = Path(temporary)
            (parent / "existing").mkdir()
            (parent / "physical").mkdir()
            (parent / "link").symlink_to(parent / "physical", target_is_directory=True)
            paths = (parent / "existing", parent / "link" / "new", parent / "../../../escaped")
            for path in paths:
                with self.subTest(path=path):
                    result = subprocess.run(
                        ["bash", str(ROOT / "compat/x86_64/run_materialized_dynamic_sysroot.sh"),
                         "--work", str(path)], cwd=ROOT,
                        env={**os.environ, "TMPDIR": str(scratch)},
                        capture_output=True, text=True, check=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("new physical checkout .work directory", result.stderr)
                    self.assertFalse((parent / "new").exists())

    def test_materialized_dynamic_resume_rejects_symlinked_work_before_running(self) -> None:
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="materialized-resume.", dir=scratch) as temporary:
            parent = Path(temporary)
            target = parent / "physical"
            target.mkdir()
            link = parent / "link"
            link.symlink_to(target, target_is_directory=True)
            result = subprocess.run(
                ["bash", str(ROOT / "compat/x86_64/run_materialized_dynamic_sysroot.sh"),
                 "--resume", str(link), "--next"], cwd=ROOT,
                env={**os.environ, "TMPDIR": str(scratch)},
                capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("physical checkout .work directory", result.stderr)
            self.assertEqual(list(target.iterdir()), [])

if __name__ == "__main__":
    unittest.main()
