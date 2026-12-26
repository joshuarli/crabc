"""Checks that compare two builds compile the second one afresh."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TEST_ENVIRONMENT = "image"

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "compat/x86_64"))

import consumer_static_pie_lto as consumer  # noqa: E402
import native_rustc  # noqa: E402
from scripts import native_build_tools as tools  # noqa: E402


def load(path: str):
    """Load a builder by path: crt/ and builtins/ both have a build_x86_64.py."""
    spec = importlib.util.spec_from_file_location(path.replace("/", "_").removesuffix(".py"), ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helpers = load("builtins/build_x86_64.py")
bundle = load("crt/build_x86_64_bundle.py")

# Runs a gate with its product builder replaced by a record of the cache each
# build gets, and stops it after the second build.
GATE = r'''
function /usr/local/bin/crabc-x86_64-musl-gcc() { :; }
bash() { :; }
timeout() { :; }
python3() {
    case " $* " in
        *" $ROOT_UNDER_TEST/scripts/build_x86_64_owned_"*)
            local cache="${CRABC_PRIVATE_KACHE_DIR-shared}"
            if [ -d "$cache" ] && [ -z "$(ls -A "$cache")" ]; then cache=private-empty; fi
            printf '%s\n' "$cache" >>"$BUILDS"
            if [ "$(wc -l <"$BUILDS")" -eq 2 ]; then exit 0; fi ;;
        *" -m unittest "*|*" prepare --work "*) ;;
        *) command python3 "$@" ;;
    esac
}
source "$0"
'''


class IndependentSecondBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = ROOT / ".work" / tools.ARCHITECTURE["work_name"] / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        directory = tempfile.TemporaryDirectory(prefix="second-build.", dir=scratch)
        self.addCleanup(directory.cleanup)
        self.scratch = Path(directory.name)

    def test_each_gate_gives_only_its_second_build_an_empty_cache(self) -> None:
        for gate in ("run_materialized_dynamic_sysroot.sh", "run_owned_static_sysroot.sh",
                     "run_owned_combined_sysroot.sh"):
            with self.subTest(gate=gate):
                builds = self.scratch / f"{gate}.builds"
                environment = {name: value for name, value in os.environ.items() if name != tools.PRIVATE_CACHE}
                result = subprocess.run(
                    ["bash", "-c", GATE, str(ROOT / "compat/x86_64" / gate)], cwd=ROOT,
                    env={**environment, "TMPDIR": str(self.scratch), "BUILDS": str(builds),
                         "ROOT_UNDER_TEST": str(ROOT)},
                    capture_output=True, text=True, check=False)
                self.assertTrue(builds.is_file(), result.stdout + result.stderr)
                self.assertEqual(builds.read_text().splitlines(), ["shared", "private-empty"],
                                 result.stdout + result.stderr)

    def test_the_pinned_kache_compiles_again_in_a_private_cache(self) -> None:
        source = self.scratch / "unit.rs"
        source.write_text("#![no_std]\npub fn unit() -> u32 { 27 }\n")

        # Beside its source, kache 1.0.0 takes unit.rs for one of the crate's outputs and removes it.
        output = self.scratch / "output/unit.o"
        output.parent.mkdir()

        def compile_in(cache: Path) -> str:
            with mock.patch.dict(os.environ, {tools.PRIVATE_CACHE: str(cache)}):
                environment = {**tools.environment(), "PATH": "/opt/cargo/bin:/usr/local/bin:/usr/bin:/bin"}
            subprocess.run([*native_rustc.compile_command(), "--edition=2021", "--crate-name", "unit", "--crate-type", "lib",
                            "--emit=obj", str(source), "-o", str(output)],
                           env=environment, cwd=ROOT, check=True, capture_output=True)
            events = map(json.loads, (cache / "events.jsonl").read_text().splitlines())
            return [event["result"] for event in events if event["crate_name"] == "unit"][-1]

        first, second = self.scratch / "first", self.scratch / "second"
        first.mkdir()
        second.mkdir()
        self.assertEqual(compile_in(first), "miss")
        self.assertEqual(compile_in(first), "local_hit")
        self.assertEqual(compile_in(second), "miss")

    def recorder(self, build, compiles: int):
        """Wrap a build that compiles this many crates; list what kache did for each."""
        results: list[str] = []

        def recorded(*arguments, **keywords):
            result = build(*arguments, **keywords)
            events = Path(tools.cache_environment()["KACHE_CACHE_DIR"]) / "events.jsonl"
            results.extend(json.loads(event)["result"] for event in events.read_text().splitlines()[-compiles:])
            return result

        return results, recorded

    def build_helpers(self, cache: Path) -> tuple[list[str], dict[str, object]]:
        """Build and verify the helper archive outside .work, recording what kache did."""
        results, recorded = self.recorder(helpers.compile_object, 1)
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            output = Path(directory) / helpers.ARCHIVE_NAME
            with mock.patch.dict(os.environ, {tools.PRIVATE_CACHE: str(cache)}), \
                    mock.patch.object(helpers, "compile_object", recorded), \
                    mock.patch.object(sys, "argv", ["build", "--output", str(output), "--verify-reproducible"]), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(helpers.main(), 0)
                self.assertEqual(os.environ[tools.PRIVATE_CACHE], str(cache))
            return results, json.loads(output.with_suffix(".a.provenance.json").read_text())

    def test_the_helper_archive_is_compared_with_a_second_compile(self) -> None:
        cache = self.scratch / "cache"
        cache.mkdir()
        for first in ("miss", "local_hit"):
            results, provenance = self.build_helpers(cache)
            self.assertEqual(results, [first, "miss"])
            self.assertIs(provenance["reproducible"], True)

    def test_a_helper_compile_that_varies_is_caught(self) -> None:
        cache = self.scratch / "cache"
        cache.mkdir()
        kache, rustc = helpers.rustc()
        varying = self.scratch / "bin/rustc"
        varying.parent.mkdir()
        varying.write_text(f"""#!/bin/sh
case " $* " in *" --crate-name crabc_builtins_x86_64 "*) set -- "$@" -C "metadata=$(cat /proc/sys/kernel/random/uuid)" ;; esac
exec {rustc} "$@"
""")
        varying.chmod(0o755)
        with mock.patch.object(helpers, "rustc", lambda: [kache, str(varying)]), \
                self.assertRaisesRegex(helpers.BuildError, "produced different bytes"):
            self.build_helpers(cache)

    def test_startup_objects_are_compared_with_a_second_compile(self) -> None:
        cache = self.scratch / "cache"
        cache.mkdir()
        objdump = helpers.tool("llvm-objdump")
        with mock.patch.dict(os.environ, {tools.PRIVATE_CACHE: str(cache)}):
            results, recorded = self.recorder(bundle.run_build, 5)
            with mock.patch.object(bundle, "run_build", recorded), mock.patch.object(bundle, "stage_bundle"):
                bundle.build_bundle(bundle.argparse.Namespace(out_dir=ROOT / "target/second-build", llvm_objdump=objdump))
            self.assertEqual(results, ["miss"] * 10)
            results, recorded = self.recorder(consumer.command_record, 5)
            with mock.patch.object(consumer, "command_record", recorded):
                consumer.build_crt(self.scratch, consumer.deterministic_environment(Path(objdump).parent))
            self.assertEqual(results, ["local_hit"] * 5 + ["miss"] * 5)

    def test_the_memory_leaf_is_compared_with_a_second_compile(self) -> None:
        cache = self.scratch / "cache"
        cache.mkdir()
        with mock.patch.dict(os.environ, {tools.PRIVATE_CACHE: str(cache)}):
            environment = consumer.deterministic_environment(Path("/usr/bin"))
            results, recorded = self.recorder(consumer.command_record, 1)
            for first in ("miss", "local_hit"):
                work = self.scratch / first
                work.mkdir()
                results.clear()
                with mock.patch.object(consumer, "command_record", recorded):
                    # The symbol inspections after the two compiles run no compiler.
                    consumer.build_memory_leaf(work, environment, {"nm": helpers.tool("llvm-nm")})
                self.assertEqual(results[:2], [first, "miss"])


if __name__ == "__main__":
    unittest.main()
