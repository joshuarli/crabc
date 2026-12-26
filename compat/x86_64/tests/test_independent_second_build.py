"""The gates that compare two product builds compile the second one afresh."""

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

import native_rustc  # noqa: E402
from scripts import native_build_tools as tools  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
