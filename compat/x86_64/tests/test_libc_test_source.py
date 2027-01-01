from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[3]
MODULE_DIR = ROOT / "compat/x86_64"
WORKER = """
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import owned_libc_test as source
source.ROOT = Path(sys.argv[2])
source.pin = lambda: (sys.argv[3], sys.argv[4])
source.clean_environment = lambda: {**os.environ, 'LC_ALL': 'C', 'PATH': sys.argv[5] + ':/usr/bin:/bin', 'GIT_ALLOW_PROTOCOL': 'file', 'SOURCE_DATE_EPOCH': '1', 'TZ': 'UTC'}
print('ready', flush=True)
try:
    path, record = source.ensure_source()
    print(json.dumps({'path': str(path), 'record': record}), flush=True)
except Exception as error:
    print(json.dumps({'error': str(error)}), flush=True)
    sys.exit(1)
"""
GIT_WRAPPER = """#!/bin/sh
set -eu
for argument do
    if [ "$argument" = status ]; then printf 'validated\\n' >> "$SOURCE_TEST_GATE/validations"; fi
done
if [ "$1" = clone ]; then
    for destination do :; done
    mkdir "$destination"
    : > "$SOURCE_TEST_GATE/entered"
    while [ ! -f "$SOURCE_TEST_GATE/release" ]; do sleep 0.02; done
    rmdir "$destination"
fi
exec /usr/bin/git "$@"
"""


class SourceAcquisition(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="libc-source-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "upstream"
        self.repo.mkdir()
        self.git("init", "-q", str(self.repo))
        (self.repo / "source.c").write_text("int pinned;\n", encoding="utf-8")
        self.git("-C", str(self.repo), "add", "source.c")
        self.git("-C", str(self.repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
        self.revision = self.git("-C", str(self.repo), "rev-parse", "HEAD").strip()
        self.gate = self.root / "gate"
        self.gate.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        wrapper = self.bin / "git"
        wrapper.write_text(GIT_WRAPPER, encoding="utf-8")
        wrapper.chmod(0o755)
        arch = "aarch64" if platform.system() == "Linux" and platform.machine() in {"aarch64", "arm64"} else "x86_64"
        self.cache = self.root / ".work" / arch / "source-oracles" / f"laputa-libc-test-{self.revision}"
        self.stage = self.cache.parent / f".{self.cache.name}.clone"
        self.children: list[subprocess.Popen[bytes]] = []
        self.addCleanup(self.stop_children)

    def git(self, *args: str) -> str:
        return subprocess.check_output(["/usr/bin/git", *args], text=True, stderr=subprocess.PIPE)

    def worker(self, revision: str | None = None, repository: Path | None = None) -> subprocess.Popen[bytes]:
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", WORKER, str(MODULE_DIR), str(self.root), str(repository or self.repo), revision or self.revision, str(self.bin)],
            env={**os.environ, "SOURCE_TEST_GATE": str(self.gate)}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
            start_new_session=True,
        )
        self.children.append(child)
        self.assertEqual(child.stdout.readline().strip(), b"ready")
        return child

    def wait_entered(self) -> None:
        deadline = time.monotonic() + 10
        while not (self.gate / "entered").exists():
            self.assertLess(time.monotonic(), deadline, "clone did not reach gate")
            time.sleep(0.01)

    def stop_children(self) -> None:
        (self.gate / "release").touch(exist_ok=True)
        for child in self.children:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
            child.communicate(timeout=5)

    def finish(self, child: subprocess.Popen[bytes]) -> dict:
        output, stderr = child.communicate(timeout=15)
        self.assertTrue(output, stderr)
        result = json.loads(output)
        result["returncode"] = child.returncode
        return result

    def test_cold_concurrent_processes_share_one_validated_checkout(self) -> None:
        first = self.worker()
        self.wait_entered()
        self.assertTrue(self.stage.is_dir())
        second = self.worker()
        third = self.worker()
        self.assertEqual(select.select([second.stdout, third.stdout], [], [], 0.5)[0], [])
        (self.gate / "release").touch()
        results = [self.finish(child) for child in (first, second, third)]
        self.assertTrue(all(result["returncode"] == 0 for result in results), results)
        self.assertEqual({result["path"] for result in results}, {str(self.cache)})
        self.assertEqual({result["record"]["revision"] for result in results}, {self.revision})
        self.assertEqual((self.gate / "validations").read_text().splitlines(), ["validated"] * 3)
        self.assertFalse(self.stage.exists())
        (self.cache / "untracked").write_text("dirty", encoding="utf-8")
        dirty = self.finish(self.worker())
        self.assertEqual(dirty["returncode"], 1)
        self.assertIn("differs from pinned", dirty["error"])

    def test_stale_staging_and_symlinks_are_rejected(self) -> None:
        self.stage.mkdir(parents=True)
        stale = self.finish(self.worker())
        self.assertEqual(stale["returncode"], 1)
        self.assertIn("staging path already exists", stale["error"])
        self.stage.rmdir()
        self.cache.symlink_to(self.repo, target_is_directory=True)
        linked = self.finish(self.worker())
        self.assertEqual(linked["returncode"], 1)
        self.assertIn("symlink", linked["error"])
        self.cache.unlink()
        lock = self.cache.parent / f".{self.cache.name}.lock"
        lock.unlink()
        lock.symlink_to(self.repo / "source.c")
        unsafe_lock = self.finish(self.worker())
        self.assertEqual(unsafe_lock["returncode"], 1)
        self.assertIn("lock is unsafe", unsafe_lock["error"])

    def test_terminated_clone_cleans_its_stage(self) -> None:
        child = self.worker()
        self.wait_entered()
        child.send_signal(signal.SIGTERM)
        child.communicate(timeout=10)
        self.assertEqual(child.returncode, -signal.SIGTERM)
        self.assertFalse(self.stage.exists())
        self.assertFalse(self.cache.exists())

    def test_interrupted_clone_cleans_its_stage(self) -> None:
        child = self.worker()
        self.wait_entered()
        child.send_signal(signal.SIGINT)
        child.communicate(timeout=10)
        self.assertEqual(child.returncode, -signal.SIGINT)
        self.assertFalse(self.stage.exists())
        self.assertFalse(self.cache.exists())

    def test_terminated_waiter_leaves_active_clone_untouched(self) -> None:
        first = self.worker()
        self.wait_entered()
        waiter = self.worker()
        self.assertEqual(select.select([waiter.stdout], [], [], 0.5)[0], [])
        waiter.send_signal(signal.SIGTERM)
        waiter.communicate(timeout=10)
        self.assertEqual(waiter.returncode, -signal.SIGTERM)
        self.assertTrue(self.stage.is_dir())
        (self.gate / "release").touch()
        self.assertEqual(self.finish(first)["returncode"], 0)
        self.assertFalse(self.stage.exists())

    def test_symlinked_cache_parent_is_rejected(self) -> None:
        parent = self.cache.parent
        parent.parent.mkdir(parents=True)
        parent.symlink_to(self.repo, target_is_directory=True)
        result = self.finish(self.worker())
        self.assertEqual(result["returncode"], 1)
        self.assertIn("symlink", result["error"])

    def test_clone_and_checkout_failures_clean_their_stage(self) -> None:
        (self.gate / "release").touch()
        missing = self.finish(self.worker(repository=self.root / "missing"))
        self.assertEqual(missing["returncode"], 1)
        self.assertIn("cannot acquire", missing["error"])
        self.assertFalse(self.stage.exists())
        wrong_revision = "f" * 40
        failed = self.finish(self.worker(revision=wrong_revision))
        self.assertEqual(failed["returncode"], 1)
        self.assertIn("cannot check out", failed["error"])
        wrong_stage = self.cache.parent / f".laputa-libc-test-{wrong_revision}.clone"
        self.assertFalse(wrong_stage.exists())

    def test_existing_cache_wrong_revision_is_rejected(self) -> None:
        (self.gate / "release").touch()
        self.assertEqual(self.finish(self.worker())["returncode"], 0)
        (self.cache / "source.c").write_text("int other;\n", encoding="utf-8")
        self.git("-C", str(self.cache), "add", "source.c")
        self.git("-C", str(self.cache), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "other")
        wrong = self.finish(self.worker())
        self.assertEqual(wrong["returncode"], 1)
        self.assertIn("differs from pinned", wrong["error"])


if __name__ == "__main__":
    unittest.main()
