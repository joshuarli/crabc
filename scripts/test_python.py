#!/usr/bin/env python3
"""Run selected unittest and XSH test modules in isolated, bounded workers.

The runner deliberately has a small surface: select every tracked
``test_*.py`` and ``test-*.xsh`` module, a directory of them, or one or more
files, then each ordinary file gets one worker process. An XSH module sits
directly in a ``tests/`` directory, runs under the ``xsht`` of a crabc image,
and is skipped with the reason elsewhere. Tests that launch the image
run on the host under ``bootstrap/xsht``. Modules listed in CASE_SHARDED_MODULES
are bounded into selected-case workers by default. This keeps module globals,
patches, and ``tempfile`` state from leaking between tests without making the
suite depend on a test framework.

A module that needs a particular environment names it in a top-level
``TEST_ENVIRONMENT = "<name>"`` assignment (see ``TestEnvironment``). The runner
reads it without importing the module and skips the module, with the reason,
wherever that environment is absent. A Python module without the assignment
runs everywhere.
"""

from __future__ import annotations

import argparse
import ast
import compileall
import enum
import fnmatch
import importlib.util
import json
import math
import os
import platform
import py_compile
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final


REPOSITORY_ROOT: Final = Path(__file__).resolve().parents[1]
WORK_ROOT_NAME: Final = ".work"
RUN_ROOT_NAME: Final = "python-test-runs"
BYTECODE_ROOT: Final = REPOSITORY_ROOT / WORK_ROOT_NAME / "python-test-bytecode"
SHARED_SCRATCH_ROOTS: Final = (Path("tmp"), Path("x86_64/tmp"))
DEFAULT_JOBS_CAP: Final = 4
MAX_JOBS: Final = 8
DEFAULT_TIMEOUT_SECONDS: Final = 300.0
DEFAULT_CASE_SHARD_SIZE: Final = 40
TERMINATION_GRACE_SECONDS: Final = 2.0
LOG_TAIL_BYTES: Final = 64 * 1024
PYTHON_TEST_PATTERN: Final = "test_*.py"
XSH_TEST_PATTERN: Final = "test-*.xsh"
XSH_TEST_DIRECTORY: Final = "tests"
# These tools build the image, so they use the XSH that bootstrap/ pins and not
# the older one inside the image.
IMAGE_TOOLS: Final = REPOSITORY_ROOT / "docker/image"
ALLOCATOR_NATIVE: Final = REPOSITORY_ROOT / "crabc-allocator/tests/test-native.xsh"
RESULT_PREFIX: Final = "CRABC_PYTHON_TEST_RESULT "
PROGRESS_PREFIX: Final = "CRABC_PYTHON_TEST_PROGRESS "
PARITY_LEDGER_TEST_MODULE: Final = "compat/x86_64/tests/test_parity_ledger.py"
# Modules whose cases share no class or module fixture, mapped to the default
# shard size that keeps one worker within DEFAULT_TIMEOUT_SECONDS.
CASE_SHARDED_MODULES: Final = {
    PARITY_LEDGER_TEST_MODULE: DEFAULT_CASE_SHARD_SIZE,
    "compat/x86_64/tests/test_owned_posix_native_observations.py": 6,
    "compat/x86_64/tests/test_owned_posix_static_products.py": 6,
    "compat/allocator/tests/test_x86_64_m2_vm.py": 12,
    "compat/allocator/tests/test_x86_64_fault_seam_inventory.py": 9,
    "compat/allocator/tests/test_architecture_ratchet.py": 10,
    "scripts/tests/test_prepare_worktree.py": 4,
}


class TestPythonError(RuntimeError):
    """A selection, workspace, or worker-protocol contract violation."""


ENVIRONMENT_ATTRIBUTE: Final = "TEST_ENVIRONMENT"
PINNED_IMAGE_MARKER: Final = Path("/opt/musl-1.2.6/.crabc-oracle")
NETWORK_INTERFACES: Final = Path("/sys/class/net")


class TestEnvironment(enum.Enum):
    """The closed set of environments a module may require."""

    HOST = "host"
    DOCKER_HOST = "docker-host"
    LINUX_X86_64 = "linux-x86_64"
    IMAGE = "image"
    IMAGE_OFFLINE = "image-offline"
    CRABC_IMAGE = "crabc-image"
    LINUX_HOST = "linux-host"
    AARCH64 = "aarch64"
    SUPPLIED_PRODUCT = "supplied-product"

    @property
    def description(self) -> str:
        return {
            TestEnvironment.HOST: "a host outside the pinned image",
            TestEnvironment.DOCKER_HOST: "a Docker host outside the Crabc images",
            TestEnvironment.LINUX_X86_64: "native Linux/x86-64, on the host or in the pinned image",
            TestEnvironment.IMAGE: "the pinned x86-64 image (scripts/lanes/rust-check.sh)",
            TestEnvironment.IMAGE_OFFLINE: (
                "the pinned x86-64 image without network "
                "(CRABC_RUST_CHECK_NETWORK=none scripts/lanes/rust-check.sh)"
            ),
            TestEnvironment.CRABC_IMAGE: "the pinned XSH of a crabc image, x86-64 or AArch64",
            TestEnvironment.LINUX_HOST: (
                "a Linux/x86-64 host outside the pinned image, with Docker and the pinned image"
            ),
            TestEnvironment.AARCH64: "native Linux/AArch64 (the arm64 Linux VM)",
            TestEnvironment.SUPPLIED_PRODUCT: (
                "the runner that supplies its installed product; it never runs in the suite"
            ),
        }[self]


HOST_ENVIRONMENTS: Final = (TestEnvironment.HOST, TestEnvironment.LINUX_HOST, TestEnvironment.DOCKER_HOST)


@dataclass(frozen=True)
class HostEnvironment:
    """The facts that decide which TestEnvironment values this process satisfies."""

    linux: bool
    machine: str
    in_pinned_image: bool
    offline: bool
    docker: bool
    in_crabc_image: bool

    @classmethod
    def detect(cls) -> HostEnvironment:
        linux = sys.platform == "linux"
        machine = platform.machine()
        in_crabc_image = linux and PINNED_IMAGE_MARKER.is_file()
        in_pinned_image = in_crabc_image and machine == "x86_64"
        offline = linux and not any(
            entry.name != "lo" and entry.is_dir() for entry in NETWORK_INTERFACES.iterdir()
        )
        docker = shutil.which("docker") is not None
        return cls(linux, machine, in_pinned_image, offline, docker, in_crabc_image)

    def satisfies(self, required: TestEnvironment) -> bool:
        linux_x86_64 = self.linux and self.machine == "x86_64"
        return {
            TestEnvironment.HOST: not self.in_pinned_image,
            TestEnvironment.DOCKER_HOST: self.docker and not self.in_crabc_image,
            TestEnvironment.LINUX_X86_64: linux_x86_64,
            TestEnvironment.IMAGE: self.in_pinned_image,
            TestEnvironment.IMAGE_OFFLINE: self.in_pinned_image and self.offline,
            TestEnvironment.LINUX_HOST: linux_x86_64 and not self.in_pinned_image and self.docker,
            TestEnvironment.AARCH64: self.linux and self.machine == "aarch64",
            TestEnvironment.SUPPLIED_PRODUCT: False,
            TestEnvironment.CRABC_IMAGE: self.in_crabc_image,
        }[required]


@dataclass(frozen=True)
class EnvironmentSkip:
    """A selected module that this environment cannot run, with its reason."""

    module: Path
    required: TestEnvironment

    @property
    def reason(self) -> str:
        return f"needs {self.required.description}"


@dataclass(frozen=True)
class WorkerPaths:
    """The private writable directories provided to one test module."""

    root: Path
    temporary: Path
    scratch: Path
    reports: Path
    stdout: Path
    stderr: Path


@dataclass(frozen=True)
class TestJob:
    """One module or an isolated, selected-case subset of one module."""

    module: Path
    case_ids: tuple[str, ...] = ()


@dataclass
class ActiveWorker:
    """A started module process and its immutable accounting information."""

    index: int
    module: Path
    process: subprocess.Popen[bytes]
    started_at: float
    paths: WorkerPaths
    case_ids: tuple[str, ...]


@dataclass(frozen=True)
class WorkerProgress:
    """Last flushed case boundary, usable when a worker has no final record."""

    tests_started: int
    tests_completed: int
    tests_passed: int
    tests_skipped: int
    skip_events: int
    expected_failures: int
    current_test_id: str | None
    current_started_at: float | None
    last_test_id: str | None
    last_elapsed_seconds: float | None


@dataclass(frozen=True)
class WorkerPayload:
    """The typed final worker record, including selected-case completion proof."""

    tests_run: int
    tests_passed: int
    tests_skipped: int
    skip_events: int
    expected_failures: int
    failures: int
    errors: int
    discovery_errors: int
    completed_case_ids: tuple[str, ...]


@dataclass(frozen=True)
class ModuleResult:
    """One module's final outcome, retained in discovery order."""

    index: int
    module: Path
    status: str
    elapsed_seconds: float
    tests_run: int
    tests_completed: int
    tests_passed: int
    tests_skipped: int
    skip_events: int
    expected_failures: int
    exit_code: int | None
    paths: WorkerPaths
    case_ids: tuple[str, ...]
    current_test_id: str | None
    current_test_elapsed_seconds: float | None


def relative_to_repository(path: Path) -> str:
    """Render a checked repository descendant without exposing host paths."""

    return path.relative_to(REPOSITORY_ROOT).as_posix()


def require_directory_without_symlink(path: Path, description: str, *, create: bool) -> Path:
    """Return a physical directory while refusing a symlink at this boundary."""

    if create:
        path.mkdir(parents=True, exist_ok=True)
    try:
        metadata = path.lstat()
    except FileNotFoundError as error:
        raise TestPythonError(f"{description} does not exist: {path}") from error
    if stat.S_ISLNK(metadata.st_mode):
        raise TestPythonError(f"{description} must not be a symlink: {path}")
    if not stat.S_ISDIR(metadata.st_mode):
        raise TestPythonError(f"{description} must be a directory: {path}")
    resolved = path.resolve(strict=True)
    if resolved != path:
        raise TestPythonError(f"{description} must be a physical checkout path: {path}")
    return resolved


def resolve_selected_path(raw: str, description: str) -> Path:
    """Resolve one existing repository-relative path without crossing symlinks."""

    requested = Path(raw)
    if requested.is_absolute() or not requested.parts:
        raise TestPythonError(f"{description} must be a non-empty repository-relative path: {raw}")

    candidate = REPOSITORY_ROOT
    for component in requested.parts:
        if component in ("", ".", ".."):
            raise TestPythonError(f"{description} must not contain traversal: {raw}")
        candidate /= component
        if os.path.lexists(candidate) and candidate.is_symlink():
            raise TestPythonError(f"{description} must not cross a symlink: {raw}")

    if not candidate.exists():
        raise TestPythonError(f"discovery error: {description} does not exist: {raw}")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(REPOSITORY_ROOT):
        raise TestPythonError(f"{description} escapes the checkout: {raw}")
    if resolved != candidate:
        raise TestPythonError(f"{description} must be a physical checkout path: {raw}")
    return resolved


def module_paths_in_directory(directory: Path, pattern: str) -> list[Path]:
    """Find regular matching modules and reject symlinked discovery inputs."""

    if Path(pattern).name != pattern:
        raise TestPythonError(f"test pattern must match filenames only: {pattern}")

    def on_walk_error(error: OSError) -> None:
        reason = error.strerror or str(error)
        raise TestPythonError(f"discovery error: unable to read selected directory: {reason}")

    modules: list[Path] = []
    try:
        walked = os.walk(directory, followlinks=False, onerror=on_walk_error)
        for current, directories, filenames in walked:
            current_path = Path(current)
            for name in directories:
                if (current_path / name).is_symlink():
                    raise TestPythonError(
                        f"discovery error: selected directory contains a symlink: "
                        f"{relative_to_repository(current_path / name)}"
                    )
            for name in filenames:
                path = current_path / name
                if not fnmatch.fnmatch(name, pattern):
                    continue
                if path.is_symlink():
                    raise TestPythonError(
                        f"discovery error: selected test module is a symlink: "
                        f"{relative_to_repository(path)}"
                    )
                if not path.is_file():
                    raise TestPythonError(
                        f"discovery error: selected test module is not a regular file: "
                        f"{relative_to_repository(path)}"
                    )
                modules.append(path.resolve(strict=True))
    except OSError as error:
        on_walk_error(error)
    return sorted(modules, key=relative_to_repository)


def tracked_modules(pattern: str) -> list[Path]:
    """Every tracked module matching the filename pattern, except this runner."""

    listed = subprocess.run(
        ["git", "-C", str(REPOSITORY_ROOT), "ls-files", "-z", "--cached"],
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if listed.returncode != 0:
        raise TestPythonError(
            "discovery error: git ls-files failed: " + listed.stderr.decode(errors="replace").strip()
        )
    runner = Path(__file__).resolve()
    modules: list[Path] = []
    for raw in listed.stdout.decode().split("\0"):
        if not raw or not fnmatch.fnmatch(Path(raw).name, pattern):
            continue
        module = resolve_selected_path(raw, "tracked test module")
        if module != runner:
            modules.append(module)
    return sorted(modules, key=relative_to_repository)


def required_environment(module: Path) -> TestEnvironment | None:
    """Read a module's top-level TEST_ENVIRONMENT literal without importing it."""

    if module.suffix == ".xsh":
        if module == ALLOCATOR_NATIVE:
            return TestEnvironment.DOCKER_HOST
        if module.is_relative_to(IMAGE_TOOLS):
            return TestEnvironment.HOST
        return TestEnvironment.CRABC_IMAGE
    try:
        tree = ast.parse(module.read_bytes(), filename=relative_to_repository(module))
    except (OSError, SyntaxError) as error:
        raise TestPythonError(
            f"discovery error: cannot read {relative_to_repository(module)}: {error}"
        ) from error
    for node in tree.body:
        if not isinstance(node, ast.Assign) or not any(
            isinstance(target, ast.Name) and target.id == ENVIRONMENT_ATTRIBUTE
            for target in node.targets
        ):
            continue
        value = node.value
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            raise TestPythonError(
                f"{relative_to_repository(module)}: {ENVIRONMENT_ATTRIBUTE} must be a string literal"
            )
        try:
            return TestEnvironment(value.value)
        except ValueError as error:
            known = ", ".join(environment.value for environment in TestEnvironment)
            raise TestPythonError(
                f"{relative_to_repository(module)}: unknown {ENVIRONMENT_ATTRIBUTE} "
                f"{value.value!r}; expected one of {known}"
            ) from error
    return None


def partition_by_environment(
    modules: Sequence[Path], host: HostEnvironment
) -> tuple[list[Path], list[EnvironmentSkip]]:
    """Split modules into those this environment runs and those it must skip."""

    runnable: list[Path] = []
    skipped: list[EnvironmentSkip] = []
    for module in modules:
        required = required_environment(module)
        if required is None or host.satisfies(required):
            runnable.append(module)
        else:
            skipped.append(EnvironmentSkip(module, required))
    return runnable, skipped


def select_modules(args: argparse.Namespace) -> list[Path]:
    """Turn the focused command-line selection into a stable module list."""

    patterns = (PYTHON_TEST_PATTERN, XSH_TEST_PATTERN) if args.pattern is None else (args.pattern,)
    if args.all:
        modules = sorted(
            {module for pattern in patterns for module in tracked_modules(pattern)},
            key=relative_to_repository,
        )
    elif args.directory is not None:
        directory = resolve_selected_path(args.directory, "test directory")
        if not directory.is_dir():
            raise TestPythonError(f"test directory must be a directory: {args.directory}")
        modules = sorted(
            {module for pattern in patterns for module in module_paths_in_directory(directory, pattern)},
            key=relative_to_repository,
        )
    else:
        modules = []
        seen: set[Path] = set()
        for raw in args.modules:
            module = resolve_selected_path(raw, "test module")
            if module.suffix not in (".py", ".xsh") or not module.is_file():
                raise TestPythonError(f"test module must be a regular Python or XSH file: {raw}")
            if module not in seen:
                modules.append(module)
                seen.add(module)

    if not modules:
        raise TestPythonError("discovery error: selection matched zero test modules")
    for module in modules:
        if module.suffix == ".xsh" and module.parent.name != XSH_TEST_DIRECTORY:
            raise TestPythonError(
                f"discovery error: XSH test module must sit directly in a "
                f"{XSH_TEST_DIRECTORY}/ directory: {relative_to_repository(module)}"
            )
    return modules


def test_cases_in_suite(suite: unittest.TestSuite | unittest.TestCase) -> list[unittest.TestCase]:
    """Flatten discovery without running test setup or test bodies."""

    if isinstance(suite, unittest.TestSuite):
        cases: list[unittest.TestCase] = []
        for child in suite:
            cases.extend(test_cases_in_suite(child))
        return cases
    if not isinstance(suite, unittest.TestCase):
        raise TestPythonError("discovery error: suite contains a non-test case")
    return [suite]


def shardable_case_ids(module: Path) -> tuple[str, ...]:
    """Discover a shardable module's tests once, solely to form safe case shards."""

    if relative_to_repository(module) not in CASE_SHARDED_MODULES:
        raise TestPythonError(
            "case sharding is limited to " + ", ".join(sorted(CASE_SHARDED_MODULES))
        )
    original_dont_write_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        suite = unittest.defaultTestLoader.discover(str(module.parent), pattern=module.name)
    finally:
        sys.dont_write_bytecode = original_dont_write_bytecode
    case_ids = tuple(case.id() for case in test_cases_in_suite(suite))
    if len(set(case_ids)) != len(case_ids):
        raise TestPythonError("case-shard discovery produced duplicate test IDs")
    return case_ids


def sharded_jobs(module: Path, shard_size: int) -> list[TestJob]:
    """Form bounded jobs from a module whose cases are process-safe to shard."""

    case_ids = shardable_case_ids(module)
    if not case_ids:
        # Preserve the ordinary zero-test outcome instead of silently passing
        # an empty selected-case shard.
        return [TestJob(module)]
    return [
        TestJob(module, case_ids[index : index + shard_size])
        for index in range(0, len(case_ids), shard_size)
    ]


def select_jobs(
    args: argparse.Namespace, host: HostEnvironment
) -> tuple[list[TestJob], list[EnvironmentSkip]]:
    """Skip modules outside their environment, then shard only process-safe modules."""

    selected = select_modules(args)
    if args.case_ids and (args.directory is not None or args.all or len(selected) != 1):
        raise TestPythonError("selected cases require exactly one --module selection")
    if args.host_only:
        selected = [module for module in selected if required_environment(module) in HOST_ENVIRONMENTS]
    modules, skipped = partition_by_environment(selected, host)
    return jobs_for_modules(args, modules), skipped


def jobs_for_modules(args: argparse.Namespace, modules: Sequence[Path]) -> list[TestJob]:
    """Form jobs for modules that this environment runs."""

    if not modules:
        return []
    if args.case_ids:
        if len(set(args.case_ids)) != len(args.case_ids):
            raise TestPythonError("selected cases must not contain duplicate test IDs")
        if modules[0].suffix == ".xsh":
            raise TestPythonError("--case selects unittest IDs; an XSH module runs whole")
        case_ids = tuple(args.case_ids)
        if args.case_shard_size is None:
            return [TestJob(modules[0], case_ids)]
        return [
            TestJob(modules[0], case_ids[index : index + args.case_shard_size])
            for index in range(0, len(case_ids), args.case_shard_size)
        ]

    if args.no_case_sharding:
        return [TestJob(module) for module in modules]

    sharded_modules = [
        module
        for module in modules
        if relative_to_repository(module) in CASE_SHARDED_MODULES
    ]
    if args.case_shard_size is not None and not sharded_modules:
        raise TestPythonError(
            "case sharding without --case is limited to "
            + ", ".join(sorted(CASE_SHARDED_MODULES))
        )
    jobs: list[TestJob] = []
    for module in modules:
        if module in sharded_modules:
            shard_size = args.case_shard_size or CASE_SHARDED_MODULES[
                relative_to_repository(module)
            ]
            jobs.extend(sharded_jobs(module, shard_size))
        else:
            jobs.append(TestJob(module))
    return jobs


def worker_paths(run_root: Path, index: int, module: Path) -> WorkerPaths:
    """Create a unique, stable-named private directory for one module."""

    stem = "".join(character if character.isalnum() else "-" for character in module.stem)
    root = run_root / "modules" / f"{index:03d}-{stem}"
    temporary = root / "tmp"
    scratch = root / "scratch"
    reports = root / "reports"
    for directory in (temporary, scratch, reports):
        directory.mkdir(parents=True, exist_ok=False)
    return WorkerPaths(
        root=root,
        temporary=temporary,
        scratch=scratch,
        reports=reports,
        stdout=root / "stdout.log",
        stderr=root / "stderr.log",
    )


def worker_environment(paths: WorkerPaths, run_root: Path) -> dict[str, str]:
    """Give a module only checkout-contained defaults for its mutable state."""

    environment = dict(os.environ)
    environment.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPYCACHEPREFIX": str(BYTECODE_ROOT),
            "PYTHONUNBUFFERED": "1",
            "TMPDIR": str(paths.temporary),
            "TEMP": str(paths.temporary),
            "TMP": str(paths.temporary),
            "CRABC_PYTHON_TEST_RUN_ROOT": str(run_root),
            "CRABC_PYTHON_TEST_WORK_ROOT": str(paths.root),
            "CRABC_PYTHON_TEST_SCRATCH": str(paths.scratch),
            "CRABC_PYTHON_TEST_REPORTS": str(paths.reports),
            # The allocator unit modules import `compat/allocator/run.py`,
            # whose own temporary/report roots are selected at import time.
            "CRABC_WORK_DIR": str(paths.root),
        }
    )
    return environment


def compile_tracked_modules() -> None:
    """Compile every tracked module once, for all workers to read.

    Many tests load a module hundreds of times, and workers write no bytecode.
    Python checks the source's hash, so a changed module is never read stale.
    """

    previous, sys.pycache_prefix = sys.pycache_prefix, str(BYTECODE_ROOT)
    try:
        for module in tracked_modules("*.py"):
            cached = Path(importlib.util.cache_from_source(str(module)))
            # A hash-checked file holds the magic number, the flags and the hash.
            header = importlib.util.MAGIC_NUMBER + b"\x03\0\0\0" + importlib.util.source_hash(module.read_bytes())
            if cached.is_file() and cached.read_bytes().startswith(header):
                continue
            compileall.compile_file(module, quiet=2, invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
    finally:
        sys.pycache_prefix = previous


def start_worker(index: int, job: TestJob, paths: WorkerPaths, run_root: Path) -> ActiveWorker:
    """Start one isolated worker with captured logs and a new process group."""

    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker",
        relative_to_repository(job.module),
    ]
    for case_id in job.case_ids:
        command.extend(("--worker-case", case_id))
    with paths.stdout.open("wb") as stdout, paths.stderr.open("wb") as stderr:
        process = subprocess.Popen(
            command,
            cwd=REPOSITORY_ROOT,
            env=worker_environment(paths, run_root),
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
    return ActiveWorker(index, job.module, process, time.monotonic(), paths, job.case_ids)


def read_log_tail(path: Path) -> str:
    """Read enough of a log to find the trailing worker protocol record."""

    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(max(0, size - LOG_TAIL_BYTES))
        return stream.read().decode("utf-8", errors="replace")


def worker_payload(path: Path) -> WorkerPayload | None:
    """Return the final typed worker record, never arbitrary test output."""

    for line in reversed(read_log_tail(path).splitlines()):
        if not line.startswith(RESULT_PREFIX):
            continue
        try:
            decoded = json.loads(line.removeprefix(RESULT_PREFIX))
        except json.JSONDecodeError:
            return None
        if not isinstance(decoded, dict):
            return None
        expected = {
            "tests_run",
            "tests_passed",
            "tests_skipped",
            "skip_events",
            "expected_failures",
            "failures",
            "errors",
            "discovery_errors",
            "completed_case_ids",
        }
        if set(decoded) != expected:
            return None
        counts = (
            decoded["tests_run"],
            decoded["tests_passed"],
            decoded["tests_skipped"],
            decoded["skip_events"],
            decoded["expected_failures"],
            decoded["failures"],
            decoded["errors"],
            decoded["discovery_errors"],
        )
        completed_case_ids = decoded["completed_case_ids"]
        if (
            any(type(value) is not int or value < 0 for value in counts)
            or decoded["tests_passed"]
            + decoded["tests_skipped"]
            + decoded["expected_failures"]
            > decoded["tests_run"]
            or decoded["tests_skipped"] > decoded["skip_events"]
            or not isinstance(completed_case_ids, list)
            or any(not isinstance(case_id, str) for case_id in completed_case_ids)
        ):
            return None
        return WorkerPayload(*counts, tuple(completed_case_ids))
    return None


def worker_progress(path: Path) -> WorkerProgress | None:
    """Read the last complete per-case checkpoint from one private worker log."""

    for line in reversed(read_log_tail(path).splitlines()):
        if not line.startswith(PROGRESS_PREFIX):
            continue
        try:
            decoded = json.loads(line.removeprefix(PROGRESS_PREFIX))
        except json.JSONDecodeError:
            continue
        if not isinstance(decoded, dict) or set(decoded) != {
            "tests_started",
            "tests_completed",
            "tests_passed",
            "tests_skipped",
            "skip_events",
            "expected_failures",
            "current_test_id",
            "current_started_at",
            "last_test_id",
            "last_elapsed_seconds",
        }:
            continue
        started = decoded["tests_started"]
        completed = decoded["tests_completed"]
        passed = decoded["tests_passed"]
        skipped = decoded["tests_skipped"]
        skip_events = decoded["skip_events"]
        expected_failures = decoded["expected_failures"]
        if (
            type(started) is not int
            or type(completed) is not int
            or type(passed) is not int
            or type(skipped) is not int
            or type(skip_events) is not int
            or type(expected_failures) is not int
            or started < completed
            or completed < 0
            or passed < 0
            or skipped < 0
            or skip_events < skipped
            or expected_failures < 0
            or passed + skipped + expected_failures > completed
        ):
            continue
        current = decoded["current_test_id"]
        current_started_at = decoded["current_started_at"]
        last = decoded["last_test_id"]
        last_elapsed = decoded["last_elapsed_seconds"]
        if current is not None and not isinstance(current, str):
            continue
        if last is not None and not isinstance(last, str):
            continue
        if current_started_at is not None and (
            type(current_started_at) not in (int, float)
            or not math.isfinite(current_started_at)
        ):
            continue
        if last_elapsed is not None and (
            type(last_elapsed) not in (int, float)
            or not math.isfinite(last_elapsed)
            or last_elapsed < 0
        ):
            continue
        return WorkerProgress(
            started,
            completed,
            passed,
            skipped,
            skip_events,
            expected_failures,
            current,
            current_started_at,
            last,
            last_elapsed,
        )
    return None


def signal_group(process_group: int, signal_number: int) -> bool:
    """Send one signal to a worker group; report whether the group still exists."""

    try:
        os.killpg(process_group, signal_number)
    except ProcessLookupError:
        return False
    except PermissionError:
        # macOS refuses kill(2) with EPERM for a process group whose remaining
        # members are all zombies; Linux reports such a group as signalled.
        if sys.platform != "darwin":
            raise
    return True


def group_is_alive(process_group: int) -> bool:
    """Ask the kernel whether a worker's original process group remains."""

    return signal_group(process_group, 0)


def process_group_has_live_members(process_group: int) -> bool:
    """Detect non-zombie descendants left in a finished worker's group."""

    if not group_is_alive(process_group):
        return False
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                fields = (entry / "stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()
                state, group = fields[0], int(fields[2])
            except (IndexError, OSError, ValueError):
                continue
            if group == process_group and state not in ("X", "Z"):
                return True
    except OSError:
        # The worker group still exists but `/proc` could not establish that
        # it is zombie-only. Treat it as live rather than silently passing.
        return True
    return False


def terminate_worker_group(worker: ActiveWorker) -> None:
    """Terminate one timed-out/interrupted worker group, then reap its leader."""

    process = worker.process
    process_group = process.pid
    signal_group(process_group, signal.SIGTERM)

    deadline = time.monotonic() + TERMINATION_GRACE_SECONDS
    while group_is_alive(process_group) and time.monotonic() < deadline:
        process.poll()
        time.sleep(0.05)
    if group_is_alive(process_group):
        signal_group(process_group, signal.SIGKILL)
    try:
        process.wait(timeout=TERMINATION_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        # A direct child that ignored both group signals is still reaped before
        # returning; its process group was already sent SIGKILL above.
        process.kill()
        process.wait()


def completed_result(worker: ActiveWorker, status: str | None = None) -> ModuleResult:
    """Classify a reaped worker without printing its captured output."""

    elapsed = time.monotonic() - worker.started_at
    exit_code = worker.process.returncode
    payload = worker_payload(worker.paths.stdout)
    progress = worker_progress(worker.paths.stdout)
    tests_run = 0 if payload is None else payload.tests_run
    tests_completed = tests_run
    tests_passed = 0 if payload is None else payload.tests_passed
    tests_skipped = 0 if payload is None else payload.tests_skipped
    skip_events = 0 if payload is None else payload.skip_events
    expected_failures = 0 if payload is None else payload.expected_failures
    current_test_id = None
    current_test_elapsed_seconds = None
    if progress is not None:
        if payload is None:
            tests_run = progress.tests_started
        tests_completed = progress.tests_completed
        if payload is None:
            tests_passed = progress.tests_passed
            tests_skipped = progress.tests_skipped
            skip_events = progress.skip_events
            expected_failures = progress.expected_failures
        current_test_id = progress.current_test_id
        if progress.current_started_at is not None:
            current_test_elapsed_seconds = max(
                0.0, time.monotonic() - progress.current_started_at
            )
    if status is not None:
        return ModuleResult(
            worker.index,
            worker.module,
            status,
            elapsed,
            tests_run,
            tests_completed,
            tests_passed,
            tests_skipped,
            skip_events,
            expected_failures,
            exit_code,
            worker.paths,
            worker.case_ids,
            current_test_id,
            current_test_elapsed_seconds,
        )
    if payload is None:
        return ModuleResult(
            worker.index,
            worker.module,
            "worker-protocol-error",
            elapsed,
            tests_run,
            tests_completed,
            tests_passed,
            tests_skipped,
            skip_events,
            expected_failures,
            exit_code,
            worker.paths,
            worker.case_ids,
            current_test_id,
            current_test_elapsed_seconds,
        )
    selected_cases_complete = (
        not worker.case_ids
        or (
            payload.tests_run == len(worker.case_ids)
            and payload.completed_case_ids == worker.case_ids
        )
    )
    if payload.discovery_errors:
        state = "discovery-error"
    elif not selected_cases_complete:
        state = "incomplete-selection"
    elif exit_code != 0 or payload.failures or payload.errors:
        state = "failed"
    elif payload.tests_run == 0:
        state = "unverified" if payload.skip_events else "zero-tests"
    elif payload.tests_skipped == payload.tests_run and payload.tests_passed == 0:
        state = "unverified"
    else:
        state = "passed"
    return ModuleResult(
        worker.index,
        worker.module,
        state,
        elapsed,
        tests_run,
        tests_completed,
        tests_passed,
        tests_skipped,
        skip_events,
        expected_failures,
        exit_code,
        worker.paths,
        worker.case_ids,
        current_test_id,
        current_test_elapsed_seconds,
    )


def terminate_active_workers(active: Iterable[ActiveWorker]) -> None:
    """Use the bounded group cleanup path for every currently active worker."""

    for worker in active:
        terminate_worker_group(worker)


def run_modules(jobs_to_run: Sequence[TestJob], jobs: int, timeout_seconds: float, run_root: Path) -> tuple[list[ModuleResult], int | None]:
    """Schedule isolated module or selected-case jobs in stable discovery order."""

    pending = iter(enumerate(jobs_to_run, start=1))
    active: dict[int, ActiveWorker] = {}
    results: list[ModuleResult] = []
    interrupted_by: int | None = None

    def note_interruption(signum: int, _frame: object) -> None:
        nonlocal interrupted_by
        interrupted_by = signum

    previous_handlers = {
        signum: signal.signal(signum, note_interruption) for signum in (signal.SIGINT, signal.SIGTERM)
    }
    try:
        exhausted = False
        while active or not exhausted:
            if interrupted_by is not None:
                terminate_active_workers(active.values())
                return results, interrupted_by

            while len(active) < jobs and not exhausted:
                try:
                    index, job = next(pending)
                except StopIteration:
                    exhausted = True
                    break
                paths = worker_paths(run_root, index, job.module)
                active[index] = start_worker(index, job, paths, run_root)

            made_progress = False
            now = time.monotonic()
            for index in sorted(tuple(active)):
                worker = active[index]
                if worker.process.poll() is not None:
                    worker.process.wait()
                    if process_group_has_live_members(worker.process.pid):
                        terminate_worker_group(worker)
                        results.append(completed_result(worker, "process-group-leak"))
                    else:
                        results.append(completed_result(worker))
                    del active[index]
                    made_progress = True
                elif now - worker.started_at >= timeout_seconds:
                    terminate_worker_group(worker)
                    results.append(completed_result(worker, "timeout"))
                    del active[index]
                    made_progress = True

            if not made_progress and active:
                time.sleep(0.05)
    except BaseException:
        terminate_active_workers(active.values())
        raise
    finally:
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)
    return results, None


def describe_result(result: ModuleResult) -> str:
    """Make one concise, ordered failure line without copying child output."""

    logs = f"{relative_to_repository(result.paths.stdout)}, {relative_to_repository(result.paths.stderr)}"
    exit_detail = "" if result.exit_code is None else f", exit={result.exit_code}"
    progress_detail = f", completed={result.tests_completed}"
    if result.current_test_id is not None:
        current_elapsed = ""
        if result.current_test_elapsed_seconds is not None:
            current_elapsed = f" {result.current_test_elapsed_seconds:.1f}s"
        progress_detail += f", current={result.current_test_id}{current_elapsed}"
    return (
        f"  {result.status.upper()} {relative_to_repository(result.module)} "
        f"({result.elapsed_seconds:.1f}s, tests={result.tests_run}, passed={result.tests_passed}, "
        f"skipped={result.tests_skipped}, skip_events={result.skip_events}, "
        f"expected_failures={result.expected_failures}{progress_detail}"
        f"{exit_detail}; logs: {logs})"
    )


def print_summary(
    results: Sequence[ModuleResult],
    skipped: Sequence[EnvironmentSkip],
    jobs: int,
    run_root: Path,
    started_at: float,
) -> int:
    """Print a compact outcome and return the suite exit status."""

    ordered = sorted(results, key=lambda result: result.index)
    failures = [result for result in ordered if result.status != "passed"]
    tests_run = sum(result.tests_run for result in ordered)
    tests_completed = sum(result.tests_completed for result in ordered)
    tests_passed = sum(result.tests_passed for result in ordered)
    tests_skipped = sum(result.tests_skipped for result in ordered)
    skip_events = sum(result.skip_events for result in ordered)
    expected_failures = sum(result.expected_failures for result in ordered)
    elapsed = time.monotonic() - started_at
    artifact_root = relative_to_repository(run_root)
    sharded = any(result.case_ids for result in ordered)
    unit = "jobs" if sharded else "modules"
    # Retain successful-module timings too: throughput decisions need the
    # whole workload, not only the slow modules that happened to fail. This
    # private run owns the sidecar; no shared timing cache or scheduler state.
    summary = {
        "schema": 1,
        "jobs": jobs,
        "tests_run": tests_run,
        "tests_completed": tests_completed,
        "tests_passed": tests_passed,
        "tests_skipped": tests_skipped,
        "skip_events": skip_events,
        "expected_failures": expected_failures,
        "elapsed_seconds": elapsed,
        "modules": [
            {
                "module": relative_to_repository(result.module),
                "status": result.status,
                "tests_run": result.tests_run,
                "tests_completed": result.tests_completed,
                "tests_passed": result.tests_passed,
                "tests_skipped": result.tests_skipped,
                "skip_events": result.skip_events,
                "expected_failures": result.expected_failures,
                "exit_code": result.exit_code,
                "elapsed_seconds": result.elapsed_seconds,
                "selected_case_ids": list(result.case_ids),
                "current_test_id": result.current_test_id,
                "current_test_elapsed_seconds": result.current_test_elapsed_seconds,
            }
            for result in ordered
        ],
        "environment_skips": [
            {
                "module": relative_to_repository(skip.module),
                "environment": skip.required.value,
                "reason": skip.reason,
            }
            for skip in skipped
        ],
    }
    with (run_root / "summary.json").open("x", encoding="utf-8") as stream:
        json.dump(summary, stream, indent=2)
        stream.write("\n")
    if skipped:
        print(f"test-python: skipped {len(skipped)} modules outside their environment:")
        for skip in skipped:
            print(f"  SKIPPED {relative_to_repository(skip.module)} ({skip.reason})")
    if not failures:
        if tests_run == tests_passed and not skip_events and not expected_failures:
            outcome = f"{tests_run} tests"
        else:
            outcome_parts = [
                f"{tests_passed} passed tests",
                f"{tests_skipped} skipped tests",
            ]
            additional_skip_events = skip_events - tests_skipped
            if additional_skip_events:
                outcome_parts.append(f"{additional_skip_events} other skip events")
            if expected_failures:
                outcome_parts.append(f"{expected_failures} expected failures")
            outcome = f"{tests_run} tests run ({', '.join(outcome_parts)})"
        print(
            f"test-python: passed {len(ordered)} {unit} / {outcome} "
            f"in {elapsed:.1f}s (jobs={jobs}); logs: {artifact_root}"
        )
        return 0

    print(
        f"test-python: {len(failures)} of {len(ordered)} {unit} failed "
        f"after {elapsed:.1f}s (tests={tests_run}, passed={tests_passed}, "
        f"skipped={tests_skipped}, skip_events={skip_events}, "
        f"expected_failures={expected_failures}, completed={tests_completed}, jobs={jobs}); "
        f"logs: {artifact_root}"
    )
    print("test-python: ordered failures:")
    for result in failures:
        print(describe_result(result))
    return 1


def failed_test_count(suite: unittest.TestSuite | unittest.TestCase) -> int:
    """Count loader-created failed tests before running consumes their suites."""

    failed_type = unittest.loader._FailedTest
    if isinstance(suite, failed_type):
        return 1
    if isinstance(suite, unittest.TestSuite):
        return sum(failed_test_count(test) for test in suite)
    return 0


def selected_case_suite(
    suite: unittest.TestSuite | unittest.TestCase, case_ids: Sequence[str]
) -> unittest.TestSuite | unittest.TestCase:
    """Select exact discovered IDs without importing a second copy of a module."""

    if not case_ids:
        return suite
    if len(set(case_ids)) != len(case_ids):
        raise TestPythonError("worker selected duplicate test case IDs")
    by_id = {case.id(): case for case in test_cases_in_suite(suite)}
    missing = [case_id for case_id in case_ids if case_id not in by_id]
    if missing:
        raise TestPythonError("worker selected test case was not discovered: " + missing[0])
    return unittest.TestSuite(by_id[case_id] for case_id in case_ids)


class ImmediateDiagnosticResult(unittest.TextTestResult):
    """Retain normal unittest accounting but flush each failure immediately.

    Long modules must not hide the first actionable traceback until their
    last test finishes. Logs remain worker-private; only diagnostic timing
    changes, not test selection, assertions, or the parent's result protocol.
    """

    def __init__(self, *arguments, **keywords) -> None:
        super().__init__(*arguments, **keywords)
        self._tests_completed = 0
        self._tests_passed = 0
        self._tests_skipped = 0
        self._skip_events = 0
        self._expected_failures = 0
        self._current_test_id: str | None = None
        self._current_started_at: float | None = None
        self._last_test_id: str | None = None
        self._last_elapsed_seconds: float | None = None
        self._completed_case_ids: list[str] = []
        self.emit_progress()

    @property
    def completed_case_ids(self) -> tuple[str, ...]:
        """Return the exact cases whose ``stopTest`` boundary was reached."""

        return tuple(self._completed_case_ids)

    @property
    def tests_passed(self) -> int:
        return self._tests_passed

    @property
    def tests_skipped(self) -> int:
        return self._tests_skipped

    @property
    def skip_events(self) -> int:
        return self._skip_events

    @property
    def expected_failures(self) -> int:
        return self._expected_failures

    def emit_progress(self) -> None:
        """Flush a compact checkpoint so a killed worker retains its position."""

        print(
            PROGRESS_PREFIX
            + json.dumps(
                {
                    "tests_started": self.testsRun,
                    "tests_completed": self._tests_completed,
                    "tests_passed": self._tests_passed,
                    "tests_skipped": self._tests_skipped,
                    "skip_events": self._skip_events,
                    "expected_failures": self._expected_failures,
                    "current_test_id": self._current_test_id,
                    "current_started_at": self._current_started_at,
                    "last_test_id": self._last_test_id,
                    "last_elapsed_seconds": self._last_elapsed_seconds,
                },
                sort_keys=True,
            ),
            flush=True,
        )

    def startTest(self, test) -> None:
        super().startTest(test)
        self._current_test_id = test.id()
        self._current_started_at = time.monotonic()
        self.emit_progress()

    def stopTest(self, test) -> None:
        started_at = self._current_started_at
        super().stopTest(test)
        self._tests_completed += 1
        self._completed_case_ids.append(test.id())
        self._last_test_id = test.id()
        self._last_elapsed_seconds = 0.0 if started_at is None else max(
            0.0, time.monotonic() - started_at
        )
        self._current_test_id = None
        self._current_started_at = None
        self.emit_progress()

    def addSuccess(self, test) -> None:
        super().addSuccess(test)
        self._tests_passed += 1

    def addSkip(self, test, reason) -> None:
        super().addSkip(test, reason)
        self._skip_events += 1
        if isinstance(test, unittest.TestCase) and not isinstance(test, unittest.case._SubTest):
            self._tests_skipped += 1

    def addExpectedFailure(self, test, err) -> None:
        super().addExpectedFailure(test, err)
        self._expected_failures += 1

    def emit_latest(self, label: str, records: list) -> None:
        self.stream.writeln()
        self.printErrorList(label, records[-1:])
        self.stream.flush()

    def addFailure(self, test, err) -> None:
        super().addFailure(test, err)
        self.emit_latest("FAIL", self.failures)

    def addError(self, test, err) -> None:
        super().addError(test, err)
        self.emit_latest("ERROR", self.errors)

    def addSubTest(self, test, subtest, err) -> None:
        failures, errors = len(self.failures), len(self.errors)
        super().addSubTest(test, subtest, err)
        if len(self.failures) != failures:
            self.emit_latest("FAIL", self.failures)
        if len(self.errors) != errors:
            self.emit_latest("ERROR", self.errors)

    def addUnexpectedSuccess(self, test) -> None:
        super().addUnexpectedSuccess(test)
        self.stream.writeln(f"\nUNEXPECTED SUCCESS: {self.getDescription(test)}")
        self.stream.flush()

    def printErrors(self) -> None:
        # Details were already flushed. TextTestRunner still prints its
        # ordinary final counts using the untouched result lists.
        if self.dots or self.showAll:
            self.stream.writeln()


def run_xsh_module(module: Path) -> int:
    """Run one XSH test file under xsht and report it as this worker's record."""

    events = Path(os.environ["CRABC_PYTHON_TEST_REPORTS"]) / "xsht-events.jsonl"
    # xsht discovers `tests/` below its working directory and matches the
    # filter as a path prefix, so this selects exactly one file.
    command = [
        str(REPOSITORY_ROOT / "bootstrap/xsht") if required_environment(module) in HOST_ENVIRONMENTS else "xsht",
        "test", "--jobs", "1", "--events-jsonl", str(events),
        *(["--timeout", "none"] if module == ALLOCATOR_NATIVE else []),
        f"{module.parent.name}/{module.name}",
    ]
    try:
        exit_code = subprocess.run(command, cwd=module.parent.parent, check=False).returncode
        records = [json.loads(line) for line in events.read_text(encoding="utf-8").splitlines()]
        selected = next(r for r in records if r["event"] == "run_started")["selected"]
        counts = next(r for r in records if r["event"] == "run_finished")["counts"]
        passed, skipped = counts["passed"], counts["skipped"]
        failures = sum(counts[name] for name in ("failed", "timed_out", "cancelled", "not_executed"))
    except (OSError, ValueError, KeyError, StopIteration) as error:
        raise TestPythonError(f"xsht produced no usable result: {error!r}") from error
    payload = {
        "tests_run": len(selected),
        "tests_passed": passed,
        "tests_skipped": skipped,
        "skip_events": skipped,
        "expected_failures": 0,
        "failures": failures,
        "errors": 0,
        "discovery_errors": 0,
        "completed_case_ids": [],
    }
    print(RESULT_PREFIX + json.dumps(payload, sort_keys=True), flush=True)
    return exit_code


def worker_main(raw_module: str, case_ids: Sequence[str]) -> int:
    """Private child entry point; its JSON line is the parent protocol."""

    try:
        # Fixtures can deliberately abort native children. Apply the policy
        # before discovery/import, and lower the hard limit so ordinary child
        # processes cannot re-enable shared-CWD core dumps. The launcher and
        # its caller retain their own limits.
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        module = resolve_selected_path(raw_module, "worker test module")
        if module.suffix == ".xsh" and module.is_file():
            return run_xsh_module(module)
        if module.suffix != ".py" or not module.is_file():
            raise TestPythonError(f"worker test module must be a regular Python file: {raw_module}")
        suite = unittest.defaultTestLoader.discover(str(module.parent), pattern=module.name)
        discovery_errors = failed_test_count(suite)
        suite = selected_case_suite(suite, case_ids)
        result = unittest.TextTestRunner(
            verbosity=1, stream=sys.stderr, resultclass=ImmediateDiagnosticResult
        ).run(suite)
        payload = {
            "tests_run": result.testsRun,
            "tests_passed": result.tests_passed,
            "tests_skipped": result.tests_skipped,
            "skip_events": result.skip_events,
            "expected_failures": result.expected_failures,
            "failures": len(result.failures),
            "errors": len(result.errors),
            "discovery_errors": discovery_errors,
            "completed_case_ids": list(result.completed_case_ids) if case_ids else [],
        }
        print(RESULT_PREFIX + json.dumps(payload, sort_keys=True), flush=True)
        selection_complete = not case_ids or (
            result.testsRun == len(case_ids)
            and result.completed_case_ids == tuple(case_ids)
        )
        if not selection_complete:
            print(
                "test-python worker: selected cases stopped before completion "
                f"({len(result.completed_case_ids)}/{len(case_ids)})",
                file=sys.stderr,
            )
        return 0 if result.wasSuccessful() and selection_complete else 1
    except TestPythonError as error:
        print(f"test-python worker: {error}", file=sys.stderr)
        print(
            RESULT_PREFIX
            + json.dumps(
                {
                    "tests_run": 0,
                    "tests_passed": 0,
                    "tests_skipped": 0,
                    "skip_events": 0,
                    "expected_failures": 0,
                    "failures": 0,
                    "errors": 1,
                    "discovery_errors": 1,
                    "completed_case_ids": [],
                },
                sort_keys=True,
            ),
            flush=True,
        )
        return 2


def parse_args(arguments: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse the intentionally narrow public selection and scheduling surface."""

    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument(
        "--all",
        action="store_true",
        help="every tracked Python and XSH test module, except this runner",
    )
    selection.add_argument("--directory", help="repository-relative directory of test files")
    selection.add_argument(
        "--module",
        dest="modules",
        action="append",
        default=[],
        help="repository-relative test file; may be repeated",
    )
    parser.add_argument(
        "--host-only",
        action="store_true",
        help="of the selected modules, only those that need a host outside the pinned image",
    )
    parser.add_argument(
        "--case",
        dest="case_ids",
        action="append",
        default=[],
        help="exact unittest ID; requires one --module and may be repeated",
    )
    parser.add_argument(
        "--pattern",
        help=(
            "filename pattern for --all and --directory "
            f"(default: {PYTHON_TEST_PATTERN} and {XSH_TEST_PATTERN})"
        ),
    )
    parser.add_argument("--jobs", type=int, help=f"workers, from 1 to {MAX_JOBS} (default: conservative CPU bound)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"per-worker seconds before group termination (default: {DEFAULT_TIMEOUT_SECONDS:g})",
    )
    sharding = parser.add_mutually_exclusive_group()
    sharding.add_argument(
        "--case-shard-size",
        type=int,
        help=(
            "split each CASE_SHARDED_MODULES entry into selected-case workers "
            f"of this size (use {DEFAULT_CASE_SHARD_SIZE} for the normal bounded shard)"
        ),
    )
    sharding.add_argument(
        "--no-case-sharding",
        action="store_true",
        help="keep every CASE_SHARDED_MODULES entry as one monolithic worker",
    )
    parser.add_argument("--worker", help=argparse.SUPPRESS)
    parser.add_argument("--worker-case", action="append", default=[], help=argparse.SUPPRESS)
    args = parser.parse_args(arguments)
    if args.worker is not None:
        if (
            args.all
            or args.directory is not None
            or args.modules
            or args.case_ids
            or args.case_shard_size is not None
        ):
            parser.error("--worker cannot be combined with test selection")
        return args
    if args.worker_case:
        parser.error("--worker-case is only valid with --worker")
    if not args.all and args.directory is None and not args.modules:
        parser.error("one of --all, --directory or --module is required")
    if args.case_ids and (args.all or args.directory is not None):
        parser.error("--case requires exactly one --module selection")
    if args.jobs is None:
        args.jobs = min(max(1, os.cpu_count() or 1), DEFAULT_JOBS_CAP)
    if not 1 <= args.jobs <= MAX_JOBS:
        parser.error(f"--jobs must be between 1 and {MAX_JOBS}")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be finite and greater than zero")
    if args.case_shard_size is not None and args.case_shard_size <= 0:
        parser.error("--case-shard-size must be greater than zero")
    return args


def new_run_root() -> Path:
    """Allocate a retained unique run directory below physical checkout ``.work``."""

    work_root = require_directory_without_symlink(
        REPOSITORY_ROOT / WORK_ROOT_NAME,
        "checkout .work directory",
        create=True,
    )
    runs_root = require_directory_without_symlink(
        work_root / RUN_ROOT_NAME,
        "Python test run directory",
        create=True,
    )
    for scratch in SHARED_SCRATCH_ROOTS:
        require_directory_without_symlink(work_root / scratch, "shared test scratch directory", create=True)
    return Path(tempfile.mkdtemp(prefix="run-", dir=runs_root)).resolve(strict=True)


def main(arguments: Sequence[str] | None = None) -> int:
    """Run the requested selected suite, preserving failed-run artifacts."""

    args = parse_args(arguments)
    if args.worker is not None:
        return worker_main(args.worker, args.worker_case)
    try:
        jobs_to_run, skipped = select_jobs(args, HostEnvironment.detect())
        run_root = new_run_root()
        started_at = time.monotonic()
        if len(jobs_to_run) > 1:
            compile_tracked_modules()
        results, interrupted_by = run_modules(jobs_to_run, args.jobs, args.timeout, run_root)
        if interrupted_by is not None:
            print(
                f"test-python: interrupted by signal {interrupted_by}; "
                f"retained logs: {relative_to_repository(run_root)}",
                file=sys.stderr,
            )
            return 128 + interrupted_by
        return print_summary(results, skipped, args.jobs, run_root, started_at)
    except TestPythonError as error:
        print(f"test-python: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
