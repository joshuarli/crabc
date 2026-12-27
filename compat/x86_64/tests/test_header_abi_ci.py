"""Exercise exact changed-only header ABI selection and the real Git input path."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import header_abi_ci as scope  # noqa: E402

DIRECT = "sys-time-direct"
TRANSITIVE = "timeval-transitive"
TCP = "tcp"
MEMFD = "memfd-create"
MEMORY_LOCKING = "memory-locking"
SYNCFS = "syncfs"
VECTOR_IO = "vector-io"
FILENO = "stdio-permanent-fileno"
WAIT_EXTENSIONS = "wait-extensions"
TEMPORARY_NAMES = "temporary-names"
CHILD_REAPING = "child-reaping"
CTYPE = "ctype"
DIRENT = "dirent"
FILESYSTEM_CAPACITY = "filesystem-capacity"
TIME = "time"
EPOLL = "epoll"
TERMIOS = "termios"
LOCALE_MULTIBYTE = "locale-multibyte"
MATH_COMPLEX = "math-complex"
SCHED_CPU_MACROS = "sched-cpu-macros"
SELECT = "select"
STDDEF = "stddef"
TYPES = "types"
BOTH = [DIRECT, TRANSITIVE]
ALL = [CHILD_REAPING, CTYPE, DIRENT, EPOLL, FILESYSTEM_CAPACITY, LOCALE_MULTIBYTE, MATH_COMPLEX, MEMFD, MEMORY_LOCKING, SCHED_CPU_MACROS, SELECT, STDDEF, FILENO, SYNCFS, DIRECT, TCP, TEMPORARY_NAMES, TERMIOS, TIME, TRANSITIVE, TYPES, VECTOR_IO, WAIT_EXTENSIONS]
SELECTOR = Path(scope.__file__).resolve()


class HeaderAbiCiTests(unittest.TestCase):
    def test_leaf_inputs_select_only_their_family(self):
        for case, prefix in ((DIRECT, "sys_time_direct"), (TCP, "tcp"), (TRANSITIVE, "timeval_transitive"),
                             (MEMFD, "memfd_create"), (MEMORY_LOCKING, "memory_locking"), (SYNCFS, "syncfs"),
                             (VECTOR_IO, "vector_io"), (FILENO, "stdio_permanent_fileno"),
                             (WAIT_EXTENSIONS, "wait_extensions"), (TEMPORARY_NAMES, "temporary_names"),
                             (CHILD_REAPING, "child_reaping"), (CTYPE, "ctype"), (DIRENT, "dirent"),
                             (FILESYSTEM_CAPACITY, "filesystem_capacity"), (TIME, "time"),
                             (EPOLL, "epoll"), (TERMIOS, "termios"),
                             (LOCALE_MULTIBYTE, "locale_multibyte"), (MATH_COMPLEX, "math_complex"),
                             (SCHED_CPU_MACROS, "sched_cpu_macros"), (SELECT, "select"), (STDDEF, "stddef"), (TYPES, "types")):
            for path in (
                f"compat/x86_64/run_{prefix}_header_abi.sh",
                f"compat/x86_64/{prefix}_header_abi_probe.c",
                f"compat/x86_64/{prefix}_header_abi_probe.cpp",
                f"compat/x86_64/tests/test_{prefix}_header_abi.py",
            ):
                with self.subTest(path=path):
                    self.assertEqual(scope.selected([path]), [case])
        self.assertEqual(scope.selected([
            "compat/x86_64/sys_time_direct_header_abi_probe.c",
            "compat/x86_64/tests/test_timeval_transitive_header_abi.py",
        ]), BOTH)

    def test_common_and_transitive_headers_select_all(self):
        for path in (
            "compat/x86_64/header_abi_cases.txt",
            "compat/x86_64/tests/header_abi_dispatch.py",
            "compat/x86_64/run_musl_oracle.sh",
            "compat/x86_64/musl_oracle.py",
            "compat/x86_64/musl_oracle_probe.c",
            "compat/x86_64/native_arch.py",
            "compat/x86_64/core_image.py",
            "compat/upstreams.toml",
            "docker/image/sources.lock.json",
            "docker/image/build.xsh",
            "docker/x86_64-mold-gcc",
            "docker/x86_64-musl-oracle-gcc",
            "bootstrap/buildlib-tasks",
            "bootstrap/buildlib-tasks.lock",
            "rust-toolchain.toml",
            "scripts/dev-x86_64.sh",
            "scripts/test_python.py",
            ".github/workflows/ci.yml",
            ".github/workflows/actions.lock",
            "compat/x86_64/header_abi_ci.py",
            "compat/x86_64/tests/test_header_abi_ci.py",
            "include/sys/time.h",
            "include/sys/timex.h",
            "include/bits/alltypes.h",
            "include/new/transitive.h",
        ):
            with self.subTest(path=path):
                self.assertEqual(scope.selected([path]), ALL)

    def test_unrelated_and_lookalike_inputs_do_not_select(self):
        paths = [
            "README.md",
            "libc/src/c_abi/x86_64/process_exit.rs",
            "compat/x86_64/run_event_descriptors_header_abi.sh",
            "compat/x86_64/run_tcp_header_abi.sh.bak",
            "compat/x86_64/run_memfd_create_header_abi.sh.bak",
            "compat/x86_64/run_memory_locking_header_abi.sh.bak",
            "compat/x86_64/run_syncfs_header_abi.sh.bak",
            "compat/x86_64/run_vector_io_header_abi.sh.bak",
            "compat/x86_64/run_stdio_permanent_fileno_header_abi.sh.bak",
            "compat/x86_64/run_wait_extensions_header_abi.sh.bak",
            "compat/x86_64/run_temporary_names_header_abi.sh.bak",
            "compat/x86_64/run_child_reaping_header_abi.sh.bak",
            "compat/x86_64/tests/test_child_reaping_header_abi.py.bak",
            "compat/x86_64/run_ctype_header_abi.sh.bak",
            "compat/x86_64/run_dirent_header_abi.sh.bak",
            "compat/x86_64/run_filesystem_capacity_header_abi.sh.bak",
            "compat/x86_64/run_epoll_header_abi.sh.bak",
            "compat/x86_64/run_locale_multibyte_header_abi.sh.bak",
            "compat/x86_64/tests/test_locale_multibyte_header_abi.py.bak",
            "compat/x86_64/run_math_complex_header_abi.sh.bak",
            "compat/x86_64/run_sched_cpu_macros_header_abi.sh.bak",
            "compat/x86_64/run_select_header_abi.sh.bak",
            "compat/x86_64/tests/test_select_header_abi.py.bak",
            "compat/x86_64/run_stddef_header_abi.sh.bak",
            "compat/x86_64/tests/test_stddef_header_abi.py.bak",
            "compat/x86_64/run_types_header_abi.sh.bak",
            "compat/x86_64/tests/test_types_header_abi.py.bak",
            "compat/x86_64/tests/test_sched_cpu_macros_header_abi.py.bak",
            "compat/x86_64/tests/test_math_complex_header_abi.py.bak",
            "compat/x86_64/tests/test_epoll_header_abi.py.bak",
            "compat/x86_64/run_termios_header_abi.sh.bak",
            "compat/x86_64/tests/test_termios_header_abi.py.bak",
            "compat/x86_64/run_time_header_abi.sh.bak",
            "compat/x86_64/tests/test_time_header_abi.py.bak",
            "compat/x86_64/tests/test_filesystem_capacity_header_abi.py.bak",
            "compat/x86_64/tests/test_dirent_header_abi.py.bak",
            "compat/x86_64/tests/test_ctype_header_abi.py.bak",
            "compat/x86_64/tests/test_temporary_names_header_abi.py.bak",
            "compat/x86_64/tests/test_wait_extensions_header_abi.py.bak",
            "compat/x86_64/tests/test_stdio_permanent_fileno_header_abi.py.bak",
            "compat/x86_64/tests/test_vector_io_header_abi.py.bak",
            "compat/x86_64/tests/test_syncfs_header_abi.py.bak",
            "compat/x86_64/tests/test_memory_locking_header_abi.py.bak",
            "compat/x86_64/tests/test_memfd_create_header_abi.py.bak",
            "compat/x86_64/tests/test_tcp_header_abi.py.bak",
            "compat/x86_64/tests/test_event_descriptors_header_abi.py",
            "compat/x86_64/run_timeval_transitive_header_abi.sh.bak",
            "compat/x86_64/owned_checks.py",
            ".github/workflows/owned-checks.yml",
            "docker/image-extra/build.xsh",
            "include-extra/time.h",
            "unrelated\ninclude/sys/time.h",
        ]
        self.assertEqual(scope.selected(paths), [])
        self.assertEqual(scope.selected([]), [])
        self.assertEqual(scope.selected(paths + ["include/features.h"]), ALL)

    def test_weekly_and_changed_selection_use_real_git(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.run(
                    ["git", "-C", str(root), *args], check=True,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                ).stdout.strip()

            def write(name, text):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)

            def commit():
                git("add", "-A")
                git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "fixture")
                return git("rev-parse", "HEAD")

            def run(*args):
                return subprocess.run(
                    [sys.executable, "-B", str(SELECTOR), *args],
                    cwd=root, capture_output=True, text=True,
                )

            weekly = run("--all")
            self.assertEqual((weekly.returncode, weekly.stdout), (0, "child-reaping\nctype\ndirent\nepoll\nfilesystem-capacity\nlocale-multibyte\nmath-complex\nmemfd-create\nmemory-locking\nsched-cpu-macros\nselect\nstddef\nstdio-permanent-fileno\nsyncfs\nsys-time-direct\ntcp\ntemporary-names\ntermios\ntime\ntimeval-transitive\ntypes\nvector-io\nwait-extensions\n"))
            git("init", "-q")
            write("include/sys/time.h", "old\n")
            base = commit()
            write("README.md", "unrelated\n")
            write("unrelated\ninclude/sys/time.h", "not a header\n")
            unrelated = commit()
            result = run("--changed=" + base)
            self.assertEqual((result.returncode, result.stdout), (0, ""))
            write("compat/x86_64/sys_time_direct_header_abi_probe.c", "direct\n")
            direct = commit()
            result = run("--changed=" + unrelated)
            self.assertEqual((result.returncode, result.stdout), (0, "sys-time-direct\n"))
            write("compat/x86_64/tests/test_timeval_transitive_header_abi.py", "transitive\n")
            transitive = commit()
            result = run("--changed=" + direct)
            self.assertEqual((result.returncode, result.stdout), (0, "timeval-transitive\n"))
            write("compat/x86_64/tests/test_tcp_header_abi.py", "tcp\n")
            tcp = commit()
            result = run("--changed=" + transitive)
            self.assertEqual((result.returncode, result.stdout), (0, "tcp\n"))
            write("compat/x86_64/tests/test_memfd_create_header_abi.py", "memfd\n")
            memfd = commit()
            result = run("--changed=" + tcp)
            self.assertEqual((result.returncode, result.stdout), (0, "memfd-create\n"))
            write("compat/x86_64/tests/test_memory_locking_header_abi.py", "memory-locking\n")
            memory_locking = commit()
            result = run("--changed=" + memfd)
            self.assertEqual((result.returncode, result.stdout), (0, "memory-locking\n"))
            write("compat/x86_64/tests/test_syncfs_header_abi.py", "syncfs\n")
            syncfs = commit()
            result = run("--changed=" + memory_locking)
            self.assertEqual((result.returncode, result.stdout), (0, "syncfs\n"))
            write("compat/x86_64/tests/test_vector_io_header_abi.py", "vector-io\n")
            vector_io = commit()
            result = run("--changed=" + syncfs)
            self.assertEqual((result.returncode, result.stdout), (0, "vector-io\n"))
            write("compat/x86_64/tests/test_stdio_permanent_fileno_header_abi.py", "fileno\n")
            fileno = commit()
            result = run("--changed=" + vector_io)
            self.assertEqual((result.returncode, result.stdout), (0, "stdio-permanent-fileno\n"))
            write("compat/x86_64/tests/test_wait_extensions_header_abi.py", "wait-extensions\n")
            wait_extensions = commit()
            result = run("--changed=" + fileno)
            self.assertEqual((result.returncode, result.stdout), (0, "wait-extensions\n"))
            write("compat/x86_64/tests/test_temporary_names_header_abi.py", "temporary-names\n")
            temporary_names = commit()
            result = run("--changed=" + wait_extensions)
            self.assertEqual((result.returncode, result.stdout), (0, "temporary-names\n"))
            write("compat/x86_64/tests/test_child_reaping_header_abi.py", "child-reaping\n")
            child_reaping = commit()
            result = run("--changed=" + temporary_names)
            self.assertEqual((result.returncode, result.stdout), (0, "child-reaping\n"))
            write("compat/x86_64/tests/test_ctype_header_abi.py", "ctype\n")
            ctype = commit()
            result = run("--changed=" + child_reaping)
            self.assertEqual((result.returncode, result.stdout), (0, "ctype\n"))
            write("compat/x86_64/tests/test_dirent_header_abi.py", "dirent\n")
            dirent = commit()
            result = run("--changed=" + ctype)
            self.assertEqual((result.returncode, result.stdout), (0, "dirent\n"))
            write("compat/x86_64/tests/test_filesystem_capacity_header_abi.py", "filesystem-capacity\n")
            filesystem_capacity = commit()
            result = run("--changed=" + dirent)
            self.assertEqual((result.returncode, result.stdout), (0, "filesystem-capacity\n"))
            write("compat/x86_64/tests/test_time_header_abi.py", "time\n")
            time = commit()
            result = run("--changed=" + filesystem_capacity)
            self.assertEqual((result.returncode, result.stdout), (0, "time\n"))
            write("compat/x86_64/tests/test_epoll_header_abi.py", "epoll\n")
            epoll = commit()
            result = run("--changed=" + time)
            self.assertEqual((result.returncode, result.stdout), (0, "epoll\n"))
            write("compat/x86_64/tests/test_termios_header_abi.py", "termios\n")
            termios = commit()
            result = run("--changed=" + epoll)
            self.assertEqual((result.returncode, result.stdout), (0, "termios\n"))
            write("compat/x86_64/tests/test_locale_multibyte_header_abi.py", "locale-multibyte\n")
            locale_multibyte = commit()
            result = run("--changed=" + termios)
            self.assertEqual((result.returncode, result.stdout), (0, "locale-multibyte\n"))
            write("compat/x86_64/tests/test_math_complex_header_abi.py", "math-complex\n")
            math_complex = commit()
            result = run("--changed=" + locale_multibyte)
            self.assertEqual((result.returncode, result.stdout), (0, "math-complex\n"))
            write("compat/x86_64/tests/test_sched_cpu_macros_header_abi.py", "sched-cpu-macros\n")
            sched_cpu_macros = commit()
            result = run("--changed=" + math_complex)
            self.assertEqual((result.returncode, result.stdout), (0, "sched-cpu-macros\n"))
            write("compat/x86_64/tests/test_select_header_abi.py", "select\n")
            select = commit()
            result = run("--changed=" + sched_cpu_macros)
            self.assertEqual((result.returncode, result.stdout), (0, "select\n"))
            write("compat/x86_64/tests/test_stddef_header_abi.py", "stddef\n")
            stddef = commit()
            result = run("--changed=" + select)
            self.assertEqual((result.returncode, result.stdout), (0, "stddef\n"))
            write("compat/x86_64/tests/test_types_header_abi.py", "types\n")
            types = commit()
            result = run("--changed=" + stddef)
            self.assertEqual((result.returncode, result.stdout), (0, "types\n"))
            (root / "include/sys/time.h").rename(root / "renamed.h")
            commit()
            result = run("--changed=" + types)
            self.assertEqual((result.returncode, result.stdout), (0, "child-reaping\nctype\ndirent\nepoll\nfilesystem-capacity\nlocale-multibyte\nmath-complex\nmemfd-create\nmemory-locking\nsched-cpu-macros\nselect\nstddef\nstdio-permanent-fileno\nsyncfs\nsys-time-direct\ntcp\ntemporary-names\ntermios\ntime\ntimeval-transitive\ntypes\nvector-io\nwait-extensions\n"))
            bad = run("--changed=nonexistent-revision")
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(bad.stdout, "")


if __name__ == "__main__":
    unittest.main()
