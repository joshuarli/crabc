#!/usr/bin/env python3
"""Focused structural contract for the x86 pinned-musl <netinet/tcp.h> matrix."""

from __future__ import annotations

import os
import platform
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat" / "x86_64" / "tcp_header_abi_probe.c"
CXX_PROBE = ROOT / "compat" / "x86_64" / "tcp_header_abi_probe.cpp"
RUNNER = ROOT / "compat" / "x86_64" / "run_tcp_header_abi.sh"
TCP_HEADER = ROOT / "include" / "netinet" / "tcp.h"


class TcpHeaderAbiTests(unittest.TestCase):
    def test_x86_header_preserves_musl_body_and_historical_fallback(self) -> None:
        header = TCP_HEADER.read_text(encoding="utf-8")

        self.assertTrue(header.startswith("#ifndef _NETINET_TCP_H\n"))
        self.assertNotIn("__x86_64__", header)
        self.assertNotIn("__aarch64__", header)
        self.assertIn("#include <features.h>\n", header)
        self.assertIn("#define TCP_NODELAY 1\n", header)
        self.assertIn("#define TCP_TX_DELAY     37\n", header)
        self.assertIn("TCP_NLA_TTL,\n", header)
        self.assertIn("struct tcphdr {\n", header)
        self.assertIn("struct tcp_info {\n", header)
        self.assertIn("struct tcp_md5sig {\n", header)
        self.assertIn("struct tcp_diag_md5sig {\n", header)
        self.assertIn("struct tcp_repair_window {\n", header)
        self.assertIn("struct tcp_zerocopy_receive {\n", header)

        self.assertEqual(header.count("#define TCP_NODELAY 1\n"), 1)

    def test_probes_cover_unconditional_and_gated_tcp_abi(self) -> None:
        c_probe = C_PROBE.read_text(encoding="utf-8")
        cxx_probe = CXX_PROBE.read_text(encoding="utf-8")

        for probe in (c_probe, cxx_probe):
            self.assertIn("#include <netinet/tcp.h>", probe)
            for phrase in (
                "TCP_TX_DELAY == 37",
                "TCP_NLA_TTL == 26",
                "TCPOPT_EOL == 0",
                "SOL_TCP == 6",
                "tcphdr_gnu_aliases",
            ):
                self.assertIn(phrase, probe)
            self.assertNotIn("main(", probe)

        for phrase in (
            "sizeof(struct tcphdr) == 20",
            "_Alignof(struct tcphdr) == 4",
            "sizeof(struct tcp_info) == 232",
            "sizeof(struct tcp_md5sig) == 216",
            "sizeof(struct tcp_diag_md5sig) == 100",
            "sizeof(struct tcp_repair_window) == 20",
            "sizeof(struct tcp_zerocopy_receive) == 64",
        ):
            self.assertIn(phrase, c_probe)
        for phrase in (
            "sizeof(tcphdr) == 20",
            "alignof(tcphdr) == 4",
            "sizeof(tcp_info) == 232",
            "sizeof(tcp_md5sig) == 216",
            "sizeof(tcp_diag_md5sig) == 100",
            "sizeof(tcp_repair_window) == 20",
            "sizeof(tcp_zerocopy_receive) == 64",
        ):
            self.assertIn(phrase, cxx_probe)

        self.assertIn("__builtin_offsetof", c_probe)
        self.assertIn("static_assert", cxx_probe)
        self.assertIn("#error \"BSD TCP profile unexpectedly exposes GNU diagnostics\"", c_probe)

    def test_runner_is_a_closed_seven_profile_compile_only_gate(self) -> None:
        syntax = subprocess.run(
            ["bash", "-n", str(RUNNER)],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertEqual(stat.S_IMODE(RUNNER.stat().st_mode), 0o755)

        runner = RUNNER.read_text(encoding="utf-8")
        for phrase in (
            "readonly MUSL_ROOT=/opt/musl-1.2.6",
            "readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc",
            "readonly CANDIDATE_CC=/usr/bin/gcc",
            "readonly -a PROFILES=(c11-strict c11-posix-2008 c11-xopen-700 c11-gnu c11-bsd cxx17-strict cxx17-gnu)",
            "-nostdinc",
            "-nostdinc++",
            "-H",
            "netinet/tcp.h features.h",
            "sys/types.h sys/socket.h stdint.h",
            "unexpectedly included gated",
            "makes no claim about TCP socket-option behavior",
            "compile-only evidence",
            "pinned-musl/project C/C++ <netinet/tcp.h> ABI",
        ):
            self.assertIn(phrase, runner)


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "native Linux/x86-64 candidate header compile")
class TcpBsdDiagnosticVisibilityTests(unittest.TestCase):
    """Check GNU diagnostic names, not only their spelling or macro guards."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.env = {name: value for name, value in os.environ.items() if name not in (
            "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
            "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH",
        )}
        cls.env["LC_ALL"] = "C"
        cls.builtin = Path(subprocess.check_output(
            ["/usr/bin/gcc", "-print-file-name=include"], env=cls.env, text=True,
        ).strip()).resolve()
        if not cls.builtin.is_dir():
            raise AssertionError("missing raw GCC builtin include directory")

    def compile(self, profile: str, source: str, overlay: Path | None = None) -> subprocess.CompletedProcess[str]:
        includes = ["-I", str(overlay)] if overlay is not None else []
        return subprocess.run(
            ["/usr/bin/gcc", "-x", "c", "-std=c11", "-nostdinc", *includes,
             "-I", str(ROOT / "include"), "-isystem", str(self.builtin),
             "-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_DEFAULT_SOURCE", "-U_XOPEN_SOURCE",
             "-U_POSIX_C_SOURCE", "-fno-builtin", profile,
             "-Werror=implicit-function-declaration", "-fsyntax-only", "-"],
            input=source, env=self.env, cwd=ROOT, check=False, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    @staticmethod
    def source(expression: str) -> str:
        return f"#include <netinet/tcp.h>\n_Static_assert(sizeof({expression}) > 0, \"visible name\");\n"

    def test_gnu_diagnostics_visible_in_gnu_and_hidden_in_bsd(self) -> None:
        types = (
            "struct tcp_info", "struct tcp_md5sig", "struct tcp_diag_md5sig",
            "struct tcp_repair_window", "struct tcp_zerocopy_receive", "enum tcp_fastopen_client_fail",
        )
        names = ("TFO_STATUS_UNSPEC", "TFO_COOKIE_UNAVAILABLE", "TFO_DATA_NOT_ACKED", "TFO_SYN_RETRANSMITTED")
        for expression in (*types, *names):
            with self.subTest(expression=expression):
                source = self.source(expression)
                gnu = self.compile("-D_GNU_SOURCE", source)
                self.assertEqual(gnu.returncode, 0, gnu.stderr)
                bsd = self.compile("-D_BSD_SOURCE=1", source)
                self.assertNotEqual(bsd.returncode, 0, f"BSD exposes GNU diagnostic {expression}")
                self.assertIn(expression, bsd.stderr)
                self.assertIn("incomplete type" if expression in types else "undeclared", bsd.stderr)

    def test_independent_bsd_leaks_escape_old_probe_but_not_name_check(self) -> None:
        cases = (
            ("struct tcp_info { char different_layout; };", "struct tcp_info"),
            ("enum tcp_fastopen_client_fail { TFO_STATUS_UNSPEC = 99 };", "enum tcp_fastopen_client_fail"),
            ("enum tcp_fastopen_client_fail { TFO_STATUS_UNSPEC = 99 };", "TFO_STATUS_UNSPEC"),
        )
        original = TCP_HEADER.read_text(encoding="utf-8")
        before, guard, after = original.rpartition("#endif")
        self.assertTrue(guard)
        for declaration, expression in cases:
            with self.subTest(expression=expression), tempfile.TemporaryDirectory(prefix="tcp-bsd-leak-") as tmp:
                overlay = Path(tmp)
                header = overlay / "netinet" / "tcp.h"
                header.parent.mkdir()
                header.write_text(
                    before + "#if defined(_BSD_SOURCE) && !defined(_GNU_SOURCE)\n" + declaration
                    + "\n#endif\n" + guard + after,
                    encoding="utf-8",
                )
                old = self.compile("-D_BSD_SOURCE=1", C_PROBE.read_text(encoding="utf-8"), overlay)
                self.assertEqual(old.returncode, 0, old.stderr)
                # No intended size/value check: even an incorrect leaked declaration is visible.
                leaked = self.compile("-D_BSD_SOURCE=1", self.source(expression), overlay)
                self.assertEqual(leaked.returncode, 0, leaked.stderr)


if __name__ == "__main__":
    unittest.main()
