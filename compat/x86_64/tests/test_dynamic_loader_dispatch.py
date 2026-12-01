#!/usr/bin/env python3
"""Observe the installed loader gate's Docker authority at dispatch time."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]


class DynamicLoaderDispatchTests(unittest.TestCase):
    def test_materialized_dynamic_prepare_and_resume_routes_keep_the_case_bound(self):
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            work = Path(temporary)
            captured = work / "captured.jsonl"
            docker = work / "docker"
            docker.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "if sys.argv[1:3] == ['image', 'inspect']:\n"
                "    if '--format' in sys.argv:\n"
                "        field = sys.argv[sys.argv.index('--format') + 1]\n"
                "        print({'{{.Os}}/{{.Architecture}}': 'linux/amd64', '{{with .Descriptor}}{{.Digest}}{{else}}{{.Id}}{{end}}': 'sha256:fixture'}[field])\n"
                "elif sys.argv[1] == 'run':\n"
                "    with open(os.environ['DISPATCH_CAPTURE'], 'a') as output:\n"
                "        output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "else:\n"
                "    raise SystemExit('unexpected Docker operation')\n"
            )
            docker.chmod(0o755)
            environment = dict(os.environ)
            environment.update(
                PATH=f"{work}{os.pathsep}{os.environ['PATH']}",
                DISPATCH_CAPTURE=str(captured),
                CRABC_X86_64_CORE_IMAGE="fixture",
                CRABC_X86_64_WORK_DIR=str(ROOT / ".work/x86_64"),
            )
            prepared = work / "prepared"
            retained = work / "retained"
            retained.mkdir()
            (retained / "qualification-scratch/tmp").mkdir(parents=True)
            routes = (
                (["--work", str(prepared), "--prepare"],
                 ["--work", f"/workspace/{prepared.relative_to(ROOT).as_posix()}", "--prepare"]),
                (["--resume", str(retained), "--next"],
                 ["--resume", f"/workspace/{retained.relative_to(ROOT).as_posix()}", "--next"]),
                (["--resume", str(retained), "--case", "installed", "cycle"],
                 ["--resume", f"/workspace/{retained.relative_to(ROOT).as_posix()}", "--case", "installed", "cycle"]),
                (["--resume", str(retained), "--finish"],
                 ["--resume", f"/workspace/{retained.relative_to(ROOT).as_posix()}", "--finish"]),
            )
            for arguments, expected in routes:
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/dev-x86_64.sh"), "materialized-dynamic-sysroot", *arguments],
                    cwd=ROOT, env=environment, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                invocation = json.loads(captured.read_text().splitlines()[-1])
                self.assertIn("--cap-add=SYS_CHROOT", invocation)
                expected_invocation = [
                    "bash", "/workspace/compat/x86_64/run_materialized_dynamic_sysroot.sh", *expected,
                ]
                self.assertEqual(invocation[-len(expected_invocation):], expected_invocation)

    def test_pthread_lifecycle_dispatches_inspect_the_pinned_image_first(self):
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            work = Path(temporary)
            inspected = work / "inspected"
            captured = work / "captured"
            docker = work / "docker"
            docker.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "if sys.argv[1:3] == ['image', 'inspect']:\n"
                "    if '--format' not in sys.argv:\n"
                "        open(os.environ['DISPATCH_INSPECTED'], 'a').close()\n"
                "    if '--format' in sys.argv:\n"
                "        field = sys.argv[sys.argv.index('--format') + 1]\n"
                "        print({'{{.Os}}/{{.Architecture}}': 'linux/amd64', '{{with .Descriptor}}{{.Digest}}{{else}}{{.Id}}{{end}}': 'sha256:fixture'}[field])\n"
                "elif sys.argv[1] == 'run':\n"
                "    if not os.path.exists(os.environ['DISPATCH_INSPECTED']):\n"
                "        raise SystemExit('container launched before image inspection')\n"
                "    with open(os.environ['DISPATCH_CAPTURE'], 'a') as output:\n"
                "        output.write('\\n'.join(sys.argv[1:]) + '\\n')\n"
                "else:\n"
                "    raise SystemExit('unexpected Docker operation')\n"
            )
            docker.chmod(0o755)
            environment = dict(os.environ)
            environment.update(
                PATH=f"{work}{os.pathsep}{os.environ['PATH']}",
                DISPATCH_INSPECTED=str(inspected),
                DISPATCH_CAPTURE=str(captured),
                CRABC_X86_64_CORE_IMAGE="fixture",
            )
            static = work / "static"
            dynamic = work / "dynamic"
            static.mkdir()
            dynamic.mkdir()
            commands = {
                "owned-pthread-lifecycle": ["--static-sysroot", str(static), "--retain"],
                "owned-pthread-join-cancel": ["--static-sysroot", str(static), str(dynamic)],
                "owned-pthread-cond-cancel": ["--static-sysroot", str(static), str(dynamic)],
                "owned-pthread-cond-timed": ["--static-sysroot", str(static), str(dynamic)],
                "owned-pthread-mutex": ["--static-sysroot", str(static), str(dynamic)],
            }
            for command, arguments in commands.items():
                inspected.unlink(missing_ok=True)
                captured.unlink(missing_ok=True)
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts/dev-x86_64.sh"), command, *arguments],
                    cwd=ROOT, env=environment, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, f"{command}: {result.stderr}")
                self.assertTrue(inspected.exists(), command)
                invocation = captured.read_text().splitlines()
                static_argument = (
                    str(static)
                    if command == "owned-pthread-mutex"
                    else f"/workspace/{static.relative_to(ROOT).as_posix()}"
                )
                self.assertIn(static_argument, invocation)
                if command != "owned-pthread-lifecycle":
                    dynamic_argument = (
                        str(dynamic)
                        if command == "owned-pthread-mutex"
                        else f"/workspace/{dynamic.relative_to(ROOT).as_posix()}"
                    )
                    self.assertIn(dynamic_argument, invocation)

    def test_mount_authority_is_confined_to_dynamic_product_and_pty_gates(self):
        scratch = ROOT / ".work/x86_64/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            work = Path(temporary)
            (work / "state/supplied-product").mkdir(parents=True)
            (work / "state/static-preparation.json").write_text("{}\n")
            (work / "state/dynamic-qualification.json").write_text("{}\n")
            docker = work / "docker"
            docker.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "if sys.argv[1:3] == ['image', 'inspect']:\n"
                "    print('linux/amd64')\n"
                "elif sys.argv[1] == 'run':\n"
                "    with open(os.environ['DISPATCH_CAPTURE'], 'a') as output:\n"
                "        output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "else:\n"
                "    raise SystemExit('unexpected Docker operation')\n"
            )
            docker.chmod(0o755)
            for command, needs_mount in (
                ("materialized-dynamic-sysroot", True),
                ("owned-dynamic-sysroot", True),
                ("owned-posix-family", True),
                ("owned-pty", True),
                ("owned-pty-product", True),
                ("libc-owned-wordexp", False),
                ("crt-object-bundle", False),
                ("qualification-manifest", False),
                ("qualification-manifest-prefix", False),
                ("owned-dynamic-io-cancellation", False),
                ("owned-crypt-runtime", False),
                ("owned-atomic-addressable-profile", False),
                ("owned-system-cancellation", False),
                ("owned-dynamic-spawn", False),
                ("owned-atfork-registry", False),
                ("owned-signal-helpers", False),
                ("owned-signal-helpers-product", False),
                ("owned-named-ipc", False),
                ("owned-named-ipc-product", False),
                ("owned-message-queues", False),
                ("owned-message-queues-product", False),
                ("owned-linux-control", False),
                ("owned-kernel-residual", False),
                ("owned-vm-mechanisms", False),
                ("owned-group", False),
                ("owned-assert", False),
                ("owned-quick-exit", False),
                ("owned-legacy-time", False),
                ("owned-environment-lifecycle", False),
                ("owned-syslog", False),
                ("owned-credentials-profile", False),
                ("owned-credentials-profile-product", False),
                ("owned-pthread-spin", False),
                ("owned-process-trio", False),
                ("owned-underscore-fork", False),
                ("owned-process-control", False),
                ("owned-filesystem-mechanisms", True),
                ("owned-error-reporting", False),
                ("owned-stdio-allocator-interposition", False),
                ("owned-mimalloc-startup-errno", False),
                ("owned-signal-handler-fork", False),
                ("owned-passwd", False),
                ("owned-posix-filesystem", False),
                ("owned-nftw-relative-base", False),
                ("owned-unix-mechanisms", False),
                ("owned-passwd-product", False),
                ("owned-pattern", False),
                ("owned-wcsftime", False),
                ("owned-strfmon", False),
                ("owned-fmtmsg", False),
                ("owned-c-abi-compat", False),
                ("owned-utmpx", False),
                ("owned-account-files", False),
                ("owned-rand", False),
                ("owned-regex", False),
            ):
                with self.subTest(command=command):
                    capture = work / f"{command}.jsonl"
                    environment = dict(os.environ)
                    environment.update(
                        PATH=f"{work}{os.pathsep}{os.environ['PATH']}",
                        DISPATCH_CAPTURE=str(capture),
                        CRABC_X86_64_WORK_DIR=str(work / "state"),
                    )
                    selected_command = ([command, "--static-preparation", "/workspace/.work/x86_64/static-preparation.json",
                        "--dynamic-qualification", "/workspace/.work/x86_64/dynamic-qualification.json",
                        "--output", "/workspace/.work/x86_64/family-output"]
                        if command == "owned-posix-family" else
                        ["qualification-manifest", "--through", "compat.abi-differential"]
                        if command == "qualification-manifest-prefix" else
                        [command.removesuffix("-product"), "/workspace/.work/x86_64/supplied-product"]
                        if command in ("owned-signal-helpers-product", "owned-pty-product", "owned-named-ipc-product", "owned-passwd-product", "owned-message-queues-product", "owned-credentials-profile-product") else [command])
                    result = subprocess.run(
                        ["bash", str(ROOT / "scripts/dev-x86_64.sh"), *selected_command],
                        cwd=ROOT, env=environment, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    invocations = [json.loads(line) for line in capture.read_text().splitlines()]
                    self.assertTrue(invocations)
                    for arguments in invocations:
                        self.assertEqual("--cap-add=SYS_ADMIN" in arguments, needs_mount)
                        self.assertEqual("--security-opt=apparmor=unconfined" in arguments, needs_mount)
                        self.assertEqual(
                            "--security-opt=seccomp=unconfined" in arguments,
                            command in (
                                "owned-credentials-profile",
                                "owned-credentials-profile-product",
                                "owned-posix-family",
                            ),
                        )
                        self.assertNotIn("--privileged", arguments)
                        self.assertNotIn("--pid=host", arguments)
                        self.assertNotIn("--ipc=host", arguments)
                        self.assertNotIn("--userns=host", arguments)
                        self.assertIn("TMPDIR=/workspace/.work/x86_64/tmp", arguments)
                    if command in ("owned-dynamic-io-cancellation", "owned-crypt-runtime", "owned-atomic-addressable-profile", "owned-system-cancellation", "owned-dynamic-spawn", "owned-linux-control", "owned-kernel-residual", "owned-assert", "owned-quick-exit", "owned-legacy-time", "owned-environment-lifecycle", "owned-atfork-registry", "owned-syslog", "owned-credentials-profile", "owned-pthread-spin", "owned-process-trio", "owned-underscore-fork", "owned-process-control", "owned-signal-helpers", "owned-filesystem-mechanisms", "owned-error-reporting", "owned-named-ipc", "owned-vm-mechanisms", "owned-passwd", "owned-group", "owned-message-queues", "owned-pattern", "owned-wcsftime", "owned-regex", "owned-strfmon", "owned-fmtmsg", "owned-c-abi-compat", "owned-utmpx", "owned-account-files", "owned-rand", "owned-posix-filesystem", "owned-nftw-relative-base", "owned-unix-mechanisms", "owned-stdio-allocator-interposition", "owned-mimalloc-startup-errno", "owned-signal-handler-fork"):
                        self.assertEqual(len(invocations), 1)
                        self.assertIn("--cap-add=SYS_CHROOT", invocations[0])
                        self.assertEqual(invocations[0][-2:], [
                            "bash", "/workspace/compat/x86_64/run_" + command.replace("-", "_") + ".sh",
                        ])
                    if command in ("owned-signal-helpers-product", "owned-pty-product", "owned-passwd-product", "owned-credentials-profile-product"):
                        self.assertEqual(len(invocations), 1)
                        self.assertIn("--cap-add=SYS_CHROOT", invocations[0])
                        self.assertEqual(invocations[0][-3:], [
                            "bash", "/workspace/compat/x86_64/run_" + command.removesuffix("-product").replace("-", "_") + ".sh",
                            "/workspace/.work/x86_64/supplied-product",
                        ])
                    if command == "owned-named-ipc-product":
                        self.assertEqual(len(invocations), 1)
                        self.assertIn("--cap-add=SYS_CHROOT", invocations[0])
                        self.assertEqual(invocations[0][-3:], [
                            "bash", "/workspace/compat/x86_64/run_owned_named_ipc.sh",
                            "/workspace/.work/x86_64/supplied-product",
                        ])
                    if command == "owned-message-queues-product":
                        self.assertEqual(len(invocations), 1)
                        self.assertIn("--cap-add=SYS_CHROOT", invocations[0])
                        self.assertEqual(invocations[0][-3:], [
                            "bash", "/workspace/compat/x86_64/run_owned_message_queues.sh",
                            "/workspace/.work/x86_64/supplied-product",
                        ])
                    if command == "qualification-manifest":
                        self.assertEqual(len(invocations), 1)
                        self.assertEqual(invocations[0][-2:], [
                            "python3", "/workspace/compat/x86_64/run_qualification_manifest.py",
                        ])
                        self.assertIn("CRABC_WORK_DIR=/workspace/.work/x86_64", invocations[0])
                    if command == "qualification-manifest-prefix":
                        self.assertEqual(len(invocations), 1)
                        self.assertEqual(invocations[0][-4:], [
                            "python3", "/workspace/compat/x86_64/run_qualification_manifest.py",
                            "--through", "compat.abi-differential",
                        ])
                    if command == "owned-pty":
                        self.assertEqual(len(invocations), 1)
                        self.assertIn("--cap-add=SYS_CHROOT", invocations[0])
                        self.assertEqual(invocations[0][-2:], [
                            "bash", "/workspace/compat/x86_64/run_owned_pty.sh",
                        ])
                    if needs_mount and command not in ("owned-pty", "owned-pty-product", "owned-posix-family"):
                        self.assertEqual(len(invocations), 1)
                        self.assertIn("--cap-add=SYS_CHROOT", invocations[0])
                        expected_runner = {
                            "materialized-dynamic-sysroot": "/workspace/compat/x86_64/run_materialized_dynamic_sysroot.sh",
                            "owned-dynamic-sysroot": "/workspace/compat/x86_64/run_owned_dynamic_sysroot.sh",
                            "owned-filesystem-mechanisms": "/workspace/compat/x86_64/run_owned_filesystem_mechanisms.sh",
                        }[command]
                        self.assertEqual(invocations[0][-2:], ["bash", expected_runner])


if __name__ == "__main__":
    unittest.main()
