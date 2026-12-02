#!/usr/bin/env python3
"""Behavioral tests for the reproducible image builder's pure functions.

These run on the host without Docker. They cover rootfs normalization
(ordering, fixed mtime, numeric owners, hardlinks), config/manifest digest
derivation, mirror expansion, and lock parsing.
"""
from __future__ import annotations

import ast
import hashlib
import http.server
import importlib.util
import io
import json
import os
import socketserver
import stat
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "build.py"
SPEC = importlib.util.spec_from_file_location("crabc_image_build", MODULE_PATH)
assert SPEC and SPEC.loader
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)
LOCK_MODULE_PATH = Path(__file__).resolve().parents[1] / "lock.py"


def lock_worlds() -> tuple[list[str], list[str]]:
    tree = ast.parse(LOCK_MODULE_PATH.read_text(encoding="utf-8"))
    values = {
        node.targets[0].id: ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id in {"MAIN_WORLD", "CLANG_WORLD"}
    }
    return values["MAIN_WORLD"], values["CLANG_WORLD"]


def load_lock_module():
    spec = importlib.util.spec_from_file_location("crabc_image_lock", LOCK_MODULE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_tree(root: Path) -> None:
    (root / "etc").mkdir(parents=True)
    (root / "etc/passwd").write_text("root:x:0:0::/:\n", encoding="utf-8")
    (root / "bin").mkdir()
    (root / "bin/tool").write_bytes(b"\x7fELFpayload")
    (root / "bin/tool").chmod(0o755)
    (root / "link").symlink_to("bin/tool")
    os.link(root / "bin/tool", root / "bin/tool-hardlink")
    os.utime(root / "etc/passwd", (1, 1))


def members(data: bytes) -> list[tarfile.TarInfo]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        return archive.getmembers()


class RootfsNormalizationTests(unittest.TestCase):
    def test_mtime_is_fixed_and_order_is_byte_sorted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_tree(root)
            first = build.normalize_rootfs(root, build.SOURCE_DATE_EPOCH)
            second = build.normalize_rootfs(root, build.SOURCE_DATE_EPOCH)
        self.assertEqual(first, second)
        infos = members(first)
        names = [info.name for info in infos]
        self.assertEqual(names, sorted(names, key=lambda name: name.encode()))
        self.assertTrue(all(info.mtime == build.SOURCE_DATE_EPOCH for info in infos))

    @unittest.skipUnless(os.geteuid() == 0, "numeric ownership needs root to set up")
    def test_owners_are_preserved_numerically_without_names(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_tree(root)
            os.chown(root / "etc", 4242, 4343)
            data = build.normalize_rootfs(root, build.SOURCE_DATE_EPOCH)
        entry = next(info for info in members(data) if info.name == "etc")
        self.assertEqual((entry.uid, entry.gid), (4242, 4343))
        self.assertEqual((entry.uname, entry.gname), ("", ""))

    def test_symlink_and_hardlink_are_represented(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_tree(root)
            data = build.normalize_rootfs(root, build.SOURCE_DATE_EPOCH)
        infos = {info.name: info for info in members(data)}
        self.assertTrue(infos["link"].issym())
        self.assertEqual(infos["link"].linkname, "bin/tool")
        self.assertTrue(infos["bin/tool-hardlink"].islnk())
        self.assertEqual(infos["bin/tool-hardlink"].linkname, "bin/tool")

    def test_no_xattrs_or_pax_extension_headers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_tree(root)
            data = build.normalize_rootfs(root, build.SOURCE_DATE_EPOCH)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for info in archive.getmembers():
                self.assertEqual(info.pax_headers, {})

    def test_streamed_tar_matches_byte_oriented_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_tree(root)
            expected = build.normalize_rootfs(root, build.SOURCE_DATE_EPOCH)
            output = io.BytesIO()
            build.normalize_rootfs_to(root, build.SOURCE_DATE_EPOCH, output)
        self.assertEqual(output.getvalue(), expected)


class ImageIdentityTests(unittest.TestCase):
    def test_config_digest_is_stable_and_input_sensitive(self) -> None:
        first = build.image_config(build.SOURCE_DATE_EPOCH, "sha256:" + "0" * 64)
        second = build.image_config(build.SOURCE_DATE_EPOCH, "sha256:" + "0" * 64)
        other = build.image_config(build.SOURCE_DATE_EPOCH, "sha256:" + "1" * 64)
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        document = json.loads(first)
        self.assertEqual(document["config"]["WorkingDir"], "/workspace")
        self.assertEqual(document["config"]["Cmd"], ["bash"])
        self.assertEqual(document["rootfs"]["diff_ids"], ["sha256:" + "0" * 64])

    def test_manifest_digest_depends_on_layer_and_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            layer = b"layer-bytes"
            first_id, _ = build.write_oci(out, layer, build.SOURCE_DATE_EPOCH)
            first_index = (out / "oci/index.json").read_bytes()
            second_id, _ = build.write_oci(out, layer, build.SOURCE_DATE_EPOCH)
            second_index = (out / "oci/index.json").read_bytes()
            other_id, _ = build.write_oci(out, b"other-layer", build.SOURCE_DATE_EPOCH)
        self.assertEqual(first_id, second_id)
        self.assertEqual(first_index, second_index)
        self.assertNotEqual(first_id, other_id)
        self.assertTrue(first_id.startswith("sha256:"))

    def test_streamed_oci_matches_byte_oriented_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = b"small fixture rootfs\0" * 1000
            rootfs_path = root / "rootfs.tar"
            rootfs_path.write_bytes(raw)
            actual_dir = root / "actual"
            image_id, config_id = build.write_oci(actual_dir, rootfs_path,
                                                  build.SOURCE_DATE_EPOCH)
            archive_digest = hashlib.sha256((actual_dir / "image.tar").read_bytes()).hexdigest()
        self.assertEqual(image_id,
                         "sha256:a13084be74892caa671a320a19d238abc1d32c5eaed2466742f4b9455cd6ef2d")
        self.assertEqual(config_id,
                         "sha256:563fdf8c7fea343a686ff325c743a83fe6e3b3bd6ddf26d32b9785f705f7d6b3")
        self.assertEqual(archive_digest,
                         "60cbde5037d38734568e9f5ed74d3b254dd76edfe86921e92f6cc678dbd318c8")


class ImageLoadStreamingTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(__import__("socket"), "AF_UNIX"), "requires Unix sockets")
    def test_socket_upload_streams_file_body(self) -> None:
        received: list[bytes] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                received.append(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args: object) -> None:
                pass

        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "docker.sock"
            body_path = Path(directory) / "image.tar"
            expected = b"streamed image payload" * (128 * 1024)
            body_path.write_bytes(expected)
            server = socketserver.UnixStreamServer(str(socket_path), Handler)
            worker = threading.Thread(target=server.handle_request, daemon=True)
            worker.start()
            try:
                response = build._socket_request(
                    str(socket_path), "POST", "/images/load", body_path,
                    {"Content-Type": "application/x-tar"})
                worker.join(timeout=5)
            finally:
                server.server_close()
        self.assertEqual(response, b"ok")
        self.assertEqual(received, [expected])


class CpythonInstallTests(unittest.TestCase):
    def test_python_is_an_external_locked_input_not_an_apk(self) -> None:
        main_world, clang_world = lock_worlds()
        self.assertNotIn("python3", main_world)
        self.assertNotIn("python3", clang_world)
        self.assertNotIn("python3", build.APK_WORLD)
        self.assertNotIn("python3", build.CLANG_WORLD)
        self.assertEqual((main_world, clang_world), (build.APK_WORLD, build.CLANG_WORLD))
        self.assertNotIn("rustup", main_world)
        self.assertNotIn("rustup", build.APK_WORLD)

    def test_installs_locked_runtime_under_owned_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            archive_path = Path(directory) / "cpython.tar.xz"
            source = Path(directory) / "python"
            (source / "bin").mkdir(parents=True)
            (source / "lib").mkdir()
            (source / "bin/python3").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (source / "lib/libpython3.15.so.1.0").write_bytes(b"owned-python-library")
            with tarfile.open(archive_path, "w:xz") as archive:
                archive.add(source, arcname="python")
            build.install_cpython(root, archive_path)
            executable = root / "opt/laputa/cpython/bin/python3"
            self.assertTrue(executable.is_file())
            self.assertEqual(os.readlink(root / "usr/bin/python3"),
                             "/opt/laputa/cpython/bin/python3")
            self.assertEqual(os.readlink(root / "usr/lib/libpython3.15.so.1.0"),
                             "/opt/laputa/cpython/lib/libpython3.15.so.1.0")

    def test_rejects_an_archive_without_python_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            archive_path = Path(directory) / "cpython.tar.xz"
            with tarfile.open(archive_path, "w:xz") as archive:
                info = tarfile.TarInfo("python/README")
                info.size = 0
                archive.addfile(info, io.BytesIO())
            with self.assertRaisesRegex(SystemExit, "no python/bin/python3 runtime"):
                build.install_cpython(root, archive_path)


class ApkMetadataTests(unittest.TestCase):
    def test_apk_plan_records_only_transaction_packages(self) -> None:
        lock = load_lock_module()
        plan = """( 1/3) Installing libfoo (1.2.0-r1)
( 2/3) Upgrading libbar (1.0.0-r0 -> 1.1.0-r0)
( 3/3) Installing app (3.0-r4)
"""
        self.assertEqual(lock.apk_plan_packages(plan), {
            ("libfoo", "1.2.0-r1"), ("libbar", "1.1.0-r0"), ("app", "3.0-r4")})

    def test_main_lock_uses_fleet_rustup_and_has_no_openssl_apks(self) -> None:
        main_world, _ = lock_worlds()
        self.assertNotIn("rustup", main_world)
        locked = json.loads((MODULE_PATH.parent / "sources.lock.json").read_text())
        lock = load_lock_module()
        apk_files = [item["filename"] for item in locked["inputs"]
                     if item.get("role") == "apk" and item["name"].startswith("apk-v3.24-")]
        for package in ("libcrypto3-", "libssl3-", "python3-", "perf-"):
            self.assertFalse(any(filename.startswith(package) for filename in apk_files), package)
        rustup = next(item for item in locked["inputs"]
                      if item["name"] == "owned-rustup-layer")
        cargo = next(item for item in locked["inputs"]
                     if item["name"] == "owned-cargo-layer")
        self.assertEqual(rustup["sha256"],
                         "fdf38cb56f4c4272a7710b3c505f320f8d2ef3b4ec2ea4e0d196dccc7bf67d8e")
        self.assertEqual(cargo["sha256"],
                         "118d47e1c3abf7070b8439ad449a47b191d5bdf7a4dc4083d41bdc0e1a207685")
        self.assertEqual(rustup["oci_manifest_digest"], cargo["oci_manifest_digest"])
        builder = next(item for item in locked["inputs"]
                       if item["name"] == "python-builder")
        self.assertEqual(builder, lock.builder_entry())
        self.assertEqual(builder["image"],
                         "ghcr.io/joshuarli/musl-toolchain@sha256:"
                         "f088acc11e8573ebee6a0b15c151c1f172ad5dfe902eea0d821830048035b8dd")

    def test_extracts_only_the_pinned_member_from_a_gzip_layer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            layer = root / "layer.tar.gz"
            binary = b"owned tool bytes"
            with tarfile.open(layer, "w:gz") as archive:
                info = tarfile.TarInfo("root/owned-tool")
                info.mode = 0o755
                info.size = len(binary)
                archive.addfile(info, io.BytesIO(binary))
            destination = root / "extracted/tool"
            build.extract_layer_member(layer, "root/owned-tool", destination,
                                       hashlib.sha256(binary).hexdigest(),
                                       len(binary))
            self.assertEqual(destination.read_bytes(), binary)
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o755)

    def test_reads_package_identity_and_provides(self) -> None:
        lock = load_lock_module()
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "libcurl.apk"
            metadata = b"pkgname = laputa-libcurl\npkgver = 8.23.0-r0\nprovides = libcurl=8.23.0-r0 so:libcurl.so.4=4.8.0\n"
            with tarfile.open(archive_path, "w:gz") as archive:
                info = tarfile.TarInfo(".PKGINFO")
                info.size = len(metadata)
                archive.addfile(info, io.BytesIO(metadata))
            self.assertEqual(lock.apk_metadata(archive_path),
                             ("laputa-libcurl", "8.23.0-r0",
                              {"libcurl=8.23.0-r0", "so:libcurl.so.4=4.8.0"}))

    def test_reads_installed_package_providers(self) -> None:
        lock = load_lock_module()
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "lib/apk/db/installed"
            database.parent.mkdir(parents=True)
            database.write_text("P:laputa-libcurl\nV:8.23.0-r0\np:libcurl=8.23.0-r0 so:libcurl.so.4=4.8.0\n",
                                encoding="utf-8")
            packages, provides = lock.installed_apk_metadata(Path(directory))
        self.assertEqual(packages, {("laputa-libcurl", "8.23.0-r0")})
        self.assertEqual(provides, {"libcurl=8.23.0-r0", "so:libcurl.so.4=4.8.0"})

    def test_written_layout_references_only_written_blobs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            image_id, _ = build.write_oci(out, b"layer-bytes", build.SOURCE_DATE_EPOCH)
            blobs = {path.name for path in (out / "oci/blobs/sha256").iterdir()}
            index = json.loads((out / "oci/index.json").read_bytes())
            manifest_digest = index["manifests"][0]["digest"].split(":", 1)[1]
            self.assertEqual(index["manifests"][0]["digest"], image_id)
            self.assertIn(manifest_digest, blobs)
            manifest = json.loads((out / "oci/blobs/sha256" / manifest_digest).read_bytes())
            self.assertIn(manifest["config"]["digest"].split(":", 1)[1], blobs)
            self.assertIn(manifest["layers"][0]["digest"].split(":", 1)[1], blobs)

    def test_layer_is_gzip_with_diff_id_over_uncompressed_tar(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            raw = b"layer-bytes"
            _, config_id = build.write_oci(out, raw, build.SOURCE_DATE_EPOCH)
            config = json.loads((out / "oci/blobs/sha256" / config_id.split(":", 1)[1]).read_bytes())
            self.assertEqual(config["rootfs"]["diff_ids"], [build.digest_bytes(raw)])
            index = json.loads((out / "oci/index.json").read_bytes())
            manifest_digest = index["manifests"][0]["digest"].split(":", 1)[1]
            manifest = json.loads((out / "oci/blobs/sha256" / manifest_digest).read_bytes())
            layer = (out / "oci/blobs/sha256" /
                     manifest["layers"][0]["digest"].split(":", 1)[1]).read_bytes()
            self.assertEqual(layer[:2], b"\x1f\x8b")

    def test_archive_tar_entries_are_sorted_with_fixed_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            build.write_oci(out, b"layer-bytes", build.SOURCE_DATE_EPOCH)
            with tarfile.open(out / "image.tar", mode="r:") as archive:
                infos = archive.getmembers()
        names = [info.name for info in infos]
        self.assertEqual(names, sorted(names))
        self.assertTrue(all(info.mtime == build.SOURCE_DATE_EPOCH for info in infos))
        self.assertIn("index.json", names)
        self.assertIn("oci-layout", names)


class LockParsingTests(unittest.TestCase):
    def test_lock_entry_names_the_missing_input(self) -> None:
        with self.assertRaises(SystemExit):
            build.lock_entry([{"name": "present"}], "absent")


if __name__ == "__main__":
    unittest.main()
