import io
import lzma
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import static_product


class StaticProductTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.work = self.root / "work"
        lib = self.work / "products/primary/usr/lib"
        lib.mkdir(parents=True)
        (lib / "libc.a").write_bytes(b"libc")
        driver = self.work / "products/primary/bin/crabc-cc"
        driver.parent.mkdir()
        driver.write_text("#!/bin/sh\n")
        driver.chmod(0o755)
        (self.work / "unwind").mkdir()
        (self.work / "unwind/libcrabc-unwind.a").write_bytes(b"unwind")

    def members(self, path: Path) -> list[tarfile.TarInfo]:
        with tarfile.open(fileobj=io.BytesIO(lzma.decompress(path.read_bytes()))) as tar:
            return tar.getmembers()

    def test_archive_is_byte_identical_across_builds_and_mtimes(self) -> None:
        first = static_product.package("x86_64", self.work, self.root / "a").read_bytes()
        (self.work / "products/primary/usr/lib/libc.a").touch()
        second = static_product.package("x86_64", self.work, self.root / "b").read_bytes()
        self.assertEqual(first, second)

    def test_layout_places_the_sealed_tree_and_unwinder_under_one_directory(self) -> None:
        members = self.members(static_product.package("aarch64", self.work, self.root / "dist"))
        prefix = "crabc-static-aarch64-unknown-linux-musl"
        self.assertEqual({m.name for m in members if m.isfile()}, {
            f"{prefix}/sysroot/bin/crabc-cc", f"{prefix}/sysroot/usr/lib/libc.a", f"{prefix}/unwind/libcrabc-unwind.a"})
        self.assertTrue(all(m.mtime == 0 and m.uid == 0 and m.gid == 0 for m in members))
        modes = {m.name.removeprefix(prefix + "/"): m.mode for m in members if m.isfile()}
        self.assertEqual(modes["sysroot/bin/crabc-cc"], 0o755)
        self.assertEqual(modes["sysroot/usr/lib/libc.a"], 0o644)

    def test_a_symlink_in_the_product_is_refused(self) -> None:
        (self.work / "products/primary/usr/lib/libc.so").symlink_to("libc.a")
        with self.assertRaises(SystemExit):
            static_product.package("x86_64", self.work, self.root / "dist")

    def test_static_alone_cannot_pass_release_verification(self) -> None:
        dist = self.root / "dist"
        for arch in ("x86_64", "aarch64"):
            static_product.package(arch, self.work, dist)
        with self.assertRaises(FileNotFoundError):
            static_product.verify(dist)
        self.assertFalse((dist / "SHA256SUMS").exists())

    def test_verify_rejects_a_changed_archive_and_writes_sums_otherwise(self) -> None:
        dist = self.root / "dist"
        for arch in ("x86_64", "aarch64"):
            static_product.package(arch, self.work, dist)
            runtime = self.work / "runtime.tar"
            with tarfile.open(runtime, "w") as archive:
                archive.addfile(tarfile.TarInfo(f"lib/ld-crabc-{arch}.so.1"))
            output = static_product.package_dynamic(arch, runtime, dist)
            self.assertEqual(lzma.decompress(output.read_bytes()), runtime.read_bytes())
            other = "x86_64" if arch == "aarch64" else "aarch64"
            with self.assertRaises(SystemExit):
                static_product.package_dynamic(other, runtime, dist)
        static_product.verify(dist)
        self.assertEqual(len((dist / "SHA256SUMS").read_text().splitlines()), 4)
        dynamic = dist / "crabc-dynamic-aarch64-unknown-linux-musl.tar.xz"
        original = dynamic.read_bytes()
        dynamic.write_bytes(b"changed")
        with self.assertRaises(SystemExit):
            static_product.verify(dist)
        dynamic.write_bytes(original)
        (dist / "crabc-static-x86_64-unknown-linux-musl.tar.xz").write_bytes(b"changed")
        with self.assertRaises(SystemExit):
            static_product.verify(dist)


if __name__ == "__main__":
    unittest.main()
