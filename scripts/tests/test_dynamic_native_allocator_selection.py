"""Dynamic native selection keeps the C allocator out of its producer and ELF."""
import hashlib
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_x86_64_owned_dynamic_sysroot as builder


class DynamicNativeAllocatorSelectionTests(unittest.TestCase):
    @unittest.skipUnless(Path("/opt/cargo/bin/rustup").is_file(), "pinned evidence-image toolchain is absent")
    def test_mallocng_object_references_the_owned_stack_check(self):
        archive = builder.mallocng.pinned_archive(builder.ROOT)
        if not archive.is_file():
            self.skipTest("pinned musl allocator archive is absent")
        environment = builder.common.deterministic_environment()
        with tempfile.TemporaryDirectory(dir=environment["TMPDIR"]) as temporary:
            work = Path(temporary)
            allocator_object = builder.mallocng.build_allocator(archive, work, environment=environment)
            for artifact in (work / "donate_gaps.o", allocator_object):
                symbols = builder.common.run(["/usr/bin/readelf", "-sW", str(artifact)]).decode()
                self.assertRegex(symbols, r"\bUND\s+__stack_chk_fail\b")

    def test_mallocng_requires_explicit_source_and_release(self):
        scratch = Path(__file__).resolve().parents[2] / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with (tempfile.TemporaryDirectory(dir=scratch) as temporary,
              patch.object(builder.common, "assert_native_target")):
            output = Path(temporary) / "installed"
            archive = Path(temporary) / "musl.tar.gz"
            for options, error in (
                ({"musl_archive": archive}, "requires --allocator-backend mallocng"),
                ({"allocator_backend": "mallocng", "musl_archive": archive, "profile": "debug"}, "requires a release"),
                ({"allocator_backend": "mallocng", "musl_archive": archive, "lifecycle_test_audit": True}, "without lifecycle test audit"),
            ):
                with self.subTest(options=options), self.assertRaisesRegex(builder.common.BuildError, error):
                    builder.build(output, **options)
                self.assertFalse(output.with_name("installed.build").exists())

    def test_mallocng_provenance_binds_the_source_archive_glue_and_member(self):
        from owned_posix_product_evidence import ProductEvidenceError, _validate_mallocng_product

        root = builder.ROOT
        mallocng = builder.mallocng
        state = {"allocator_backend": "mallocng", "allocator_lifecycle_test_audit": False, "allocator_promoted": False}
        digest = hashlib.sha256(b"linked allocator object").hexdigest()
        allocator = {"upstream": mallocng.musl_pin(root), "glue_sha256": mallocng.glue_digests(root),
                     "member": "mallocng.o", "member_sha256": digest}
        provenance = {"allocator_backend": "mallocng", "mallocng_allocator": allocator,
                      "selected_members": {"mallocng.o": digest}, "libc_command": [mallocng.RUST_CFG],
                      "libc_shared_link_command": ["$BUILD/objects/mallocng.o"]}
        files = {
            "share/crabc/dynamic-product-state.json": state,
            "share/crabc/libc-shared.provenance.json": provenance,
            "share/crabc/mallocng.COPYRIGHT": {},
        }
        scratch = root / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary:
            product = Path(temporary)
            (product / "share/crabc").mkdir(parents=True)
            for relative, record in files.items():
                builder.common.write_json(product / relative, record)
            manifest = {"allocator_backend": "mallocng", "build_profile": "release"}
            with patch("owned_posix_product_evidence.ARCH", "x86_64"):
                _validate_mallocng_product(product, dict.fromkeys(files, digest), None, manifest)
                for changes, error in (
                    ({"mallocng_allocator": allocator | {"upstream": {}}}, "musl_native pin"),
                    ({"mallocng_allocator": allocator | {"glue_sha256": {}}}, "glue provenance"),
                    ({"libc_shared_link_command": []}, "dynamic linker inputs"),
                    ({"selected_members": {"mallocng.o": "f" * 64}}, "dynamic linker inputs"),
                    ({"allocator_backend": "accepted-c"}, "differs between dynamic state and provenance"),
                ):
                    with self.subTest(changes=changes):
                        builder.common.write_json(product / "share/crabc/libc-shared.provenance.json", provenance | changes)
                        with self.assertRaisesRegex(ProductEvidenceError, error):
                            _validate_mallocng_product(product, dict.fromkeys(files, digest), None, manifest)

    def test_dynamic_native_dependencies_receive_the_initial_exec_tls_model(self):
        commands = []

        class CargoCaptured(Exception):
            pass

        def capture(command, **_):
            commands.append(command)
            raise CargoCaptured()

        tools = {'rustup': {'path': '/opt/cargo/bin/rustup'}}
        scratch = Path(__file__).resolve().parents[2] / '.work/x86_64/tmp'
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as temporary, \
             patch.object(builder.common, 'resolve_pinned_producer_tools', return_value=tools), \
             patch.object(builder.common, 'producer_tool_path', return_value='/usr/bin/ar'), \
             patch.object(builder.common, 'pinned_rustc_sysroot', return_value=Path('/opt/rustup/test-sysroot')), \
             patch.object(builder.common, 'deterministic_environment', return_value={}), \
             patch.object(builder.common, 'allocator_dependency_graph', return_value={}), \
             patch.object(builder.common, 'run', side_effect=capture):
            work = Path(temporary)
            (work / 'stage').mkdir()
            with self.assertRaises(CargoCaptured):
                builder.build_staged_payload(work / 'product', work / 'stage', allocator_backend='native')

        # Cargo target configuration reaches dependencies; final-crate rustc
        # arguments after the separator cannot select their TLS model.
        command = commands[0]
        cargo = command[:command.index('--')]
        configs = [tomllib.loads(cargo[index + 1])
                   for index, argument in enumerate(cargo) if argument == '--config']
        flags = next((config['target'][builder.common.TARGET]['rustflags']
                      for config in configs if 'target' in config), [])
        self.assertIn('-Ztls-model=initial-exec', flags)
        self.assertIn(['-C', 'link-dead-code'],
                      [flags[index:index + 2] for index in range(len(flags) - 1)])

    def test_stripped_loader_dynamic_symbols_are_still_checked(self):
        def symbols(command):
            return b'                 U malloc\n' if '--dynamic' in command else b''
        with patch.object(builder.common, 'run', side_effect=symbols):
            symbols = builder.elf_symbols('llvm-nm', Path('stripped-loader.so'), '--undefined-only')
        self.assertEqual(symbols, {'malloc'})
        with self.assertRaises(builder.common.BuildError):
            builder.validate_native_allocator_symbols(set(), set(), symbols)

    def test_native_symbol_closure_rejects_c_allocator_and_loader_allocation_edges(self):
        builder.validate_native_allocator_symbols({'malloc', 'free', '__libc_start_main'}, {'__tls_get_addr'}, set())
        for definitions, imports, loader_imports in (
            ({'malloc', 'mi_malloc'}, set(), set()),
            ({'malloc'}, {'_mi_heap_main'}, set()),
            ({'malloc'}, set(), {'malloc'}),
            ({'malloc'}, set(), {'__libc_calloc'}),
        ):
            with self.subTest(definitions=definitions, imports=imports, loader=loader_imports):
                with self.assertRaises(builder.common.BuildError):
                    builder.validate_native_allocator_symbols(definitions, imports, loader_imports)


if __name__ == '__main__':
    unittest.main()
