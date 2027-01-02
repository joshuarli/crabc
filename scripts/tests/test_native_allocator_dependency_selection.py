"""The x86 feature closures select an allocator without a Cargo-built C backend."""
import os
import tomllib
import unittest
import sys
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import build_x86_64_owned_sysroot as builder

# The graph test runs Cargo offline on the crates fetched for the pinned image.
TEST_ENVIRONMENT = 'image'

MANIFEST = tomllib.loads((ROOT / 'libc/Cargo.toml').read_text())
FEATURES = MANIFEST['features']


def feature_dependencies(selection):
    pending = list(selection)
    visited = set()
    dependencies = set()
    while pending:
        feature = pending.pop()
        if feature in visited:
            continue
        visited.add(feature)
        for child in FEATURES[feature]:
            if child.startswith('dep:'):
                dependencies.add(child[4:])
            elif '/' in child:
                dependencies.add(child.split('/')[0])
            else:
                pending.append(child)
    return dependencies


def feature_closure(selection):
    pending = list(selection)
    visited = set()
    while pending:
        feature = pending.pop()
        if feature in visited:
            continue
        visited.add(feature)
        pending.extend(child for child in FEATURES[feature] if child in FEATURES)
    return visited


def selected_features(selection):
    pending = list(selection)
    visited = set()
    selected = set()
    while pending:
        feature = pending.pop()
        if feature in visited:
            continue
        visited.add(feature)
        for child in FEATURES[feature]:
            if child.startswith('dep:'):
                continue
            if '/' in child:
                selected.add(child)
            elif child in FEATURES:
                pending.append(child)
            else:
                selected.add(child)
    return selected


class NativeAllocatorDependencySelectionTests(unittest.TestCase):
    def test_owned_production_graph_selects_bitmap_without_obsolete_allocator(self):
        for feature in ('x86-owned-static-runtime', 'x86-owned-dynamic-runtime'):
            with self.subTest(feature=feature):
                dependencies = feature_dependencies([feature])
                self.assertIn('crabc-allocator', dependencies)
                self.assertNotIn('crabc-mimalloc', dependencies)
                self.assertNotIn('libmimalloc-sys', dependencies)

    def test_allocator_clients_select_the_bitmap_wrapper(self):
        for feature in ('x86-owned-static-runtime', 'x86-owned-dynamic-runtime',
                        'x86-allocator-runtime', 'x86-allocator-string-duplication',
                        'x86-allocator-observability', 'x86-environment-runtime',
                        'x86-temporary-names', 'x86-scandir',
                        'x86-posix-spawn-file-actions'):
            with self.subTest(feature=feature):
                self.assertIn('x86-allocator-runtime', feature_closure([feature]))
                dependencies = feature_dependencies([feature])
                self.assertIn('crabc-allocator', dependencies)
                self.assertNotIn('libmimalloc-sys', dependencies)
                self.assertNotIn('crabc-mimalloc', dependencies)

    def test_dynamic_and_static_aggregates_keep_identical_leaves(self):
        self.assertEqual(selected_features(['x86-owned-static-runtime']),
                         selected_features(['x86-owned-dynamic-runtime']))

    def test_actual_normal_build_graph_requires_bitmap_and_rejects_obsolete_allocators(self):
        native = b'crabc-libc v0.1.0\ncrabc-allocator v0.1.0\n'
        with patch.object(builder, 'run', return_value=native) as run:
            result = builder.allocator_dependency_graph(['cargo'], 'x86-owned-static-runtime', 'bitmap', {})
            self.assertTrue(result['bitmap_allocator_selected'])
            self.assertFalse(result['native_allocator_selected'])
            self.assertIn('normal,build', run.call_args.args[0])
        for packages in (b'crabc-libc v0.1.0\n',
                         native + b'libmimalloc-sys v0.1.49\n',
                         native + b'crabc-mimalloc v0.1.0\n'):
            with self.subTest(packages=packages), patch.object(builder, 'run', return_value=packages):
                with self.assertRaises(builder.BuildError):
                    builder.allocator_dependency_graph(['cargo'], 'x86-owned-static-runtime', 'bitmap', {})

    def test_actual_cargo_normal_build_graph_for_both_owned_products(self):
        for feature in ('x86-owned-static-runtime', 'x86-owned-dynamic-runtime'):
            with self.subTest(feature=feature):
                graph = builder.allocator_dependency_graph(['cargo'], feature, 'bitmap', dict(os.environ))
                self.assertTrue(graph['bitmap_allocator_selected'])
                self.assertEqual(graph['edges'], ['normal', 'build'])
                self.assertTrue(any(package.startswith('crabc-allocator ') for package in graph['packages']))
                self.assertFalse(any(package.startswith(('libmimalloc-sys ', 'crabc-mimalloc '))
                                     for package in graph['packages']))

    def test_static_manifest_names_only_the_bitmap_allocator(self):
        manifest = builder.installed_manifest({}, {}, allocator_backend='bitmap')
        self.assertEqual(manifest['allocator_backend'], 'bitmap')
        inputs = manifest['purity']['target_runtime_inputs']
        self.assertFalse(any('mimalloc' in item for item in inputs))
        self.assertTrue(any('Rust bitmap' in item for item in inputs))

    def test_static_builder_defaults_to_bitmap(self):
        self.assertEqual(builder.parse_args([]).allocator_backend, 'bitmap')
        with self.assertRaises(SystemExit), patch('sys.stderr'):
            builder.parse_args(['--allocator-backend', 'bitmap'])

    def test_linux_targets_have_no_cargo_c_allocator_dependency(self):
        target = MANIFEST['target']['cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"), target_endian = "little"))']
        self.assertNotIn('libmimalloc-sys', target['dependencies'])
        for target in MANIFEST['target'].values():
            self.assertNotIn('libmimalloc-sys', target.get('dependencies', {}))


if __name__ == '__main__':
    unittest.main()
