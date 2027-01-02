#!/usr/bin/env python3
"""Physical ordered-receipt and installed-ownership composition boundaries.

The existing case fixture executes real subprocesses and retains their logs.
Product publication readers are isolated at their already-tested owning API;
packaging, extraction, dependency records and ELF symbol checks run physically.
The tiny symbol objects are inspection fixtures, never allocator implementations.
"""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

TEST_ENVIRONMENT = "linux-x86_64"

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "compat/x86_64"))

import test_qualification_prefix as prefix
manifest, runner = prefix.manifest, prefix.runner
import test_owned_static_sysroot_package as package_tests
package = package_tests.package
from fixture_elf import fixture_elf
import campaign_promotion_closure as closure
from scripts import build_x86_64_owned_sysroot as static_builder
from scripts import build_x86_64_owned_dynamic_sysroot as dynamic_builder


def symbol_archive(definitions, *, undefined=()):
    """Physical inspection fixture; no compiler or native execution."""
    body = fixture_elf(definitions, executable=False, undefined=undefined)
    header = f"{'symbols.o/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}`\n".encode()
    return b'!<arch>\n' + header + body + (b'\n' if len(body) % 2 else b'')


def symbol_shared(path, definitions):
    """Link an inspectable ET_DYN fixture with actual dynamic symbols."""
    assembly = ".text\n" + "".join(f".globl {name}\n.type {name},@function\n{name}: ret\n" for name in sorted(definitions))
    subprocess.run(["clang", "-shared", "-nostdlib", "-x", "assembler", "-", "-o", str(path)],
                   input=assembly, text=True, check=True, capture_output=True)


BITMAP_SYMBOLS = {'malloc', 'calloc', 'realloc', 'free', 'aligned_alloc', 'posix_memalign',
                  'malloc_usable_size', '_RNvC15crabc_allocator7fixture'}


class PromotionClosureTests(unittest.TestCase):
    def setUp(self):
        data = copy.deepcopy(closure.ledger.load_toml(closure.ledger.LEDGER_PATH))
        prefix.ChainReceiptRoundTripTests.setUp(self)
        data['completion'] = {'qualification_profile': 'correctness', 'deferred_families': ['performance.release']}
        for family in data['family']:
            if family['id'] != 'performance.release':
                family['status'] = 'foundation-verified'
        capabilities = closure.ledger.capability_states(data)
        self.data = data
        self.capabilities = capabilities
        for target, name, value in ((closure, 'ROOT', self.root), (closure, 'qualification', runner),
                                    (closure, 'manifest', manifest), (closure, 'package', package),
                                    (closure.static, 'ROOT', self.root), (closure.dynamic, 'ROOT', self.root)):
            self.start(patch.object(target, name, value))
        self.start(patch.object(closure.ledger, 'load_toml', return_value=data))
        self.ledger_validation = self.start(
            patch.object(closure.ledger, 'validate_ledger', return_value={})
        )
        self.start(patch.object(closure.ledger, 'capability_states', return_value=capabilities))
        self.start(patch.object(closure.source_seal, 'product_source_digest', return_value=self.source['content_sha256']))
        self.start(patch.object(package.source_seal, 'product_source_digest', return_value=self.source['content_sha256']))
        self.start(patch.object(runner, 'tool_identity', return_value={'path': shutil.which('nm')}))
        marker = self.root / 'crabc-allocator/PROVENANCE.md'
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_bytes(b'fixture allocator provenance')
        self.allocator_hash = hashlib.sha256(marker.read_bytes()).hexdigest()
        graph = self.graph('static')
        tree = self.root / '.work/static-tree'
        package_tests.OwnedStaticSysrootPackageTests.populate_tree(self, tree)
        (tree / 'usr/lib/libc.a').write_bytes(symbol_archive(BITMAP_SYMBOLS))
        self.static_provenance = {'dependency_graph': graph, 'allocator_lifecycle_test_audit': False,
                                  'allocator_backend': {'implementation': 'Crabc Rust bitmap allocator',
                                                        'upstream_sha256': self.allocator_hash}}
        (tree / 'share/crabc/libc-static.provenance.json').write_text(json.dumps(self.static_provenance))
        document = json.loads((tree / 'share/crabc/manifest.json').read_text())
        document['allocator_backend'] = 'bitmap'
        document['installed']['files'] = {p.relative_to(tree).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                         for p in tree.rglob('*') if p.is_file() and p.name != 'manifest.json'}
        (tree / 'share/crabc/manifest.json').write_text(json.dumps(document))
        self.archive = self.root / '.work/static-report/archives/primary.tar.xz'
        self.archive.parent.mkdir(parents=True)
        package.create_archive(tree, self.archive)
        self.static_receipt = {'report': '.work/static-report', 'source_sha256': self.source['content_sha256']}
        self.dynamic_receipt = {'work': '.work/dynamic', 'source_sha256': self.source['content_sha256']}
        self.static_reader = self.start(patch.object(closure.static, 'load_publication', return_value=self.static_receipt))
        self.dynamic_reader = self.start(patch.object(closure.dynamic, 'load_publication', return_value=self.dynamic_receipt))
        self.provenance_paths = []
        for name in ('installed', 'second', 'extracted'):
            tree = self.root / '.work/dynamic' / name
            (tree / 'share/crabc').mkdir(parents=True)
            (tree / 'usr/lib').mkdir(parents=True)
            (tree / 'lib').mkdir()
            state = {'allocator_backend': 'bitmap', 'allocator_lifecycle_test_audit': False}
            provenance = {**state, 'dependency_graph': self.graph('dynamic'),
                          'native_allocator': {'path': 'crabc-allocator/PROVENANCE.md', 'sha256': self.allocator_hash},
                          'accepted_allocator': None, 'excluded_c_allocator': None}
            (tree / 'share/crabc/dynamic-product-state.json').write_text(json.dumps(state))
            path = tree / 'share/crabc/libc-shared.provenance.json'
            path.write_text(json.dumps(provenance))
            self.provenance_paths.append(path)
            symbol_shared(tree / 'usr/lib/libc.so', BITMAP_SYMBOLS)
            shutil.copyfile(tree / 'usr/lib/libc.so', tree / 'lib/ld-crabc-x86_64.so.1')

    def graph(self, kind):
        return {'target': static_builder.TARGET, 'features': [f'x86-owned-{kind}-runtime'],
                'edges': ['normal', 'build'], 'packages': ['crabc-allocator v0.1.0'],
                'native_allocator_selected': False, 'bitmap_allocator_selected': True}

    def start(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def complete(self, profile='correctness'):
        report = manifest.load_contract()
        return runner.run_chain(report, manifest.active_chain(profile)[-1], profile=profile)[0]

    def test_bitmap_physical_products_require_owned_graphs_provenance_and_symbols(self):
        for kind in ('static', 'dynamic'):
            with self.subTest(kind=kind):
                tree = self.root / '.work/static-tree' if kind == 'static' else self.root / '.work/dynamic/installed'
                provenance = self.static_provenance if kind == 'static' else json.loads(self.provenance_paths[0].read_text())
                closure.validate_bitmap_product(tree, kind, provenance, ar=shutil.which('ar'), nm=shutil.which('nm'))
                foreign = copy.deepcopy(provenance)
                foreign['dependency_graph']['packages'].append('libmimalloc-sys v0.1.49')
                with self.assertRaisesRegex(closure.PromotionClosureError, 'bitmap dependency ownership'):
                    closure.validate_bitmap_product(tree, kind, foreign, ar=shutil.which('ar'), nm=shutil.which('nm'))
                if kind == 'static':
                    (tree / 'usr/lib/libc.a').write_bytes(symbol_archive(BITMAP_SYMBOLS, undefined={'mi_foreign'}))
                    expected = 'native allocator ownership'
                else:
                    (tree / 'lib/ld-crabc-x86_64.so.1').write_bytes(b'different loader')
                    expected = 'dynamic interpreter differs'
                with self.assertRaisesRegex((dynamic_builder.common.BuildError, closure.PromotionClosureError), expected):
                    closure.validate_bitmap_product(tree, kind, provenance, ar=shutil.which('ar'), nm=shutil.which('nm'))

    def test_current_complete_profile_and_bitmap_ownership_remain_pending(self):
        result = closure.validate_promotion_closure(self.complete())
        self.assertFalse(result['functional_readiness'])
        self.assertTrue(result['bitmap_allocator_qualification_pending'])
        self.assertFalse(result['public_support'])
        self.ledger_validation.assert_called_once_with(self.data, require_receipts=True)
        self.assertEqual(self.static_reader.call_count, 2)
        self.assertEqual(self.dynamic_reader.call_count, 2)

    def test_missing_partial_stale_and_tampered_receipts_never_establish_readiness(self):
        with self.assertRaises(closure.PromotionClosureError):
            closure.validate_promotion_closure(None)
        partial = runner.run_chain(manifest.load_contract(), manifest.CHAIN[1])[0]
        with self.assertRaisesRegex(closure.PromotionClosureError, 'complete selected profile'):
            closure.validate_promotion_closure(partial)
        path = self.complete()
        old = self.source
        self.source = {'revision': 'c' * 40, 'content_sha256': 'd' * 64}
        with self.assertRaisesRegex(runner.QualificationRunError, 'source is stale'):
            closure.validate_promotion_closure(path)
        self.source = old
        document = json.loads(path.read_text())
        log = path.parent / document['cases'][0]['stdout']['path']
        log.chmod(0o644)
        log.write_bytes(b'forged PASS\n')
        with self.assertRaises(runner.QualificationRunError):
            closure.validate_promotion_closure(path)

    def test_native_default_c_dependency_and_missing_reviewed_product_are_rejected(self):
        path = self.complete()
        with patch.object(static_builder, 'DEFAULT_ALLOCATOR_BACKEND', 'native'):
            with self.assertRaisesRegex(closure.PromotionClosureError, 'mixed or unqualified allocator defaults'):
                closure.validate_promotion_closure(path)
        with patch.object(closure.static, 'load_publication', return_value=None):
            with self.assertRaisesRegex(closure.PromotionClosureError, 'publications are required'):
                closure.validate_promotion_closure(path)
        target = self.provenance_paths[-1]
        document = json.loads(target.read_text())
        document['dependency_graph']['packages'].append('crabc-mimalloc v0.1.0')
        document['dependency_graph']['native_allocator_selected'] = True
        target.write_text(json.dumps(document))
        with self.assertRaisesRegex(closure.PromotionClosureError, 'dependency ownership differs'):
            closure.validate_promotion_closure(path)

    def test_foreign_product_source_and_unowned_allocator_symbol_are_rejected(self):
        path = self.complete()
        self.dynamic_receipt['source_sha256'] = 'd' * 64
        with self.assertRaisesRegex(closure.PromotionClosureError, 'product source differs'):
            closure.validate_promotion_closure(path)
        self.dynamic_receipt['source_sha256'] = self.source['content_sha256']
        product = self.provenance_paths[-1].parents[2]
        symbol_shared(product / 'usr/lib/libc.so', BITMAP_SYMBOLS | {'_mi_foreign'})
        shutil.copyfile(product / 'usr/lib/libc.so', product / 'lib/ld-crabc-x86_64.so.1')
        with self.assertRaisesRegex(dynamic_builder.common.BuildError, 'bitmap shared libc contains'):
            closure.validate_promotion_closure(path)

    def test_unowned_static_c_allocator_import_is_rejected(self):
        path = self.complete()
        tree = self.root / '.work/static-tree'
        symbol = 'mi_foreign'
        archive = tree / 'usr/lib/libc.a'
        archive.write_bytes(symbol_archive(BITMAP_SYMBOLS | {'dormant_c_member'}, undefined={symbol}))
        imports = subprocess.check_output(['nm', '--undefined-only', str(archive)]).decode()
        self.assertIn(symbol, imports)
        manifest_path = tree / 'share/crabc/manifest.json'
        document = json.loads(manifest_path.read_text())
        document['installed']['files']['usr/lib/libc.a'] = hashlib.sha256(archive.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(document))
        self.archive.unlink()
        package.create_archive(tree, self.archive)
        with self.assertRaisesRegex(dynamic_builder.common.BuildError, 'native allocator ownership'):
            closure.validate_promotion_closure(path)

    def test_functional_family_failure_is_not_hidden_by_complete_receipt(self):
        next(row for row in self.data['family'] if row['id'] == 'libc.resolver')['status'] = 'planned'
        with self.assertRaisesRegex(closure.PromotionClosureError, 'prerequisite families'):
            closure.validate_promotion_closure(self.complete())

    def test_selected_capability_and_product_change_during_read_are_rejected(self):
        path = self.complete()
        self.capabilities[0]['contract_state'] = 'selected-partial'
        with self.assertRaisesRegex(closure.PromotionClosureError, 'capability implementation'):
            closure.validate_promotion_closure(path)
        self.capabilities[0]['contract_state'] = 'implemented-foundation'
        with patch.object(closure.dynamic, 'load_publication', side_effect=[self.dynamic_receipt, None]):
            with self.assertRaisesRegex(closure.PromotionClosureError, 'changed during promotion'):
                closure.validate_promotion_closure(path)

    def test_full_profile_requires_terminal_performance_case(self):
        document = json.loads(self.contract.read_text())
        document['qualification_profile'] = 'full'
        self.contract.write_text(json.dumps(document))
        self.data['completion'] = {'qualification_profile': 'full', 'deferred_families': []}
        next(row for row in self.data['family'] if row['id'] == 'performance.release')['status'] = 'foundation-verified'
        partial = runner.run_chain(manifest.load_contract(), 'capability.accounting', profile='full')[0]
        with self.assertRaisesRegex(closure.PromotionClosureError, 'complete selected profile'):
            closure.validate_promotion_closure(partial)
        self.assertFalse(closure.validate_promotion_closure(self.complete('full'))['functional_readiness'])
