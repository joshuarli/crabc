"""Installed translation parsing reuses only authenticated current bytes."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import installed_compiler_translation as translation


class InstalledCompilerTranslationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.product = Path(self.temporary.name)
        translation._parse_source.cache_clear()
        self.addCleanup(translation._parse_source.cache_clear)

    def test_dynamic_helper_is_reread_and_reparsed_when_bytes_change(self):
        helper = self.product / translation.HELPER
        helper.parent.mkdir(parents=True)
        helper.write_bytes(b"HOSTED_TRANSLATION_FLAGS = ('-fone',)\n")
        with patch.object(translation.ast, 'parse', wraps=translation.ast.parse) as parse:
            self.assertEqual(translation.hosted_translation_flags(self.product), ('-fone',))
            self.assertEqual(translation.hosted_translation_flags(self.product), ('-fone',))
            self.assertEqual(parse.call_count, 1)
            helper.write_bytes(b"HOSTED_TRANSLATION_FLAGS = ('-ftwo',)\n")
            self.assertEqual(translation.hosted_translation_flags(self.product), ('-ftwo',))
            self.assertEqual(parse.call_count, 2)
            helper.write_bytes(b"HOSTED_TRANSLATION_FLAGS = []\n")
            with self.assertRaises(translation.TranslationFlagsError):
                translation.hosted_translation_flags(self.product)
            helper.unlink()
            helper.symlink_to('/dev/null')
            with self.assertRaises(translation.TranslationFlagsError):
                translation.hosted_translation_flags(self.product)

    def test_static_manifest_and_driver_are_authenticated_on_every_read(self):
        driver = self.product / translation.STATIC_DRIVER
        driver.parent.mkdir(parents=True)
        source = b"HOSTED_TRANSLATION_FLAGS = ('-fstatic',)\n"
        driver.write_bytes(source)
        driver.chmod(0o755)
        manifest = self.product / translation.MANIFEST
        manifest.parent.mkdir(parents=True)
        record = {'schema': 1, 'format': 'crabc-x86-64-owned-static-sysroot-v1',
                  'target': 'x86_64-unknown-linux-musl',
                  'sealed_static_driver': {'format': 'crabc-x86-64-sealed-static-driver-v1',
                                           'path': translation.STATIC_DRIVER.as_posix()},
                  'installed': {'files': {translation.STATIC_DRIVER.as_posix(): hashlib.sha256(source).hexdigest()}}}
        manifest.write_text(json.dumps(record))
        self.assertEqual(translation.hosted_translation_flags(self.product), ('-fstatic',))
        record['installed']['files'][translation.STATIC_DRIVER.as_posix()] = '0' * 64
        manifest.write_text(json.dumps(record))
        with self.assertRaises(translation.TranslationFlagsError):
            translation.hosted_translation_flags(self.product)
        manifest.write_text(json.dumps({**record, 'installed': {'files': {
            translation.STATIC_DRIVER.as_posix(): hashlib.sha256(source).hexdigest()}}}))
        driver.chmod(0o644)
        with self.assertRaises(translation.TranslationFlagsError):
            translation.hosted_translation_flags(self.product)


if __name__ == '__main__':
    unittest.main()
