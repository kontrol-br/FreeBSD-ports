"""Catalog regressions: retain legacy encodings, cover all shipped languages."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

FILES = Path(__file__).resolve().parents[1] / "files"
spec = importlib.util.spec_from_file_location("kontrol_messages", FILES / "kontrol_messages.py")
messages = importlib.util.module_from_spec(spec)
spec.loader.exec_module(messages)


class MessageCatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.translations = FILES / "kontrol_messages.json"
        self.catalog = json.loads(self.translations.read_text(encoding="utf-8"))
        self.original = b'# legacy encoding byte: \xff\n"1","Access denied"\n'
        for language in self.catalog:
            directory = self.root / language
            directory.mkdir()
            (directory / "messages").write_bytes(self.original)

    def extend(self):
        with contextlib.redirect_stdout(io.StringIO()):
            messages.extend_catalogs(self.root, self.translations)

    def test_all_languages_preserve_bytes_and_repeat_safely(self):
        self.extend()
        first = {}
        for language, texts in self.catalog.items():
            data = (self.root / language / "messages").read_bytes()
            self.assertTrue(data.startswith(self.original))
            for message_id, text in zip(messages.IDS, texts):
                self.assertEqual(data.count(('"{}","{}"'.format(message_id, text)).encode("utf-8")), 1)
            first[language] = data
        self.extend()
        self.assertEqual(first, {key: (self.root / key / "messages").read_bytes() for key in self.catalog})

    def test_native_id_conflict_aborts_without_partial_updates(self):
        path = self.root / "ukenglish" / "messages"
        path.write_bytes(self.original + b'"9100","Native message"\n')
        before = {key: (self.root / key / "messages").read_bytes() for key in self.catalog}
        with self.assertRaisesRegex(ValueError, "ID conflict"):
            self.extend()
        self.assertEqual(before, {key: (self.root / key / "messages").read_bytes() for key in self.catalog})

    def test_unknown_language_requires_an_explicit_translation(self):
        directory = self.root / "new-language"
        directory.mkdir()
        (directory / "messages").write_bytes(self.original)
        with self.assertRaisesRegex(ValueError, "every native language"):
            self.extend()


if __name__ == "__main__":
    unittest.main()
