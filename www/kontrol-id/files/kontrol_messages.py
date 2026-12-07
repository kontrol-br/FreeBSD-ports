#!/usr/bin/env python3
"""Add product messages to native catalogs without transcoding legacy bytes."""
import json
from pathlib import Path
import re
import sys

IDS = (9100, 9101, 9102, 9103)
BEGIN = b"# BEGIN Kontrol-ID identity messages\n"
END = b"# END Kontrol-ID identity messages\n"


def extend_catalogs(language_root, translations_file):
    translations = json.loads(Path(translations_file).read_text(encoding="utf-8"))
    catalogs = sorted(Path(language_root).glob("*/messages"))
    if not catalogs:
        raise ValueError("No native language catalogs found")
    if {path.parent.name for path in catalogs} != set(translations):
        raise ValueError("Kontrol-ID translations must cover every native language")
    # Validate everything before modifying a source catalog.
    updates = []
    for path in catalogs:
        texts = translations[path.parent.name]
        if len(texts) != len(IDS) or any(
            not isinstance(text, str) or not text or any(c in text for c in '\r\n"')
            for text in texts
        ):
            raise ValueError("Invalid identity translations: " + path.parent.name)
        original = path.read_bytes()
        if BEGIN in original:
            prefix, remainder = original.split(BEGIN, 1)
            if END not in remainder:
                raise ValueError("Incomplete product message block: " + str(path))
            _, suffix = remainder.split(END, 1)
            original = prefix + suffix
        for message_id in IDS:
            if re.search(rb'^\s*"' + str(message_id).encode() + rb'"\s*,', original, re.M):
                raise ValueError("Native message ID conflict: " + str(message_id))
        block = ''.join('"{}","{}"\n'.format(key, text) for key, text in zip(IDS, texts))
        updates.append((path, original.rstrip(b"\n") + b"\n" + BEGIN + block.encode("utf-8") + END))
    for path, contents in updates:
        path.write_bytes(contents)
    print("Extended {} native language catalogs".format(len(updates)))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: kontrol_messages.py language-root translations.json")
    extend_catalogs(sys.argv[1], sys.argv[2])
