"""Атомарная запись: временный файл рядом + os.replace."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest import mock

from redactrail import atomic
from tests import support


class AtomicWriteTests(unittest.TestCase):
    def test_writes_text_and_leaves_no_temp(self) -> None:
        with support.scratch_dir() as tmp:
            target = tmp / "sub" / "file.txt"
            atomic.atomic_write_text(target, "привет")
            self.assertEqual(target.read_text(encoding="utf-8"), "привет")
            self.assertEqual(list(target.parent.glob(".*.tmp-*")), [])

    def test_replaces_existing_file(self) -> None:
        with support.scratch_dir() as tmp:
            target = tmp / "file.txt"
            target.write_text("старое", encoding="utf-8")
            atomic.atomic_write_text(target, "новое")
            self.assertEqual(target.read_text(encoding="utf-8"), "новое")

    def test_json_has_newline_and_indent(self) -> None:
        with support.scratch_dir() as tmp:
            target = tmp / "data.json"
            atomic.atomic_write_json(target, {"a": 1})
            text = target.read_text(encoding="utf-8")
            self.assertTrue(text.endswith("\n"))
            self.assertEqual(json.loads(text), {"a": 1})
            self.assertIn("\n  \"a\"", text)

    def test_failed_replace_keeps_old_file_and_cleans_temp(self) -> None:
        with support.scratch_dir() as tmp:
            target = tmp / "policy.json"
            target.write_text("старое", encoding="utf-8")
            with mock.patch.object(atomic.os, "replace", side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    atomic.atomic_write_text(target, "новое")
            self.assertEqual(target.read_text(encoding="utf-8"), "старое")
            self.assertEqual(list(tmp.glob(".*.tmp-*")), [])


if __name__ == "__main__":
    unittest.main()
