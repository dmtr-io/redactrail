"""Псевдонимы: стабильность, необратимость, нормализация, ключ на диске."""

from __future__ import annotations

import unittest
from unittest import mock

from redactrail import pseudonym
from tests import support


class TokenTests(unittest.TestCase):
    def setUp(self) -> None:
        context = support.scratch_dir()
        self.tmp = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.key_path = self.tmp / "state" / "secret.key"
        self.pseudonymizer = pseudonym.Pseudonymizer.from_key_file(self.key_path)

    def test_stable_within_process(self) -> None:
        first = self.pseudonymizer.token("person", "Иванов Иван Иванович")
        second = self.pseudonymizer.token("person", "Иванов Иван Иванович")
        self.assertEqual(first, second)

    def test_stable_across_instances_with_same_key(self) -> None:
        other = pseudonym.Pseudonymizer.from_key_file(self.key_path)
        self.assertEqual(
            self.pseudonymizer.token("person", "Иванов Иван Иванович"),
            other.token("person", "Иванов Иван Иванович"),
        )

    def test_different_key_gives_different_token(self) -> None:
        other_path = self.tmp / "other.key"
        other = pseudonym.Pseudonymizer.from_key_file(other_path)
        self.assertNotEqual(
            self.pseudonymizer.token("person", "Иванов"),
            other.token("person", "Иванов"),
        )

    def test_classes_do_not_collide(self) -> None:
        self.assertNotEqual(
            self.pseudonymizer.token("person", "Иванов"),
            self.pseudonymizer.token("org", "Иванов"),
        )

    def test_token_format(self) -> None:
        import re

        token = self.pseudonymizer.token("person", "Иванов Иван")
        self.assertRegex(token, r"^\[\[PERSON_[0-9A-F]{10}\]\]$")
        self.assertIsNone(re.search("Иванов", token))

    def test_normalization_of_names(self) -> None:
        first = self.pseudonymizer.token("person", "Иванов  Иван")
        second = self.pseudonymizer.token("person", "иванов иван")
        self.assertEqual(first, second)

    def test_normalization_of_phones(self) -> None:
        for value in ("+7 999 123-45-67", "8 (999) 123 45 67", "89991234567"):
            with self.subTest(value=value):
                self.assertEqual(
                    self.pseudonymizer.token("phone", "+7 999 123-45-67"),
                    self.pseudonymizer.token("phone", value),
                )

    def test_empty_value_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.pseudonymizer.token("person", "   ")

    def test_unknown_class_rejected(self) -> None:
        with self.assertRaises(KeyError):
            self.pseudonymizer.token("secret_weapon", "x")

    def test_table_maps_token_back_to_value(self) -> None:
        table = self.pseudonymizer.table([("person", "Иванов Иван"), ("phone", "+7 999 123-45-67")])
        self.assertEqual(len(table), 2)
        self.assertIn("Иванов Иван", table.values())


class ExpandTests(unittest.TestCase):
    def test_expand_known_and_keep_unknown(self) -> None:
        table = {"[[PERSON_AAAAAAAAAA]]": "Иванов Иван"}
        text = '{"path": "[[PERSON_AAAAAAAAAA]]/file.txt", "note": "[[ORG_BBBBBBBBBB]]"}'
        expanded = pseudonym.expand_tokens(text, table)
        self.assertIn("Иванов Иван", expanded)
        self.assertIn("[[ORG_BBBBBBBBBB]]", expanded)


class KeyFileTests(unittest.TestCase):
    def test_creates_key_of_32_bytes(self) -> None:
        with support.scratch_dir() as tmp:
            path = tmp / "state" / "secret.key"
            key = pseudonym.load_or_create_key(path)
            self.assertEqual(len(key), 32)
            self.assertEqual(path.read_bytes(), key)
            self.assertEqual(pseudonym.load_or_create_key(path), key)

    def test_truncated_key_rejected(self) -> None:
        with support.scratch_dir() as tmp:
            path = tmp / "secret.key"
            path.write_bytes(b"short")
            with self.assertRaises(ValueError):
                pseudonym.load_or_create_key(path)

    def test_trailing_newline_accepted(self) -> None:
        with support.scratch_dir() as tmp:
            path = tmp / "secret.key"
            key = b"k" * 32
            path.write_bytes(key + b"\r\n")
            self.assertEqual(pseudonym.load_or_create_key(path), key)

    def test_long_key_rejected_instead_of_truncated(self) -> None:
        with support.scratch_dir() as tmp:
            path = tmp / "secret.key"
            path.write_bytes(b"k" * 33)
            with self.assertRaises(ValueError) as ctx:
                pseudonym.load_or_create_key(path)
            self.assertIn("длиннее", str(ctx.exception))

    def test_concurrent_creation_keeps_one_key(self) -> None:
        import concurrent.futures

        with support.scratch_dir() as tmp:
            for attempt in range(10):
                path = tmp / f"state-{attempt}" / "secret.key"
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    keys = list(pool.map(lambda _: pseudonym.load_or_create_key(path), range(2)))
                self.assertEqual(keys[0], keys[1])
                self.assertEqual(path.read_bytes(), keys[0])

    def test_key_ending_with_newline_is_not_truncated(self) -> None:
        with support.scratch_dir() as tmp:
            path = tmp / "newline" / "secret.key"
            fixed = b"k" * 31 + b"\n"
            with mock.patch.object(pseudonym.secrets, "token_bytes", lambda _size: fixed):
                key = pseudonym.load_or_create_key(path)
            self.assertEqual(key, fixed)
            self.assertEqual(path.read_bytes(), fixed)
            self.assertEqual(pseudonym._read_key(path), fixed)

    def test_short_write_still_creates_full_key(self) -> None:
        with support.scratch_dir() as tmp:
            path = tmp / "short" / "secret.key"
            real_write = pseudonym.os.write

            def short_write(descriptor: int, data: object) -> int:
                return real_write(descriptor, bytes(data)[:7])

            with mock.patch.object(pseudonym.os, "write", short_write):
                key = pseudonym.load_or_create_key(path)
            self.assertEqual(len(key), pseudonym.KEY_BYTES)
            self.assertEqual(path.read_bytes(), key)

    def test_short_key_rejected_by_constructor(self) -> None:
        with self.assertRaises(ValueError):
            pseudonym.Pseudonymizer(b"1234567890")


    def test_user_tokens_preserve_case(self) -> None:
        # String и string — разные идентификаторы в коде: токены и разворот
        # сохраняют регистр точно.
        pseudonymizer = pseudonym.Pseudonymizer(b"k" * 32)
        upper = pseudonymizer.token("user", "Store")
        lower = pseudonymizer.token("user", "store")
        self.assertNotEqual(upper, lower)
        self.assertEqual(pseudonymizer.table([("user", "Store")]), {upper: "Store"})
        self.assertEqual(pseudonymizer.table([("user", "store")]), {lower: "store"})


if __name__ == "__main__":
    unittest.main()
