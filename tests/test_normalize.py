"""Нормализация ввода: невидимые символы и полноширинные формы не обходят детекторы."""

from __future__ import annotations

import unittest

from redactrail import scan
from redactrail.policy import load_policy
from redactrail.pseudonym import Pseudonymizer
from tests import support

PHONE = "+7 999 123-45-67"
EMAIL = "ivanov@example.com"
ZW = "\u200b"


class NormalizationTests(unittest.TestCase):
    def setUp(self) -> None:
        scan._CACHE.clear()

    def test_zero_width_inside_phone(self) -> None:
        policy = load_policy(support.source_policy())
        text = "звоните " + PHONE.replace("999", "9" + ZW + "99") + " сейчас"
        phones = [finding for finding in scan.detect(text, policy) if finding.klass == "phone"]
        self.assertTrue(phones)
        self.assertIn(ZW, text[phones[0].start : phones[0].end])

    def test_bidi_override_inside_email(self) -> None:
        policy = load_policy(support.source_policy())
        text = "пишите " + EMAIL.replace("@", "\u202e@") + "."
        emails = [finding for finding in scan.detect(text, policy) if finding.klass == "email"]
        self.assertTrue(emails)

    def test_fullwidth_digits_phone(self) -> None:
        policy = load_policy(support.source_policy())
        fullwidth = "＋７ ９９９ １２３ ４５ ６７"
        text = "тел " + fullwidth
        phones = [finding for finding in scan.detect(text, policy) if finding.klass == "phone"]
        self.assertTrue(phones)
        self.assertIn("７", text[phones[0].start : phones[0].end])

    def test_zwj_between_digits_does_not_break_phone(self) -> None:
        policy = load_policy(support.source_policy())
        text = "звоните 8\u200d999\u200d123\u200d45\u200d67"
        phones = [finding for finding in scan.detect(text, policy) if finding.klass == "phone"]
        self.assertTrue(phones, "ZWJ не должен рвать цепочку цифр")

    def test_bidi_isolates_do_not_break_phone(self) -> None:
        policy = load_policy(support.source_policy())
        text = "звоните 8\u2066 999 123 45 67\u2069"
        phones = [finding for finding in scan.detect(text, policy) if finding.klass == "phone"]
        self.assertTrue(phones, "bidi-isolates не должны обходить детектор")

    def test_variation_selectors_do_not_break_phone(self) -> None:
        policy = load_policy(support.source_policy())
        text = "звоните 8\ufe009991234567"
        phones = [finding for finding in scan.detect(text, policy) if finding.klass == "phone"]
        self.assertTrue(phones, "variation selectors не должны обходить детектор")

    def test_superscript_digits_are_normalized(self) -> None:
        policy = load_policy(support.source_policy())
        text = "звоните 8\u2079\u2079\u2079\u00b9234567"
        phones = [finding for finding in scan.detect(text, policy) if finding.klass == "phone"]
        self.assertTrue(phones, "надстрочные цифры не должны обходить детектор")

    def test_ideographic_space_is_normalized(self) -> None:
        policy = load_policy(support.source_policy())
        text = "звоните 8\u3000999\u3000123\u300045\u300067"
        phones = [finding for finding in scan.detect(text, policy) if finding.klass == "phone"]
        self.assertTrue(phones, "U+3000 не должен обходить детектор")

    def test_plain_text_is_not_copied(self) -> None:
        normalized, mapping = scan.normalize_with_map("обычный текст без трюков")
        self.assertIsNone(mapping)
        self.assertEqual(normalized, "обычный текст без трюков")

    def test_zw_chars_removed_from_mask_result(self) -> None:
        policy = load_policy(support.source_policy())
        with support.scratch_dir() as tmp:
            pseudonymizer = Pseudonymizer.from_key_file(tmp / "secret.key")
            text = "звоните " + PHONE.replace("999", "9" + ZW + "99")
            masked, table = scan.mask_text(text, policy, pseudonymizer)
            self.assertNotIn(ZW, masked)
            self.assertTrue(table)


if __name__ == "__main__":
    unittest.main()
