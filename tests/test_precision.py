"""P1: точность после разбора — контекст логина, суффиксы NER, числа.

Все данные синтетические. Значения реквизитов строятся в тесте, чтобы
не хранить в репозитории ничего похожего на реальный номер.
"""

from __future__ import annotations

import unittest

from tests import support
from redactrail import checksums, entities, ner, scan
from redactrail.policy import load_policy


def _classes(text: str, code: bool = False) -> list[tuple[str, str]]:
    return [(f.klass, f.value) for f in entities.find_entities(text, code=code)]


def _first_person(text: str) -> list[str]:
    return [f.value for f in ner.find_ner(text) if f.klass == "person"]


class CredentialContextTests(unittest.TestCase):
    """Окно из пяти слов и присваивание, а не поиск ключа по всей строке."""

    def test_assignment_stays_a_login(self) -> None:
        self.assertEqual(
            _classes('user = "alice.ivanov"', code=True), [("user", "alice.ivanov")]
        )
        self.assertEqual(
            _classes('{"user": "alice.ivanov"}', code=True), [("user", "alice.ivanov")]
        )

    def test_key_after_value_does_not_count(self) -> None:
        # `obj.user == "user"`: слово-ключ стоит после значения и не является
        # контекстом — раньше из-за него маскировался `obj.user`.
        self.assertEqual(_classes('if obj.user == "user":', code=True), [])

    def test_whole_word_and_key_only(self) -> None:
        for text in ('var x = "alice.ivanov"', 'self._token("alice.ivanov")'):
            with self.subTest(text=text):
                self.assertEqual(_classes(text, code=True), [])

    def test_comment_and_path_still_work(self) -> None:
        self.assertEqual(
            _classes("// login: alice.ivanov", code=True), [("user", "alice.ivanov")]
        )
        self.assertEqual(
            _classes(r"файл C:\Users\alice.ivanov\a.txt", code=True),
            [("user", "alice.ivanov")],
        )


class PersonSuffixTests(unittest.TestCase):
    """Суффиксная эвристика не маскирует нарицательные слова."""

    def test_common_words_are_not_persons(self) -> None:
        for word in (
            "Ширина",
            "Истина",
            "Только",
            "Сколько",
            "Причина",
            "Слева",
            "Скриптов",
            "Агентов",
        ):
            with self.subTest(word=word):
                self.assertEqual(_first_person(word), [])

    def test_unknown_surname_by_ending_is_still_person(self) -> None:
        self.assertEqual(_first_person("Ковальчуку сообщили"), ["Ковальчуку"])

    def test_known_surname_and_full_name_are_persons(self) -> None:
        self.assertEqual(_first_person("Иванов"), ["Иванов"])
        self.assertEqual(_first_person("Петров И.И."), ["Петров И.И."])

    def test_hyphenated_word_uses_stop_list(self) -> None:
        self.assertEqual(_first_person("Shell-скриптов"), [])


class NumberContextTests(unittest.TestCase):
    """Дата-время и хвосты имён файлов — не реквизиты; формат с меткой — реквизит."""

    @staticmethod
    def _valid_inn10() -> str:
        prefix = "770708389"
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        control = sum(int(ch) * w for ch, w in zip(prefix, weights)) % 11 % 10
        return prefix + str(control)

    @staticmethod
    def _valid_ogrn13() -> str:
        prefix = "102770013219"
        return prefix + str(int(prefix) % 11 % 10)

    def test_datetime_is_not_inn(self) -> None:
        for text in (
            "2026-11-28 11:28:27",
            "запись 2026-12-06 23:49:27",
            "лог 2026-11-28 11:28:27",
        ):
            with self.subTest(text=text):
                classes = {klass for klass, _ in _classes(text)}
                self.assertNotIn("inn", classes)
                self.assertNotIn("ogrn", classes)

    def test_log_file_number_is_not_ogrn(self) -> None:
        ogrn = self._valid_ogrn13()
        self.assertTrue(checksums.ogrn_ok(ogrn))
        self.assertEqual(_classes(rf"лог C:\tmp\{ogrn}.log"), [])
        self.assertEqual(_classes(f"лог {ogrn}.log"), [])

    def test_labelled_formatted_number_is_a_requisite(self) -> None:
        inn = self._valid_inn10()
        formatted = f"{inn[:3]} {inn[3:6]} {inn[6:9]} {inn[9]}"
        values = [value for klass, value in _classes(f"ИНН {formatted}") if klass == "inn"]
        self.assertEqual(values, [formatted])

    def test_unlabelled_formatted_number_is_ignored(self) -> None:
        inn = self._valid_inn10()
        formatted = f"{inn[:3]} {inn[3:6]} {inn[6:9]} {inn[9]}"
        self.assertNotIn("inn", {klass for klass, _ in _classes(formatted)})

    def test_bare_ogrn_still_detected(self) -> None:
        ogrn = self._valid_ogrn13()
        self.assertEqual(
            [value for klass, value in _classes(ogrn) if klass == "ogrn"], [ogrn]
        )


class ScanIntegrationTests(unittest.TestCase):
    """Проверка через `scan.detect`: найденные классы не содержат лишних."""

    def setUp(self) -> None:
        self.policy = load_policy(support.source_policy())

    def test_datetime_has_no_requisites(self) -> None:
        classes = {f.klass for f in scan.detect("2026-11-28 11:28:27", self.policy)}
        self.assertFalse(classes & {"inn", "snils", "ogrn", "card"})


if __name__ == "__main__":
    unittest.main()
