"""Починка отравленной истории: восстановление и пометка псевдонимов."""

from __future__ import annotations

import json
import unittest

from redactrail import repair
from redactrail.pseudonym import Pseudonymizer
from redactrail.sanitizer import UNRESOLVED_MARKER

KEY = b"k" * 32


class RecoverValueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pseudonymizer = Pseudonymizer(KEY)
        self.value = "alice.ivanov"
        self.token = self.pseudonymizer.token("user", self.value)
        self.table = {self.token: self.value}

    def test_exact_token(self) -> None:
        self.assertEqual(repair.recover_value(self.token, self.table), self.value)

    def test_truncated_token_is_recovered(self) -> None:
        truncated = self.token[:-3] + "]]"
        self.assertNotEqual(truncated, self.token)
        self.assertEqual(repair.recover_value(truncated, self.table), self.value)

    def test_unknown_token_returns_none(self) -> None:
        self.assertIsNone(repair.recover_value("[[U_0000000000]]", self.table))


class RepairTextTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pseudonymizer = Pseudonymizer(KEY)
        self.value = "alice.ivanov"
        self.token = self.pseudonymizer.token("user", self.value)
        self.table = {self.token: self.value}

    def test_known_token_is_restored(self) -> None:
        text, recovered, marked, unknown = repair.repair_text(
            "логин " + self.token + " и всё", self.table
        )
        self.assertEqual(text, "логин " + self.value + " и всё")
        self.assertEqual((recovered, marked), (1, 0))
        self.assertFalse(unknown)

    def test_unknown_token_is_marked(self) -> None:
        text, recovered, marked, unknown = repair.repair_text(
            "видел [[P_DEADBEEF00]]", self.table
        )
        self.assertEqual(text, "видел " + UNRESOLVED_MARKER)
        self.assertEqual((recovered, marked), (0, 1))
        self.assertEqual(unknown["[[P_DEADBEEF00]]"], 1)


class RepairLinesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pseudonymizer = Pseudonymizer(KEY)
        self.value = "alice.ivanov"
        self.token = self.pseudonymizer.token("user", self.value)
        self.table = {self.token: self.value}

    @staticmethod
    def _line(kind: str, data: dict) -> str:
        return json.dumps({"type": kind, "data": data}, ensure_ascii=False)

    def test_assistant_text_is_repaired(self) -> None:
        line = self._line(
            "assistant/message",
            {"message": {"content": [{"type": "text", "text": "логин " + self.token}]}},
        )
        result, report = repair.repair_lines([line], self.table)
        event = json.loads(result[0])
        self.assertEqual(event["data"]["message"]["content"][0]["text"], "логин " + self.value)
        self.assertEqual(report.events, 1)

    def test_user_message_is_untouched(self) -> None:
        line = self._line(
            "user/message",
            {"content": [{"type": "text", "text": "мой логин " + self.token}]},
        )
        result, report = repair.repair_lines([line], self.table)
        self.assertEqual(result[0], line)
        self.assertEqual(report.events, 0)

    def test_tool_call_arguments_are_repaired(self) -> None:
        line = self._line(
            "tool/call",
            {"name": "write", "arguments": "{\"content\": \"" + self.token + "\"}"},
        )
        result, report = repair.repair_lines([line], self.table)
        event = json.loads(result[0])
        self.assertIn(self.value, event["data"]["arguments"])
        self.assertEqual(report.events, 1)

    def test_tool_result_is_repaired(self) -> None:
        # Результат инструмента уходит в контекст, поэтому токены убираем и там.
        line = self._line(
            "tool/result",
            {"message": {"content": [{"type": "text", "text": "найдено: " + self.token}]}},
        )
        result, report = repair.repair_lines([line], self.table)
        event = json.loads(result[0])
        self.assertIn(
            self.value, event["data"]["message"]["content"][0]["text"]
        )
        self.assertEqual(report.events, 1)

    def test_structure_is_preserved(self) -> None:
        line = self._line(
            "assistant/message",
            {
                "message": {
                    "content": [
                        {"type": "thinking", "text": "думаю " + self.token},
                        {"type": "text", "text": "готово"},
                    ]
                }
            },
        )
        result, _ = repair.repair_lines([line], self.table)
        event = json.loads(result[0])
        blocks = event["data"]["message"]["content"]
        self.assertEqual(blocks[0]["text"], "думаю " + self.value)
        self.assertEqual(blocks[1]["text"], "готово")


if __name__ == "__main__":
    unittest.main()
