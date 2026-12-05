"""Регрессия код-контекста: логины и идентификаторы в корпусе."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from redactrail import entities

CORPUS = Path(__file__).parent / "corpus" / "code_context.jsonl"


class CodeContextCorpusTests(unittest.TestCase):
    def test_user_counts_match_corpus(self) -> None:
        cases = [
            json.loads(line)
            for line in CORPUS.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreater(len(cases), 5)
        for case in cases:
            with self.subTest(text=case["text"][:40]):
                found = [
                    finding
                    for finding in entities.find_entities(
                        case["text"], code=bool(case["code"])
                    )
                    if finding.klass == "user"
                ]
                self.assertEqual(len(found), int(case["user"]))


if __name__ == "__main__":
    unittest.main()
