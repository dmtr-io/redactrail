"""Регрессии по итогам разбора: секреты, tool_use, stop-list, маркеры, audit."""

from __future__ import annotations

import json
import unittest
from datetime import date

from redactrail import scan
from redactrail.audit import AuditJournal
from redactrail.policy import load_policy
from redactrail.pseudonym import Pseudonymizer
from redactrail.sanitizer import (
    BlockedRequest,
    Sanitizer,
    unresolved_tool_use_details,
)
from tests import support

HEX = "a" * 64


def _tool_use_payload(command: str) -> dict:
    return {
        "model": "test",
        "messages": [
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "pwsh",
                        "input": {"command": command},
                    }
                ],
            }
        ],
    }


class SecretAssignmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy(support.source_policy())

    def test_prefixed_and_suffixed_keys_are_detected(self) -> None:
        samples = (
            f"mcpAuthToken={HEX}",
            f"myApiToken={HEX}",
            f"XxxSecret={HEX}",
            f"dbPassword={HEX}",
            f"token='{HEX}'",
        )
        for text in samples:
            with self.subTest(text=text[:16]):
                findings = [
                    finding
                    for finding in scan.detect(text, self.policy)
                    if finding.klass == "secret_assign"
                ]
                self.assertTrue(findings, text)
                self.assertEqual(text[findings[0].start : findings[0].end], HEX)

    def test_ordinary_code_is_not_secret(self) -> None:
        for text in ("token = get_token()", "api_key = os.environ['KEY']"):
            with self.subTest(text=text):
                findings = scan.detect(text, self.policy)
                self.assertNotIn(
                    "secret_assign", {finding.klass for finding in findings}
                )

    def test_value_is_masked_key_stays(self) -> None:
        context = support.scratch_dir()
        tmp = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        pseudonymizer = Pseudonymizer.from_key_file(tmp / "secret.key")
        text = f"mcpAuthToken={HEX}"
        masked, table = scan.mask_text(text, self.policy, pseudonymizer)
        self.assertTrue(masked.startswith("mcpAuthToken=[[SA_"))
        self.assertNotIn(HEX, masked)
        self.assertEqual(table, {})


class ToolUseBlockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy(support.source_policy())
        context = support.scratch_dir()
        tmp = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.pseudonymizer = Pseudonymizer.from_key_file(tmp / "secret.key")

    def test_secret_in_tool_use_history_is_blocked(self) -> None:
        sanitizer = Sanitizer(self.policy, self.pseudonymizer)
        with self.assertRaises(BlockedRequest) as caught:
            sanitizer.sanitize(_tool_use_payload(f"token='{HEX}'"))
        self.assertEqual(caught.exception.klass, "secret_assign")
        self.assertIn("новый чат", str(caught.exception))

    def test_secret_in_tool_result_is_masked_not_blocked(self) -> None:
        payload = {
            "model": "test",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_1",
                            "content": f"mcpAuthToken={HEX}",
                        }
                    ],
                }
            ],
        }
        result = Sanitizer(self.policy, self.pseudonymizer).sanitize(payload)
        content = result.payload["messages"][0]["content"][0]["content"]
        self.assertIn("mcpAuthToken=[[SA_", content)
        self.assertNotIn(HEX, content)

    def test_details_include_path_and_token(self) -> None:
        body = {
            "type": "tool_use",
            "input": {
                "command": "x [[SA_DEADBEEF00]]",
                "nested": {"content": "[[U_DEADBEEF00]]"},
            },
        }
        details = unresolved_tool_use_details(body)
        self.assertIn(("input.command", "[[SA_DEADBEEF00]]"), details)
        self.assertIn(("input.nested.content", "[[U_DEADBEEF00]]"), details)

    def test_test_file_details_are_ignored(self) -> None:
        body = {
            "type": "tool_use",
            "input": {
                "path": "tests/example_test.go",
                "content": "x [[P_DEADBEEF00]]",
            },
        }
        self.assertEqual(unresolved_tool_use_details(body), [])


    def test_apply_patch_test_file_details_are_ignored(self) -> None:
        token = "[[" + "SA_" + "ABCDEF1234" + "]]"
        patch = (
            "*** Begin Patch\n"
            "*** Update File: tests/test_example.py\n"
            "@@\n"
            "+value = \"" + token + "\"\n"
            "*** End Patch"
        )
        body = {"type": "tool_use", "input": {"input": patch}}
        self.assertEqual(unresolved_tool_use_details(body), [])

    def test_apply_patch_non_test_file_token_is_reported(self) -> None:
        token = "[[" + "SA_" + "ABCDEF1234" + "]]"
        patch = (
            "*** Begin Patch\n"
            "*** Update File: src/example.py\n"
            "@@\n"
            "+value = \"" + token + "\"\n"
            "*** End Patch"
        )
        body = {"type": "tool_use", "input": {"input": patch}}
        self.assertEqual(
            unresolved_tool_use_details(body), [("input.input", token)]
        )


class LoginStopListTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy(support.source_policy())

    def test_file_names_are_not_logins(self) -> None:
        findings = scan.detect("login: Form.form redactrail.proxy bob.smith", self.policy)
        values = [f.value for f in findings if f.klass == "user"]
        self.assertEqual(values, ["bob.smith"])


class MarkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = load_policy(support.source_policy())

    def test_policy_list_is_not_a_marker(self) -> None:
        text = '{\n  "markers": [\n    "коммерческая тайна",\n    "under nda"\n  ]\n}'
        markers = [
            finding
            for finding in scan.detect(text, self.policy)
            if finding.klass == "marker"
        ]
        self.assertEqual(markers, [])

    def test_fenced_marker_is_not_a_stamp(self) -> None:
        text = "```\nДСП\n```"
        markers = [
            finding
            for finding in scan.detect(text, self.policy)
            if finding.klass == "marker"
        ]
        self.assertEqual(markers, [])

    def test_prose_marker_is_a_stamp(self) -> None:
        markers = [
            finding
            for finding in scan.detect("ДСП\nОтчёт", self.policy)
            if finding.klass == "marker"
        ]
        self.assertEqual(len(markers), 1)


class RestoreAuditTests(unittest.TestCase):
    def test_restore_block_counts_in_blocked_not_requests(self) -> None:
        context = support.scratch_dir()
        tmp = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        journal = AuditJournal(directory=tmp)
        journal.record("strict", {}, payload_bytes=10)
        journal.record_restore_block(
            "strict", "tool_use", where="messages[0].content[0].input"
        )
        self.assertEqual(journal.stats.requests, 1)
        self.assertEqual(journal.stats.blocked, 1)
        self.assertEqual(journal.stats.restore_blocked, {"tool_use": 1})
        snapshot = journal.snapshot()
        self.assertEqual(snapshot["requests"], 1)
        self.assertEqual(snapshot["blocked"], 1)
        self.assertEqual(snapshot["restore_blocked"], {"tool_use": 1})

        path = tmp / f"{date.today().isoformat()}.jsonl"
        records = [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1]["restore_blocked"], "tool_use")
        self.assertEqual(records[1]["where"], "messages[0].content[0].input")
        self.assertNotIn("masked", records[1])

        seeded = AuditJournal(directory=tmp)
        seeded.seed()
        self.assertEqual(seeded.stats.requests, 1)
        self.assertEqual(seeded.stats.blocked, 1)
        self.assertEqual(seeded.stats.restore_blocked, {"tool_use": 1})
