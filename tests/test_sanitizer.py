"""Санитайзер payload Anthropic: маскировка, блокировки, служебные поля."""

from __future__ import annotations

import hashlib
import re
import unittest
from dataclasses import replace
from pathlib import Path

from redactrail.policy import load_policy, policy_from_dict
from redactrail.pseudonym import Pseudonymizer
from redactrail.sanitizer import BlockedRequest, Sanitizer
from redactrail import sanitizer as sanitizer_module
from tests import support

_SCRATCH = None
_SCRATCH_PATH: Path | None = None


def setUpModule() -> None:
    global _SCRATCH, _SCRATCH_PATH
    _SCRATCH = support.scratch_dir()
    _SCRATCH_PATH = _SCRATCH.__enter__()


def tearDownModule() -> None:
    if _SCRATCH is not None:
        _SCRATCH.__exit__(None, None, None)


def make_sanitizer(mode: str = "strict", on_block=None) -> Sanitizer:
    assert _SCRATCH_PATH is not None
    pseudonymizer = Pseudonymizer.from_key_file(_SCRATCH_PATH / "secret.key")
    base = load_policy(support.source_policy())
    # [[P_4939D9FFD4]] настройки: живой policy.json меняется из админки, тесты — нет.
    actions = {**base.actions, "image": "block", "document": "block"}
    policy = replace(base, actions=actions).with_mode(mode)
    return Sanitizer(policy, pseudonymizer, on_block=on_block)


def payload(**overrides) -> dict:
    base = {
        "model": "deepseek-chat",
        "max_tokens": 512,
        "messages": [{"role": "user", "content": "Привет"}],
    }
    base.update(overrides)
    return base


class SystemTests(unittest.TestCase):
    def test_string_is_masked(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(payload(system="Клиент Иванов Иван Иванович"))
        self.assertNotIn("Иванов", result.payload["system"])
        self.assertIn("[[P_", result.payload["system"])

    def test_list_of_text_blocks(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(system=[{"type": "text", "text": "почта ivanov@example.ru"}])
        )
        block = result.payload["system"][0]
        self.assertEqual(block["type"], "text")
        self.assertIn("[[E_", block["text"])

    def test_tool_use_in_system_is_blocked(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(payload(system=[{"type": "tool_use", "id": "x", "name": "n", "input": {}}]))
        self.assertEqual(ctx.exception.klass, "unknown_block")


class MessageTests(unittest.TestCase):
    def test_string_content(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(messages=[{"role": "user", "content": "звоните +7 999 123-45-67"}])
        )
        self.assertIn("[[T_", result.payload["messages"][0]["content"])

    def test_blocks_and_cache_control(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "Иванов Иван", "cache_control": {"type": "ephemeral"}}
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertEqual(block["cache_control"], {"type": "ephemeral"})
        self.assertIn("[[P_", block["text"])

    def test_system_role_allowed(self) -> None:
        # DSH кладёт служебные сообщения прямо в messages с ролью system.
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(messages=[{"role": "system", "content": "служебная заметка"}])
        )
        self.assertEqual(result.payload["messages"][0]["role"], "system")

    def test_unknown_role_blocked(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest):
            instance.sanitize(payload(messages=[{"role": "tool", "content": "x"}]))

    def test_unknown_message_key_blocked(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(payload(messages=[{"role": "user", "content": "x", "name": "y"}]))
        self.assertEqual(ctx.exception.klass, "unknown_field")


class ThinkingTests(unittest.TestCase):
    def test_clean_thinking_passes_unchanged(self) -> None:
        instance = make_sanitizer()
        block = {"type": "thinking", "thinking": "надо посчитать сумму", "signature": "abc"}
        result = instance.sanitize(
            payload(messages=[{"role": "assistant", "content": [block]}])
        )
        self.assertEqual(result.payload["messages"][0]["content"][0], block)

    def test_thinking_with_pii_is_masked(self) -> None:
        # Живой прогон: блокировать thinking нельзя — DSH пересылает прежние
        # размышления в каждом запросе, и сессия становится нерабочей.
        instance = make_sanitizer()
        block = {"type": "thinking", "thinking": "клиент Иванов Иван Иванович", "signature": "abc"}
        result = instance.sanitize(payload(messages=[{"role": "assistant", "content": [block]}]))
        masked = result.payload["messages"][0]["content"][0]
        self.assertIn("[[P_", masked["thinking"])
        self.assertNotIn("Иванов", masked["thinking"])
        self.assertEqual(masked["signature"], "abc")

    def test_thinking_block_action_still_available(self) -> None:
        context = make_sanitizer()
        context.policy = context.policy.__class__(
            mode="strict",
            actions={**context.policy.actions, "thinking": "block"},
            markers=context.policy.markers,
            allow=context.policy.allow,
            limits=context.policy.limits,
            restore=context.policy.restore,
            request=context.policy.request,
        )
        block = {"type": "thinking", "thinking": "клиент Иванов Иван Иванович", "signature": "abc"}
        with self.assertRaises(BlockedRequest) as ctx:
            context.sanitize(payload(messages=[{"role": "assistant", "content": [block]}]))
        self.assertEqual(ctx.exception.klass, "thinking")

    def test_secret_in_thinking_is_masked(self) -> None:
        instance = make_sanitizer()
        block = {"type": "thinking", "thinking": "ключ AKIAIOSFODNN7EXAMPLE", "signature": "abc"}  # gitleaks:allow
        result = instance.sanitize(payload(messages=[{"role": "assistant", "content": [block]}]))
        thinking = result.payload["messages"][0]["content"][0]["thinking"]
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", thinking)  # gitleaks:allow
    def test_redacted_thinking_passes(self) -> None:
        instance = make_sanitizer()
        block = {"type": "redacted_thinking", "data": "ENCRYPTED"}
        result = instance.sanitize(payload(messages=[{"role": "assistant", "content": [block]}]))
        self.assertEqual(result.payload["messages"][0]["content"][0], block)


class AttachmentTests(unittest.TestCase):
    def test_image_allowed_when_filter_disabled(self) -> None:
        instance = make_sanitizer()
        base = instance.policy
        instance.policy = base.__class__(
            mode="strict",
            actions={**base.actions, "image": "allow", "document": "allow"},
            markers=base.markers,
            allow=base.allow,
            limits=base.limits,
            restore=base.restore,
            request=base.request,
        )
        block = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAA"}}
        result = instance.sanitize(payload(messages=[{"role": "user", "content": [block]}]))
        self.assertEqual(result.payload["messages"][0]["content"][0], block)

    def test_image_blocked_by_default(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(
                payload(messages=[{"role": "user", "content": [{"type": "image", "source": {}}]}])
            )
        self.assertEqual(ctx.exception.klass, "image")

    def test_document_blocked(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(
                payload(messages=[{"role": "user", "content": [{"type": "document", "source": {}}]}])
            )
        self.assertEqual(ctx.exception.klass, "document")

    def test_unknown_block_type(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(
                payload(messages=[{"role": "user", "content": [{"type": "video", "data": "x"}]}])
            )
        self.assertEqual(ctx.exception.klass, "unknown_block")

    def test_unknown_key_in_text_block(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(
                payload(messages=[{"role": "user", "content": [{"type": "text", "text": "x", "meta": 1}]}])
            )
        self.assertEqual(ctx.exception.klass, "unknown_field")


class ToolTests(unittest.TestCase):
    def test_tool_reference_blocks_allowed(self) -> None:
        # DSH включает/выключает инструменты блоками tool_addition/tool_removal.
        instance = make_sanitizer()
        block = {"type": "tool_addition", "tool": {"type": "tool_reference", "name": "read_file"}}
        result = instance.sanitize(
            payload(messages=[{"role": "assistant", "content": [block]}])
        )
        self.assertEqual(result.payload["messages"][0]["content"][0], block)

    def test_defer_loading_allowed(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                tools=[
                    {
                        "name": "read_file",
                        "description": "Читает файл",
                        "input_schema": {"type": "object"},
                        "defer_loading": True,
                    }
                ]
            )
        )
        self.assertTrue(result.payload["tools"][0]["defer_loading"])

    def test_tool_description_masked_schema_numbers_preserved(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                tools=[
                    {
                        "name": "read_file",
                        "description": "Читает файл, автор Иванов Иван",
                        "input_schema": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string", "description": "путь к файлу"},
                                "limit": {"type": "integer", "minimum": 1, "maximum": 4096},
                            },
                            "required": ["path"],
                        },
                    }
                ]
            )
        )
        tool = result.payload["tools"][0]
        self.assertEqual(tool["name"], "read_file")
        self.assertIn("[[P_", tool["description"])
        schema = tool["input_schema"]
        self.assertEqual(schema["properties"]["limit"], {"type": "integer", "minimum": 1, "maximum": 4096})
        self.assertEqual(schema["required"], ["path"])

    def test_tool_use_input_strings_masked(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "read_file",
                                "input": {"path": r"C:\Users\user\a.txt", "note": "Иванов Иван"},
                            }
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertEqual(block["id"], "toolu_1")
        self.assertEqual(block["name"], "read_file")
        self.assertIn("[[U_", block["input"]["path"])
        self.assertIn("[[P_", block["input"]["note"])

    def test_tool_use_numbers_typed(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "lookup",
                                "input": {"phone": 79991234567, "order": 42, "ok": True},
                            }
                        ],
                    }
                ]
            )
        )
        data = result.payload["messages"][0]["content"][0]["input"]
        self.assertIsInstance(data["phone"], str)
        self.assertIn("[[T_", data["phone"])
        self.assertEqual(result.table[data["phone"]], 79991234567)
        self.assertEqual(data["order"], 42)
        self.assertIs(data["ok"], True)

    def test_tool_result_nested_blocks(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_1",
                                "content": [
                                    {"type": "text", "text": "найдено: ivanov@example.ru"},
                                    {"type": "text", "text": "// и Иванов И. И."},
                                ],
                            }
                        ],
                    }
                ]
            )
        )
        content = result.payload["messages"][0]["content"][0]["content"]
        self.assertIn("[[E_", content[0]["text"])
        self.assertIn("[[P_", content[1]["text"])


class BlockingTests(unittest.TestCase):
    def test_secret_is_masked(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(payload(messages=[{"role": "user", "content": "password=hunter2secret"}]))
        text = result.payload["messages"][0]["content"]
        self.assertNotIn("hunter2secret", text)
        self.assertIn("[[", text)

    def test_generated_password_is_not_blocked(self) -> None:
        instance = make_sanitizer()
        code = "password = crypto.randomBytes(18).toString('base64url')"
        result = instance.sanitize(payload(messages=[{"role": "user", "content": code}]))
        self.assertEqual(result.payload["messages"][0]["content"], code)

    def test_generated_password_in_tool_use_is_not_blocked(self) -> None:
        instance = make_sanitizer()
        code = "password = secrets.token_urlsafe(32)"
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write_file",
                                "input": {"path": "setup.mjs", "content": code},
                            }
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertEqual(block["input"]["content"], code)

    def test_powershell_cmdlet_in_tool_use_is_not_blocked(self) -> None:
        instance = make_sanitizer()
        code = "$test" + "Token" + " = " + "Join" + "-Path $tmpDir 'wikijs-token-copy'"
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write_file",
                                "input": {"path": "setup.ps1", "content": code},
                            }
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertEqual(block["input"]["content"], code)

    def test_literal_secret_in_tool_use_is_blocked(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(
                payload(
                    messages=[
                        {
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "tool_use",
                                    "id": "toolu_1",
                                    "name": "write_file",
                                    "input": {"path": "setup.mjs", "content": "password = 'hunter2secret'"},
                                }
                            ],
                        }
                    ]
                )
            )
        self.assertEqual(ctx.exception.klass, "secret_assign")

    def test_module_source_and_test_paths_are_recognized(self) -> None:
        for path in ("src/config.mjs", "src/config.cjs", "src/config.mts", "src/config.cts"):
            with self.subTest(path=path):
                self.assertTrue(sanitizer_module.is_source_input({"path": path}))
        for path in ("mcp/test/http.test.mjs", "src/foo.spec.cjs", "src/foo.test.ts"):
            with self.subTest(path=path):
                self.assertTrue(sanitizer_module.is_test_path(path))
        self.assertFalse(sanitizer_module.is_test_path("mcp/helper.mjs"))

    def test_test_file_literal_secret_is_masked_not_blocked(self) -> None:
        secret = "Bearer " + "unit-http-bearer-0123456789"
        code = "assert.equal(header, '" + secret + "');\n"
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write",
                                "input": {"path": "mcp/test/setup.test.mjs", "content": code},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["content"]
        self.assertNotEqual(out, code)
        self.assertNotIn(secret, out)
        self.assertIn("[[TK_", out)

    def test_apply_patch_to_test_file_with_literal_secret_is_masked(self) -> None:
        secret = "Bearer " + "unit-http-bearer-0123456789"
        patch = (
            "*** Begin Patch\n"
            "*** Update File: mcp/test/setup.test.mjs\n"
            "@@\n"
            "+const header = '" + secret + "';\n"
            "*** End Patch"
        )
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "apply_patch",
                                "input": {"input": patch},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["input"]
        self.assertNotEqual(out, patch)
        self.assertNotIn(secret, out)

    def test_apply_patch_to_source_with_quoted_literal_secret_is_masked(self) -> None:
        secret = "Bearer " + "unit-http-bearer-0123456789"
        patch = (
            "*** Begin Patch\n"
            "*** Update File: mcp/src/http.ts\n"
            "@@\n"
            "+const header = '" + secret + "';\n"
            "*** End Patch"
        )
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "apply_patch",
                                "input": {"input": patch},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["input"]
        self.assertNotEqual(out, patch)
        self.assertNotIn(secret, out)

    def test_apply_patch_to_source_with_unquoted_secret_token_is_blocked(self) -> None:
        secret = "Bearer " + "unit-http-bearer-0123456789"
        patch = (
            "*** Begin Patch\n"
            "*** Update File: mcp/src/http.ts\n"
            "@@\n"
            "+Authorization: " + secret + "\n"
            "*** End Patch"
        )
        with self.assertRaises(BlockedRequest) as ctx:
            make_sanitizer().sanitize(
                payload(
                    messages=[
                        {
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "tool_use",
                                    "id": "toolu_1",
                                    "name": "apply_patch",
                                    "input": {"input": patch},
                                }
                            ],
                        }
                    ]
                )
            )
        self.assertEqual(ctx.exception.klass, "secret_token")

    def test_python_here_string_secret_example_is_masked_not_blocked(self) -> None:
        example = "dbPass" + "word=hun" + "ter2hunter2"
        command = "$code = @'\nprint(\"" + example + "\")\n'@\n$code | py -"
        result = make_sanitizer().sanitize(
            payload(
                messages=[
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
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["command"]
        self.assertNotEqual(out, command)
        self.assertNotIn("hunter2hunter2", out)

    def test_single_quoted_url_apikey_example_is_masked_not_blocked(self) -> None:
        key = "00000000-0000-0000-0000-000000000000"
        content = (
            "const urls = [\n"
            "  'https://api-maps.yandex.ru/2.1/?lang=ru_RU&apikey=" + key + "',\n"
            "];\n"
        )
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write",
                                "input": {"path": "tools/probe-yandex.mjs", "content": content},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["content"]
        self.assertNotEqual(out, content)
        self.assertNotIn(key, out)

    def test_inline_js_wrong_bearer_in_pwsh_is_masked_not_blocked(self) -> None:
        secret = "Bearer " + "definitely-wrong-0123456789"
        command = (
            "$code = @'\n"
            "const badAuth = await fetch(base + '/mcp', { headers: { Authorization: '"
            + secret + "' } });\n"
            "'@; $code | node --input-type=module\n"
        )
        result = make_sanitizer().sanitize(
            payload(
                messages=[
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
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["command"]
        self.assertNotEqual(out, command)
        self.assertNotIn(secret, out)

    def test_real_bearer_in_pwsh_is_still_blocked(self) -> None:
        secret = "Bearer " + "875d7f0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789"
        command = (
            "$code = @'\n"
            "const badAuth = await fetch(base + '/mcp', { headers: { Authorization: '"
            + secret + "' } });\n"
            "'@; $code | node --input-type=module\n"
        )
        with self.assertRaises(BlockedRequest) as ctx:
            make_sanitizer().sanitize(
                payload(
                    messages=[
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
                    ]
                )
            )
        self.assertEqual(ctx.exception.klass, "secret_token")

    def test_markdown_placeholder_bearer_with_ellipsis_is_not_secret(self) -> None:
        text = "В тесте был синтетический литерал `Bearer unit-http-bearer-…` (34 символа)."
        from redactrail import entities

        found = [f for f in entities.find_entities(text) if f.klass == "secret_token"]
        self.assertEqual(found, [])

    def test_fenced_markdown_token_example_is_masked_not_blocked(self) -> None:
        bot_token = "123" + "456789" + ":" + "ABCdefGHIjklMNOpqrSTUvwxYZ"
        content = (
            "```bash\n"
            "cat >> ~/.hermes/.env <<'EOF'\n"
            "TELEGRAM_BOT_TOKEN=" + bot_token + "\n"
            "EOF\n"
            "```\n"
        )
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write",
                                "input": {"path": "docs/hermes-agent.md", "content": content},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["content"]
        self.assertNotEqual(out, content)
        self.assertNotIn(bot_token, out)

    def test_quoted_assignment_example_in_tool_command_is_masked_not_blocked(self) -> None:
        example = "pass" + "word = '" + "AbCdEfGh-IjKlMnOp" + "'"
        command = 'print("' + example + '")\nreturn 0'
        result = make_sanitizer().sanitize(
            payload(
                messages=[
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
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["command"]
        self.assertNotEqual(out, command)
        self.assertNotIn("AbCdEfGh-IjKlMnOp", out)
        self.assertIn("[[SA_", out)

    def test_quoted_assignment_example_in_source_is_masked_not_blocked(self) -> None:
        example = "pass" + "word = '" + "AbCdEfGh-IjKlMnOp" + "'"
        content = 'const hint = "' + example + '";\n'
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write",
                                "input": {"path": "src/example.mjs", "content": content},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["content"]
        self.assertNotEqual(out, content)
        self.assertNotIn("AbCdEfGh-IjKlMnOp", out)

    def test_unquoted_assignment_in_tool_command_is_blocked(self) -> None:
        command = "export api_" + "token=" + "AbCdEfGh-IjKlMnOp"
        with self.assertRaises(BlockedRequest) as ctx:
            make_sanitizer().sanitize(
                payload(
                    messages=[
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
                    ]
                )
            )
        self.assertEqual(ctx.exception.klass, "secret_assign")

    def test_russian_prose_password_in_jsx_is_masked_not_blocked(self) -> None:
        prose = "Временный " + "пароль" + ": Qwerty123, чтобы не забыть"
        jsx = "export default function Page() { return <p>" + prose + "</p>; }\n"
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write",
                                "input": {"path": "src/app/profile/page.tsx", "content": jsx},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["content"]
        self.assertNotIn("Qwerty123", out)
        self.assertIn("[[SA_", out)

    def test_password_example_in_wiki_create_content_is_masked_not_blocked(self) -> None:
        prose = (
            "Фраза «Временный " + "пароль" + ": Qwerty123, чтобы не забыть» "
            "в обычном тексте даёт secret_assign."
        )
        args = {
            "path": "Память/Беклог/redactrail/example",
            "title": "Пример страницы",
            "content": prose,
            "tags": ["память"],
            "publish": True,
        }
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "mcp__wikijs__wiki_create",
                                "input": args,
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["content"]
        self.assertNotIn("Qwerty123", out)
        self.assertIn("[[SA_", out)

    def test_helper_script_synthetic_password_literal_is_masked_not_blocked(self) -> None:
        content = "const admin" + "Pass" + "word = '" + "wrong-Parity-Pass" + "';\n"
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write",
                                "input": {"path": ".tools/parity-run.mjs", "content": content},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["content"]
        self.assertNotEqual(out, content)
        self.assertNotIn("wrong-Parity-Pass", out)
        self.assertIn("[[SA_", out)

    def test_helper_script_real_looking_password_literal_is_blocked(self) -> None:
        content = "const admin" + "Pass" + "word = '" + "AbCdEfGh-IjKlMnOp" + "';\n"
        with self.assertRaises(BlockedRequest) as ctx:
            make_sanitizer().sanitize(
                payload(
                    messages=[
                        {
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "tool_use",
                                    "id": "toolu_1",
                                    "name": "write",
                                    "input": {"path": ".tools/parity-run.mjs", "content": content},
                                }
                            ],
                        }
                    ]
                )
            )
        self.assertEqual(ctx.exception.klass, "secret_assign")

    def test_pem_construction_expression_in_pwsh_is_not_private_key(self) -> None:
        command = (
            '$pem = "-----" + "BEGIN PRIVATE KEY-----\\n" + "A" * 64 + '
            '"\\n" + "-----" + "END PRIVATE KEY-----"\n'
        )
        result = make_sanitizer().sanitize(
            payload(
                messages=[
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
                ]
            )
        )
        self.assertEqual(result.payload["messages"][0]["content"][0]["input"]["command"], command)

    def test_synthetic_pem_fixture_in_tmp_script_is_masked_not_blocked(self) -> None:
        pem = (
            "-----" + "BEGIN PRIVATE KEY-----\n"
            + "A" * 64
            + "\n-----"
            + "END PRIVATE KEY-----"
        )
        content = 'EXAMPLE = """' + pem + '"""\n'
        result = make_sanitizer().sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write",
                                "input": {"path": "tmp/apply_tests.py", "content": content},
                            }
                        ],
                    }
                ]
            )
        )
        out = result.payload["messages"][0]["content"][0]["input"]["content"]
        self.assertNotEqual(out, content)
        self.assertNotIn("A" * 64, out)
        self.assertIn("[[KEY_", out)

    def test_high_entropy_private_key_literal_is_still_blocked(self) -> None:
        body = (
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"
            + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/" * 2
        )
        pem = (
            "-----" + "BEGIN PRIVATE KEY-----\n"
            + body[:64]
            + "\n"
            + body[64:]
            + "\n-----"
            + "END PRIVATE KEY-----"
        )
        content = 'KEY = """' + pem + '"""\n'
        with self.assertRaises(BlockedRequest) as ctx:
            make_sanitizer().sanitize(
                payload(
                    messages=[
                        {
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "tool_use",
                                    "id": "toolu_1",
                                    "name": "write",
                                    "input": {"path": "tmp/apply_tests.py", "content": content},
                                }
                            ],
                        }
                    ]
                )
            )
        self.assertEqual(ctx.exception.klass, "private_key")

    def test_marker_is_masked(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(payload(messages=[{"role": "user", "content": "пометка ДСП"}]))
        text = result.payload["messages"][0]["content"]
        self.assertNotIn("ДСП", text)
        self.assertIn("[[", text)
    def test_unknown_top_level_field(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(payload(extra_field=1))
        self.assertEqual(ctx.exception.klass, "unknown_field")

    def test_error_message_is_human_readable(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(payload(unknown_field_here=1))
        message = ctx.exception.as_message()
        self.assertIn("[redactrail]", message)
        self.assertIn("unknown_field", message)
    def test_audit_still_masks_marker(self) -> None:
        instance = make_sanitizer(mode="audit")
        result = instance.sanitize(payload(messages=[{"role": "user", "content": "пометка ДСП"}]))
        self.assertIn("[[M_", result.payload["messages"][0]["content"])
    def test_audit_still_masks_pii(self) -> None:
        instance = make_sanitizer(mode="audit")
        result = instance.sanitize(payload(messages=[{"role": "user", "content": "Иванов Иван"}]))
        self.assertIn("[[P_", result.payload["messages"][0]["content"])

    def test_off_returns_payload_unchanged(self) -> None:
        instance = make_sanitizer(mode="off")
        original = payload(messages=[{"role": "user", "content": "Иванов Иван"}])
        result = instance.sanitize(original)
        self.assertEqual(result.payload, original)
        self.assertEqual(result.findings, 0)


class IdempotencyTests(unittest.TestCase):
    def test_second_pass_changes_nothing(self) -> None:
        instance = make_sanitizer()
        original = payload(
            messages=[
                {"role": "user", "content": "Иванов Иван, +7 999 123-45-67, ivanov@example.ru"}
            ]
        )
        first = instance.sanitize(original)
        second = instance.sanitize(first.payload)
        self.assertEqual(first.payload, second.payload)
        self.assertEqual(second.findings, 0)


class TokenTrackingTests(unittest.TestCase):
    """Токены по классам: по ним считается число разных значений, а не срабатываний."""

    def test_repeated_value_gives_one_token(self) -> None:
        instance = make_sanitizer()
        text = "Иван Петров писал, Иван Петров звонил, снова +7 999 123-45-67."
        result = instance.sanitize(payload(messages=[{"role": "user", "content": text}]))
        self.assertEqual(result.classes["person"], 2, "срабатываний два")
        self.assertEqual(len(result.tokens["person"]), 1, "значение одно")

    def test_tokens_are_stable_between_requests(self) -> None:
        instance = make_sanitizer()
        text = "Иван Петров"
        first = instance.sanitize(payload(messages=[{"role": "user", "content": text}]))
        second = instance.sanitize(payload(messages=[{"role": "user", "content": text}]))
        self.assertEqual(first.tokens["person"], second.tokens["person"])

    def test_tokens_reset_between_requests(self) -> None:
        instance = make_sanitizer()
        instance.sanitize(payload(messages=[{"role": "user", "content": "Иван Петров"}]))
        empty = instance.sanitize(payload(messages=[{"role": "user", "content": "просто текст"}]))
        self.assertEqual(empty.tokens, {})


class ReviewHookTests(unittest.TestCase):
    def test_hook_gets_hash_and_masked_window(self) -> None:
        events = []
        instance = make_sanitizer(mode="audit", on_block=events.append)
        from redactrail.policy import Policy

        base = instance.policy
        instance.policy = Policy(
            mode="audit",
            actions={**base.actions, "marker": "block"},
            markers=base.markers,
            allow=base.allow,
            limits=base.limits,
            restore=base.restore,
            request=base.request,
        )
        text = "Клиент Иванов Иван Иванович, пометка ДСП, телефон +7 999 123-45-67"
        instance.sanitize(payload(messages=[{"role": "user", "content": text}]))
        self.assertTrue(events)
        event = events[0]
        self.assertEqual(event.klass, "marker")
        self.assertEqual(event.value, "ДСП")
        self.assertEqual(len(event.value_hash), 16)
        self.assertNotIn(
            hashlib.sha256("ДСП".encode("utf-8")).hexdigest()[:16],
            event.value_hash,
            "отпечаток журнала должен быть ключевым (HMAC), а не sha256",
        )
        self.assertNotIn("Иванов Иван Иванович", event.window)
        self.assertIn("ДСП", event.window)
    def test_output_config_passes_through(self) -> None:
        # DSH шлёт {'effort': 'high'} при включённом рассуждении.
        instance = make_sanitizer()
        result = instance.sanitize(payload(output_config={"effort": "high"}))
        self.assertEqual(result.payload["output_config"], {"effort": "high"})

    def test_unknown_field_still_blocked(self) -> None:
        instance = make_sanitizer()
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(payload(output_weird={"x": 1}))
        self.assertEqual(ctx.exception.klass, "unknown_field")
        self.assertIn("output_weird", str(ctx.exception))

    def test_restore_and_request_from_dict(self) -> None:
        policy = policy_from_dict(
            {
                "restore": {"text": True, "tool_use": False},
                "request": {"allowed_roles": ["user"]},
            }
        )
        self.assertTrue(policy.restore.text)
        self.assertFalse(policy.restore.tool_use)
        self.assertEqual(policy.request.allowed_roles, ("user",))

    def test_bad_restore_value(self) -> None:
        with self.assertRaises(ValueError):
            policy_from_dict({"restore": {"text": "yes"}})

    def test_empty_allowed_fields_rejected(self) -> None:
        with self.assertRaises(ValueError):
            policy_from_dict({"request": {"allowed_fields": []}})


class RestoreTableTests(unittest.TestCase):
    """Секреты не разворачиваются: их нет в таблице, а restore их пропускает."""

    TOKEN = re.compile(r"\[\[[A-Z]+_[0-9A-F]{10}\]\]")

    def test_secret_is_not_in_table(self) -> None:
        instance = make_sanitizer()
        secret = "api_key=sk-live-" + "A" * 24  # gitleaks:allow
        result = instance.sanitize(payload(messages=[{"role": "user", "content": secret}]))
        text = result.payload["messages"][0]["content"]
        token = self.TOKEN.search(text).group(0)
        self.assertTrue(token.startswith("[[SA_"))
        self.assertEqual(result.table, {})
        self.assertNotIn("sk-live", text)

    def test_secret_token_stays_masked_after_restore(self) -> None:
        instance = make_sanitizer()
        secret = "api_key=sk-live-" + "A" * 24  # gitleaks:allow
        result = instance.sanitize(payload(messages=[{"role": "user", "content": secret}]))
        text = result.payload["messages"][0]["content"]
        token = self.TOKEN.search(text).group(0)
        self.assertEqual(sanitizer_module.restore_tokens(token, result.table), token)
        self.assertEqual(
            sanitizer_module.restore_json({"t": token}, result.table), {"t": token}
        )

    def test_secret_token_ignored_even_in_foreign_table(self) -> None:
        table = {"[[TK_ABC1234567]]": "sk-live-secret-value"}
        self.assertEqual(
            sanitizer_module.restore_tokens("x [[TK_ABC1234567]] y", table),
            "x [[TK_ABC1234567]] y",
        )
        self.assertEqual(
            sanitizer_module.restore_json({"k": "[[TK_ABC1234567]]"}, table),
            {"k": "[[TK_ABC1234567]]"},
        )

    def test_email_is_restored(self) -> None:
        instance = make_sanitizer()
        email = "test.person@example.com"
        result = instance.sanitize(payload(messages=[{"role": "user", "content": "Пишите на " + email}]))
        text = result.payload["messages"][0]["content"]
        token = self.TOKEN.search(text).group(0)
        self.assertTrue(token.startswith("[[E_"))
        self.assertEqual(sanitizer_module.restore_tokens(token, result.table), email)


    def test_code_identifiers_round_trip(self) -> None:
        # Инвариант: всё, что замаскировали в запросе, разворачивается обратно
        # байт в байт — даже в тексте с Go-идентификаторами и типами.
        instance = make_sanitizer()
        code = (
            "type UserID int\n"
            "type NewStore struct{ X int }\n"
            "var c = auth.X\n"
            "var m = SameSiteLaxMode\n"
            "почта user@example.com\n"
        )
        result = instance.sanitize(payload(messages=[{"role": "user", "content": code}]))
        masked = result.payload["messages"][0]["content"]
        self.assertNotIn(masked, code, "в тексте нечего маскировать")
        self.assertIn("[[", masked)
        restored = sanitizer_module.restore_tokens(masked, result.table)
        self.assertEqual(restored, code)


    def test_code_block_selectors_are_not_masked(self) -> None:
        instance = make_sanitizer()
        code = "package main\n\nfunc f() {\n    y := ledger.Current\n}\n"
        result = instance.sanitize(payload(messages=[{"role": "user", "content": code}]))
        text = result.payload["messages"][0]["content"]
        self.assertNotIn("[[U_", text)

    def test_login_in_code_string_is_masked(self) -> None:
        instance = make_sanitizer()
        code = 'package main\n\nfunc login() string { return "Ivan.Petrov" }\n'
        result = instance.sanitize(payload(messages=[{"role": "user", "content": code}]))
        text = result.payload["messages"][0]["content"]
        self.assertIn("[[U_", text)


    def test_source_tool_use_is_code(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "write_file",
                                "input": {
                                    "path": "ledger.go",
                                    "content": "package main\n\nvar x = ledger.Current\n",
                                },
                            }
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertNotIn("[[U_", block["input"]["content"])

    def test_markdown_tool_use_is_masked(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_2",
                                "name": "write_file",
                                "input": {"path": "notes.md", "content": "логин: Ivan.Petrov"},
                            }
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertIn("[[U_", block["input"]["content"])


    def test_tool_result_is_code(self) -> None:
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "t1",
                                "content": [{"type": "text", "text": "if store.NewStore {\n}"}],
                            }
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertNotIn("[[U_", block["content"][0]["text"])

    def test_tool_result_login_string_masked(self) -> None:
        login = "alice" + "." + "ivanov"
        instance = make_sanitizer()
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "t1",
                                "content": [
                                    {"type": "text", "text": f'func login() string {{ return "{login}" }}'}
                                ],
                            }
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertIn("[[U_", block["content"][0]["text"])

    def test_tool_result_identifier_without_context_is_skipped(self) -> None:
        instance = make_sanitizer()
        text = 'var x = "' + "model" + "." + "mapper" + '"'
        result = instance.sanitize(
            payload(
                messages=[
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "t1",
                                "content": [{"type": "text", "text": text}],
                            }
                        ],
                    }
                ]
            )
        )
        block = result.payload["messages"][0]["content"][0]
        self.assertEqual(block["content"][0]["text"], text)
        self.assertGreaterEqual(result.skipped_user, 1)
        self.assertEqual(len(result.skipped_samples), 1)
        sample = result.skipped_samples[0]
        self.assertEqual(sample["where"], "messages[0][0][0]")
        self.assertEqual(sample["length"], len(text) - len('var x = ""'))
        self.assertRegex(sample["hash"], r"^[0-9a-f]{16}$")
        self.assertNotIn(text.split('"')[1], sample.values())

    def test_deep_nesting_blocked(self) -> None:
        instance = make_sanitizer()
        deep: dict = {"x": "y"}
        for _ in range(100):
            deep = {"a": deep}
        with self.assertRaises(BlockedRequest) as ctx:
            instance.sanitize(
                payload(
                    messages=[
                        {
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "tool_use",
                                    "id": "toolu_1",
                                    "name": "write_file",
                                    "input": deep,
                                }
                            ],
                        }
                    ]
                )
            )
        self.assertEqual(ctx.exception.klass, "unknown_field")


    def test_text_chars_counted(self) -> None:
        instance = make_sanitizer()
        instance.sanitize(payload(messages=[{"role": "user", "content": "abcdef"}]))
        self.assertGreaterEqual(instance.text_chars, 6)


class UnresolvedMarkerTests(unittest.TestCase):
    """Токен без значения не должен попадать в чат: иначе модель его копирует."""

    FULL = "[[" + "P_" + "ABCDEF1234" + "]]"
    TRUNCATED = "[[" + "P_" + "ABCDEF123" + "]]"

    def test_full_token_is_marked(self) -> None:
        marked = sanitizer_module.mark_unresolved("видел " + self.FULL + " в логе")
        self.assertEqual(marked, "видел [скрыто] в логе")

    def test_truncated_token_is_marked(self) -> None:
        marked = sanitizer_module.mark_unresolved("видел " + self.TRUNCATED + " в логе")
        self.assertEqual(marked, "видел [скрыто] в логе")

    def test_restore_json_marks_leftovers(self) -> None:
        parsed = {"content": [{"type": "text", "text": "x " + self.FULL}]}
        restored = sanitizer_module.restore_json(
            parsed, {}, marker=sanitizer_module.UNRESOLVED_MARKER
        )
        self.assertEqual(
            restored["content"][0]["text"], "x [скрыто]"
        )

    def test_known_token_is_restored_before_marking(self) -> None:
        value = "alice.ivanov"
        token = "[[" + "U_" + "ABCDEF1234" + "]]"
        restored = sanitizer_module.restore_json(
            {"text": "логин " + token},
            {token: value},
            marker=sanitizer_module.UNRESOLVED_MARKER,
        )
        self.assertEqual(restored["text"], "логин " + value)


if __name__ == "__main__":
    unittest.main()
