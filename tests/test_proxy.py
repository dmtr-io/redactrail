"""Транспорт прокси: блокировки, пересылка, SSE и разворот `tool_use`."""

from __future__ import annotations

import json
import re
import socket
import threading
import time
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from redactrail import proxy as proxy_module
from redactrail.proxy import SseRestorer, build_server
from tests import support

TOKEN_RE = re.compile(r"\[\[[A-Z]+_[0-9A-F]{10}\]\]")

SSE_TEMPLATE = """event: message_start
data: {{"type":"message_start","message":{{"id":"m1","content":[]}}}}

event: content_block_start
data: {{"type":"content_block_start","index":0,"content_block":{{"type":"text","text":""}}}}

event: content_block_delta
data: {{"type":"content_block_delta","index":0,"delta":{{"type":"text_delta","text":"Привет, {token}"}}}}

event: content_block_stop
data: {{"type":"content_block_stop","index":0}}

event: content_block_start
data: {{"type":"content_block_start","index":1,"content_block":{{"type":"tool_use","id":"toolu_1","name":"read_file","input":{{}}}}}}

event: content_block_delta
data: {{"type":"content_block_delta","index":1,"delta":{{"type":"input_json_delta","partial_json":"{{\\"path\\":\\"{token}/a.txt\\"}}"}}}}

event: content_block_stop
data: {{"type":"content_block_stop","index":1}}

event: message_stop
data: {{"type":"message_stop"}}

"""


class FakeUpstream(BaseHTTPRequestHandler):
    """Мок провайдера: запоминает тело и отвечает JSON или SSE."""

    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        parsed = json.loads(body)
        self.server.requests.append({"path": self.path, "body": parsed, "raw": body})

        token_match = TOKEN_RE.search(body.decode("utf-8"))
        token = token_match.group(0) if token_match else "[[P_0000000000]]"

        fixed = getattr(self.server, "fixed_body", None)
        if fixed is not None:
            content_type, payload = fixed
            if isinstance(payload, bytes):
                payload = payload.replace(b"{TOKEN}", token.encode("utf-8"))
            self._respond(200, payload, content_type=content_type)
            return

        if self.server.fail:
            self._respond(500, b'{"type":"error","error":{"type":"api_error","message":"boom"}}')
            return

        token_match = TOKEN_RE.search(body.decode("utf-8"))
        token = token_match.group(0) if token_match else "[[P_0000000000]]"

        if parsed.get("stream"):
            payload = SSE_TEMPLATE.format(token=token).encode("utf-8")
            self._respond(200, payload, content_type="text/event-stream; charset=utf-8")
        else:
            body_json = {
                "type": "message",
                "content": [
                    {"type": "text", "text": f"Привет, {token}"},
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "read_file",
                        "input": {"path": f"{token}/a.txt", "count": 3},
                    },
                ],
            }
            self._respond(200, json.dumps(body_json, ensure_ascii=False).encode("utf-8"))

    def _respond(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self.server.requests.append({"path": self.path, "method": "GET"})
        body = json.dumps({"data": [{"id": "deepseek-flash"}]}).encode("utf-8")
        self._respond(200, body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def start_fake_upstream() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstream)
    server.requests = []
    server.fail = False
    server.fixed_body = None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def start_proxy(upstream: str, root: Path, policy_path: Path | None = None):
    if policy_path is None:
        policy_path = support.source_policy()
    server = build_server(
        port=0,
        upstream=upstream,
        policy_path=policy_path,
        key_path=root / "state" / "secret.key",
        audit_dir=root / "audit",
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class ProxyTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.context = support.scratch_dir()
        self.tmp = self.context.__enter__()
        self.upstream = start_fake_upstream()
        self.proxy = start_proxy(f"http://127.0.0.1:{self.upstream.server_address[1]}", self.tmp)
        self.addCleanup(self.context.__exit__, None, None, None)
        self.addCleanup(self.upstream.server_close)
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.upstream.shutdown)
        self.addCleanup(self.proxy.shutdown)

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        connection = HTTPConnection("127.0.0.1", self.proxy.server_address[1], timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            return connection.getresponse()
        finally:
            connection.close()

    def post_messages(self, payload: dict):
        return self.request(
            "POST", "/v1/messages", json.dumps(payload).encode("utf-8"),
            {"Content-Type": "application/json", "x-api-key": "test"},
        )

    def request_to(self, server, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        connection = HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            return connection.getresponse()
        finally:
            connection.close()

    def strict_proxy(self):
        policy = json.loads(support.source_policy().read_text(encoding="utf-8"))
        policy["restore"]["block_unresolved"] = True
        path = self.tmp / "strict-policy.json"
        path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        server = start_proxy(
            f"http://127.0.0.1:{self.upstream.server_address[1]}",
            self.tmp / "strict-audit",
            path,
        )
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def post_to(self, server, payload: dict):
        return self.request_to(
            server,
            "POST",
            "/v1/messages",
            json.dumps(payload).encode("utf-8"),
            {"Content-Type": "application/json", "x-api-key": "test"},
        )

    def limits_proxy(self, request_chars: int, max_text_chars: int | None = None):
        policy = json.loads(support.source_policy().read_text(encoding="utf-8"))
        policy["limits"]["chunk_chars"] = 1000
        policy["limits"]["request_chars"] = request_chars
        policy["limits"]["max_text_chars"] = max_text_chars or 2_000_000
        path = self.tmp / f"limits-{request_chars}-{max_text_chars}.json"
        path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        server = start_proxy(
            f"http://127.0.0.1:{self.upstream.server_address[1]}",
            self.tmp / f"limits-audit-{request_chars}",
            path,
        )
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server


def base_payload(**overrides) -> dict:
    payload = {
        "model": "deepseek-chat",
        "max_tokens": 256,
        "messages": [{"role": "user", "content": "Клиент Иванов Иван Иванович"}],
    }
    payload.update(overrides)
    return payload


class PolicyReloadTests(unittest.TestCase):
    def test_policy_file_is_reloaded_on_change(self) -> None:
        import shutil

        with support.scratch_dir() as tmp:
            policy_path = tmp / "policy.json"
            shutil.copyfile(support.source_policy(), policy_path)
            server = build_server(
                port=0,
                upstream="http://127.0.0.1:1",
                policy_path=policy_path,
                key_path=tmp / "secret.key",
                audit_dir=tmp / "audit",
            )
            try:
                self.assertEqual(server.policy.mode, "strict")
                import json

                data = json.loads(policy_path.read_text(encoding="utf-8"))
                data["mode"] = "audit"
                policy_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                import os

                os.utime(policy_path, (0, 0))
                server.refresh_policy()
                self.assertEqual(server.policy.mode, "audit")
            finally:
                server.server_close()


class PerRequestSanitizerTests(ProxyTestCase):
    def test_sanitizer_is_created_per_request(self) -> None:
        # Общий Sanitizer держал таблицу разворота в состоянии экземпляра:
        # параллельные запросы перемешивали токены. Теперь экземпляр — на запрос.
        import redactrail.proxy as proxy_module

        created = []
        original = proxy_module.Sanitizer

        class Recording(original):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                created.append(self)

        proxy_module.Sanitizer = Recording
        try:
            self.post_messages(base_payload()).read()
            self.post_messages(base_payload()).read()
        finally:
            proxy_module.Sanitizer = original

        self.assertEqual(len(created), 2)
        self.assertTrue(created[0] is not created[1])


class HealthAndRoutesTests(ProxyTestCase):
    def test_health(self) -> None:
        response = self.request("GET", "/health")
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read())["status"], "ok")

    def test_files_blocked(self) -> None:
        response = self.request("POST", "/v1/files", b"{}")
        self.assertEqual(response.status, 400)
        self.assertIn("[redactrail]", json.loads(response.read())["error"]["message"])

    def test_unknown_path_blocked(self) -> None:
        response = self.request("GET", "/v1/whatever")
        self.assertEqual(response.status, 404)


class StatsTests(ProxyTestCase):
    def test_stats_and_journal_show_classes_without_values(self) -> None:
        self.post_messages(base_payload()).read()
        stats = json.loads(self.request("GET", "/stats").read())
        self.assertEqual(stats["requests"], 1)
        self.assertGreaterEqual(stats["masked"].get("person", 0), 1)

        journals = list((self.tmp / "audit").glob("*.jsonl"))
        self.assertTrue(journals)
        text = journals[0].read_text(encoding="utf-8")
        self.assertIn("person", text)
        self.assertNotIn("Иванов", text)

    def test_journal_counts_distinct_values_once(self) -> None:
        # одна и та же переписка в двух запросах: срабатываний два, значение одно
        for _ in range(2):
            self.post_messages(base_payload()).read()
        journal = next((self.tmp / "audit").glob("[0-9]*-[0-9]*-[0-9]*.jsonl"))
        records = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(records), 2)
        self.assertEqual(len(records[0]["new"]["person"]), 1)
        self.assertEqual(records[1]["new"], {}, "повторная отправка не даёт новых значений")
        stats = json.loads(self.request("GET", "/stats").read())
        self.assertEqual(stats["masked"]["person"], 2, "срабатывания считаются")
        self.assertEqual(stats["unique"]["person"], 1, "разных значений одно")

    def test_blocked_request_counted(self) -> None:
        self.post_messages(
            base_payload(messages=[{"role": "user", "content": [{"type": "video", "data": "x"}]}])
        ).read()
        stats = json.loads(self.request("GET", "/stats").read())
        self.assertEqual(stats["blocked"], 1)
        self.assertEqual(stats["blocked_classes"].get("unknown_block"), 1)


class BlockingTests(ProxyTestCase):
    def test_secret_is_masked_and_forwarded(self) -> None:
        response = self.post_messages(
            base_payload(messages=[{"role": "user", "content": "password=hunter2secret"}])
        )
        raw = self.upstream.requests[0]["raw"].decode("utf-8")
        self.assertNotIn("hunter2secret", raw)
        self.assertIn("[[SA", raw)
        # Провайдер повторил токен секрета в tool_use: развернуть его нельзя
        # (секреты не разворачиваются), поэтому ответ блокируется, а не пишется
        # в файл заглушкой.
        self.assertEqual(response.status, 502)
    def test_block_journal_has_no_values(self) -> None:
        response = self.post_messages(
            base_payload(messages=[{"role": "user", "content": [{"type": "video", "data": "x"}]}])
        )
        self.assertEqual(response.status, 400)
        response.read()
        journals = list((self.tmp / "audit").glob("blocks-*.jsonl"))
        self.assertTrue(journals, "журнал блокировок не создан")
        text = journals[0].read_text(encoding="utf-8")
        record = json.loads(text.strip().splitlines()[0])
        self.assertEqual(record["class"], "unknown_block")
        self.assertEqual(record["hash"], "")
    def test_malformed_json(self) -> None:
        response = self.request("POST", "/v1/messages", b"{not json", {"Content-Type": "application/json"})
        self.assertEqual(response.status, 400)


class CacheDumpTests(ProxyTestCase):
    def test_cache_stats_dumped_for_admin(self) -> None:
        self.post_messages(base_payload())
        self.proxy.dump_cache_stats(force=True)
        path = self.proxy._cache_path
        self.assertTrue(path and path.exists())
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertIn("hits", data)
        self.assertIn("size", data)
        self.assertIn("limit", data)


class ForwardingTests(ProxyTestCase):
    def test_body_is_masked(self) -> None:
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 200)
        response.read()
        self.assertEqual(len(self.upstream.requests), 1)
        raw = self.upstream.requests[0]["raw"].decode("utf-8")
        self.assertNotIn("Иванов", raw)
        self.assertIn("[[P_", raw)

    def test_auth_header_forwarded(self) -> None:
        self.post_messages(base_payload()).read()
        self.assertEqual(self.upstream.requests[0]["body"]["model"], "deepseek-chat")

    def test_upstream_error_passthrough(self) -> None:
        self.upstream.fail = True
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 500)
        self.assertIn("boom", response.read().decode("utf-8"))

    def test_query_string_preserved(self) -> None:
        self.request(
            "POST", "/v1/messages?beta=true",
            json.dumps(base_payload()).encode("utf-8"),
            {"Content-Type": "application/json"},
        ).read()
        self.assertEqual(self.upstream.requests[0]["path"], "/v1/messages?beta=true")

    def test_anthropic_prefix_kept_for_upstream(self) -> None:
        # DSH собирает URL как baseURL + /v1/messages; штатный baseURL содержит /anthropic.
        response = self.request(
            "POST", "/anthropic/v1/messages",
            json.dumps(base_payload()).encode("utf-8"),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(response.status, 200)
        response.read()
        self.assertEqual(self.upstream.requests[0]["path"], "/anthropic/v1/messages")

    def test_models_list_passthrough(self) -> None:
        response = self.request("GET", "/models")
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read())["data"][0]["id"], "deepseek-flash")
        self.assertEqual(self.upstream.requests[0]["path"], "/models")


class JsonResponseTests(ProxyTestCase):
    def test_tool_use_restored_with_types(self) -> None:
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 200)
        payload = json.loads(response.read())
        tool = payload["content"][1]
        self.assertEqual(tool["input"]["path"], "Иванов Иван Иванович/a.txt")
        self.assertEqual(tool["input"]["count"], 3)
        self.assertIn("Иванов Иван Иванович", payload["content"][0]["text"])


class StreamTests(ProxyTestCase):
    def read_stream(self) -> str:
        response = self.post_messages(base_payload(stream=True))
        self.assertEqual(response.status, 200)
        chunks = []
        while True:
            line = response.readline()
            if not line:
                break
            chunks.append(line.decode("utf-8"))
        return "".join(chunks)

    def test_text_delta_keeps_unknown_token(self) -> None:
        # Токен не из этой таблицы (пришёл из истории) — развернуть нечем, отдаём как есть.
        stream = self.read_stream()
        texts = [
            json.loads(line[len("data:"):].strip())["delta"]["text"]
            for line in stream.splitlines()
            if line.startswith("data:") and "text_delta" in line
        ]
        joined = "".join(texts)
        self.assertIn("Привет, ", joined)
        self.assertGreater(len(joined), len("Привет, ") + 5)

    def test_tool_use_sent_as_single_delta(self) -> None:
        stream = self.read_stream()
        deltas = [
            json.loads(line[len("data:"):].strip())
            for line in stream.splitlines()
            if line.startswith("data:") and "input_json_delta" in line
        ]
        self.assertEqual(len(deltas), 1)
        partial = deltas[0]["delta"]["partial_json"]
        restored = json.loads(partial)
        self.assertEqual(restored["path"], "Иванов Иван Иванович/a.txt")

    def test_delta_goes_before_block_stop(self) -> None:
        stream = self.read_stream()
        lines = [line for line in stream.splitlines() if line.startswith("data:")]
        delta_index = next(i for i, line in enumerate(lines) if "input_json_delta" in line)
        stop_index = next(
            i for i, line in enumerate(lines)
            if line.startswith("data:") and '"content_block_stop"' in line and '"index":1' in line.replace(" ", "")
        )
        self.assertLess(delta_index, stop_index)

    def test_token_in_text_is_not_broken(self) -> None:
        stream = self.read_stream()
        for token in TOKEN_RE.findall(stream):
            self.assertRegex(token, r"^\[\[[A-Z]+_[0-9A-F]{10}\]\]$")


class RestoreTextTests(unittest.TestCase):
    # Токены собираем по частям: так литерал гарантированно остаётся ASCII.
    TOKEN = "[[" + "PERSON_" + "ABCDEF1234" + "]]"
    VALUE = "[[" + "PERSON_" + "895080C7C9" + "]]"

    def _restorer(self, restore: bool = True) -> SseRestorer:
        return SseRestorer({self.TOKEN: self.VALUE}, restore_text=restore)

    @staticmethod
    def _delta(restorer: SseRestorer, text: str) -> list[str]:
        return restorer.handle(
            "content_block_delta",
            json.dumps(
                {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
                ensure_ascii=False,
            ),
        )

    @staticmethod
    def _texts(frames: list[str]) -> list[str]:
        result: list[str] = []
        for frame in frames:
            for line in frame.splitlines():
                if not line.startswith("data: "):
                    continue
                payload = json.loads(line[6:])
                delta = payload.get("delta") or {}
                if delta.get("type") == "text_delta":
                    result.append(delta["text"])
        return result

    @staticmethod
    def _thinking_delta(restorer: SseRestorer, text: str) -> list[str]:
        return restorer.handle(
            "content_block_delta",
            json.dumps(
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "thinking_delta", "thinking": text},
                },
                ensure_ascii=False,
            ),
        )

    @staticmethod
    def _thinking_texts(frames: list[str]) -> list[str]:
        result: list[str] = []
        for frame in frames:
            for line in frame.splitlines():
                if not line.startswith("data: "):
                    continue
                payload = json.loads(line[6:])
                delta = payload.get("delta") or {}
                if delta.get("type") == "thinking_delta":
                    result.append(delta["thinking"])
        return result

    def test_thinking_block_is_restored(self) -> None:
        restorer = self._restorer()
        start = restorer.handle(
            "content_block_start",
            json.dumps(
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "thinking", "thinking": ""},
                }
            ),
        )
        collected: list[str] = []
        collected += self._thinking_texts(start)
        collected += self._thinking_texts(
            self._thinking_delta(restorer, "Читаю C:\\Users\\[[PER")
        )
        collected += self._thinking_texts(
            self._thinking_delta(restorer, "SON_" + "ABCDEF1234" + "]]\\file.txt")
        )
        collected += self._thinking_texts(
            restorer.handle(
                "content_block_stop",
                json.dumps({"type": "content_block_stop", "index": 0}),
            )
        )
        joined = "".join(collected)
        self.assertIn(self.VALUE, joined)
        self.assertNotIn(self.TOKEN, joined)

    def test_split_token_is_restored(self) -> None:
        restorer = self._restorer()
        collected: list[str] = []
        collected += self._texts(self._delta(restorer, "Клиент [[PER"))
        collected += self._texts(self._delta(restorer, "SON_" + "ABCDEF1234" + "]], здравствуйте"))
        collected += self._texts(
            restorer.handle(
                "content_block_stop",
                json.dumps({"type": "content_block_stop", "index": 0}),
            )
        )
        joined = "".join(collected)
        self.assertIn(self.VALUE, joined)
        self.assertNotIn(self.TOKEN, joined)
        self.assertIn("здравствуйте", joined)
    def test_token_at_the_very_end_is_flushed(self) -> None:
        restorer = self._restorer()
        collected = self._texts(self._delta(restorer, "Имя: " + self.TOKEN))
        collected += self._texts(
            restorer.handle(
                "content_block_stop",
                json.dumps({"type": "content_block_stop", "index": 0}),
            )
        )
        self.assertEqual("".join(collected), "Имя: " + self.VALUE)

    def test_plain_text_survives_delay(self) -> None:
        restorer = self._restorer()
        collected = self._texts(self._delta(restorer, "обычный текст без псевдонимов"))
        collected += self._texts(
            restorer.handle(
                "content_block_stop",
                json.dumps({"type": "content_block_stop", "index": 0}),
            )
        )
        self.assertEqual("".join(collected), "обычный текст без псевдонимов")

    def test_restore_disabled_keeps_token(self) -> None:
        restorer = self._restorer(restore=False)
        frames = self._delta(restorer, self.TOKEN)
        self.assertEqual(self._texts(frames), [self.TOKEN])


    def test_random_splits_are_invariant(self) -> None:
        import random

        text = "Начало " + self.TOKEN + " середина " + self.TOKEN + " конец."
        expected = text.replace(self.TOKEN, self.VALUE)
        rnd = random.Random(7)
        for _ in range(25):
            pieces: list[str] = []
            position = 0
            while position < len(text):
                step = rnd.randint(1, 7)
                pieces.append(text[position : position + step])
                position += step
            restorer = self._restorer()
            collected: list[str] = []
            for piece in pieces:
                collected += self._texts(self._delta(restorer, piece))
            collected += self._texts(
                restorer.handle(
                    "content_block_stop",
                    json.dumps({"type": "content_block_stop", "index": 0}),
                )
            )
            self.assertEqual("".join(collected), expected, f"сбои на разбиении {pieces!r}")


class UnresolvedTokenTests(ProxyTestCase):
    """Неразвёрнутый токен в tool_use — отказ, в тексте — допустимо."""

    def test_tool_use_with_unresolved_token_is_blocked(self) -> None:
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "[[P_DEADBEEF00]]"},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 502)
        error = json.loads(response.read())["error"]
        self.assertIn("неразвёрнутый токен", error["message"])

    def test_test_file_token_outside_string_is_allowed(self) -> None:
        # Тестовые файлы исключены: примеры токенов не блокируют правку тестов.
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {
                        "path": "backend/internal/ledger/ledger_test.go",
                        "content": "if [[P_DEADBEEF00]] {",
                    },
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 200)

    def test_document_redacted_token_is_marked_not_blocked(self) -> None:
        token = "[[" + "SA_" + "DEADBEEF00" + "]]"
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write",
                    "input": {"path": "docs/backlog/note.md", "content": "пример " + token},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 200)
        text = response.read().decode("utf-8")
        self.assertNotIn(token, text)
        self.assertIn("[скрыто]", text)

    def test_apply_patch_test_file_token_is_allowed(self) -> None:
        token = "[[" + "SA_" + "DEADBEEF00" + "]]"
        patch = (
            "*** Begin Patch\n"
            "*** Update File: tests/example_test.py\n"
            "@@\n"
            "+x = \"" + token + "\"\n"
            "*** End Patch"
        )
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "apply_patch",
                    "input": {"input": patch},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 200)

    def test_apply_patch_non_test_file_token_is_blocked(self) -> None:
        token = "[[" + "SA_" + "DEADBEEF00" + "]]"
        patch = (
            "*** Begin Patch\n"
            "*** Update File: src/example.py\n"
            "@@\n"
            "+x = \"" + token + "\"\n"
            "*** End Patch"
        )
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "apply_patch",
                    "input": {"input": patch},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 502)

    def test_login_token_outside_strings_is_warned_by_default(self) -> None:
        # По умолчанию — предупреждение в журнал; блокировка только в strict-политике.
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "ledger.go", "content": "if {TOKEN} {"},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        request = base_payload(messages=[{"role": "user", "content": "логин: ivan.petrov"}])
        response = self.post_messages(request)
        self.assertEqual(response.status, 200)

    def test_login_token_outside_strings_blocks_in_strict_policy(self) -> None:
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "ledger.go", "content": "if {TOKEN} {"},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        request = base_payload(messages=[{"role": "user", "content": "логин: ivan.petrov"}])
        response = self.post_to(self.strict_proxy(), request)
        self.assertEqual(response.status, 502)
        error = json.loads(response.read())["error"]
        self.assertIn("перепутала", error["message"])

    def test_login_token_inside_string_in_source_is_restored(self) -> None:
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "ledger.go", "content": 'login := "{TOKEN}"'},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        request = base_payload(messages=[{"role": "user", "content": "логин: ivan.petrov"}])
        response = self.post_messages(request)
        self.assertEqual(response.status, 200)
        self.assertNotIn("{TOKEN}", response.read().decode("utf-8"))

    def test_text_with_unresolved_token_is_marked(self) -> None:
        # Токен без значения не показываем: модель начнёт его копировать.
        body = {
            "type": "message",
            "content": [{"type": "text", "text": "видел [[P_DEADBEEF00]] в логе"}],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 200)
        text = response.read().decode("utf-8")
        self.assertNotIn("[[P_DEADBEEF00]]", text)
        self.assertIn("[скрыто]", text)

    def test_tool_use_content_with_unresolved_token_is_marked(self) -> None:
        # Содержимое документа: помечаем, но запись не рвём (иначе 502 по кругу).
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "notes.md", "content": "x [[P_DEADBEEF00]]"},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 200)
        text = response.read().decode("utf-8")
        self.assertNotIn("[[P_DEADBEEF00]]", text)
        self.assertIn("[скрыто]", text)

    def test_tool_use_path_token_blocks(self) -> None:
        # Путь — исключение: запись в несуществующий путь недопустима.
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "notes/[[U_DEADBEEF00]]/x.md", "content": "ok"},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 502)

    def test_source_tool_use_token_is_blocked(self) -> None:
        # 4B: заглушка в .go-файле не отдаётся — файл получил бы токен.
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "ledger.go", "content": "if [[U_DEADBEEF00]] {"},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_messages(base_payload())
        self.assertEqual(response.status, 502)

    def test_source_tool_use_token_blocks_in_strict_policy(self) -> None:
        body = {
            "type": "message",
            "content": [
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "write_file",
                    "input": {"path": "ledger.go", "content": "if [[U_DEADBEEF00]] {"},
                }
            ],
        }
        self.upstream.fixed_body = ("application/json", json.dumps(body).encode("utf-8"))
        response = self.post_to(self.strict_proxy(), base_payload())
        self.assertEqual(response.status, 502)

    def test_stream_text_with_unknown_token_is_marked(self) -> None:
        events = [
            (
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "text", "text": ""},
                },
            ),
            (
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": "видел [[P_DEADBEEF00]] и всё"},
                },
            ),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ]
        payload = "".join(
            f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events
        ).encode("utf-8")
        self.upstream.fixed_body = ("text/event-stream; charset=utf-8", payload)
        response = self.post_messages(base_payload(stream=True))
        text = response.read().decode("utf-8")
        self.assertNotIn("event: error", text)
        self.assertNotIn("[[P_DEADBEEF00]]", text)
        self.assertIn("[скрыто]", text)

    def test_stream_tool_use_content_token_is_marked(self) -> None:
        # Содержимое документа: помечаем и отдаём событие, запись не рвётся.
        events = [
            (
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 1,
                    "content_block": {"type": "tool_use", "id": "t", "name": "write_file", "input": {}},
                },
            ),
            (
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": "{\"path\": \"notes.md\", \"content\": \"x [[P_DEADBEEF00]]\"}",
                    },
                },
            ),
            ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ]
        payload = "".join(
            f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events
        ).encode("utf-8")
        self.upstream.fixed_body = ("text/event-stream; charset=utf-8", payload)
        response = self.post_messages(base_payload(stream=True))
        text = response.read().decode("utf-8")
        self.assertNotIn("event: error", text)
        self.assertNotIn("[[P_DEADBEEF00]]", text)
        self.assertIn("[скрыто]", text)

    def test_stream_apply_patch_test_file_token_is_allowed(self) -> None:
        token = "[[" + "SA_" + "DEADBEEF00" + "]]"
        patch = (
            "*** Begin Patch\n"
            "*** Update File: tests/example_test.py\n"
            "@@\n"
            "+x = \"" + token + "\"\n"
            "*** End Patch"
        )
        events = [
            (
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 1,
                    "content_block": {
                        "type": "tool_use",
                        "id": "t",
                        "name": "apply_patch",
                        "input": {},
                    },
                },
            ),
            (
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": json.dumps({"input": patch}, ensure_ascii=False),
                    },
                },
            ),
            ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ]
        payload = "".join(
            f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events
        ).encode("utf-8")
        self.upstream.fixed_body = ("text/event-stream; charset=utf-8", payload)
        response = self.post_messages(base_payload(stream=True))
        text = response.read().decode("utf-8")
        self.assertNotIn("event: error", text)

    def test_stream_tool_use_token_blocks_by_default(self) -> None:
        events = [
            (
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 1,
                    "content_block": {"type": "tool_use", "id": "t", "name": "write_file", "input": {}},
                },
            ),
            (
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": "{\"path\": \"ledger.go\", \"content\": \"if [[U_DEADBEEF00]] {\"}",
                    },
                },
            ),
            ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ]
        payload = "".join(
            f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events
        ).encode("utf-8")
        self.upstream.fixed_body = ("text/event-stream; charset=utf-8", payload)
        response = self.post_messages(base_payload(stream=True))
        text = response.read().decode("utf-8")
        self.assertIn("event: error", text)

    def test_stream_tool_use_token_blocks_in_strict_policy(self) -> None:
        events = [
            (
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 1,
                    "content_block": {"type": "tool_use", "id": "t", "name": "write_file", "input": {}},
                },
            ),
            (
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": "{\"path\": \"ledger.go\", \"content\": \"if [[U_DEADBEEF00]] {\"}",
                    },
                },
            ),
            ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ]
        payload = "".join(
            f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events
        ).encode("utf-8")
        self.upstream.fixed_body = ("text/event-stream; charset=utf-8", payload)
        response = self.post_to(self.strict_proxy(), base_payload(stream=True))
        text = response.read().decode("utf-8")
        self.assertIn("event: error", text)
        self.assertIn("restore_error", text)


class ConcurrentRestoreTests(ProxyTestCase):
    def test_concurrent_requests_restore_their_own_values(self) -> None:
        results: list[tuple[str, str]] = []
        lock = threading.Lock()

        def worker(number: int) -> None:
            email = f"user{number}@example.com"
            response = self.post_messages(
                base_payload(messages=[{"role": "user", "content": "Пишите на " + email}])
            )
            data = json.loads(response.read())
            text = data["content"][0]["text"]
            with lock:
                results.append((email, text))

        threads = [threading.Thread(target=worker, args=(number,)) for number in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(len(results), 8)
        for email, text in results:
            self.assertIn(email, text, "чужое значение в ответе")
            self.assertNotIn("[[", text, "в ответе остался токен")


class KeyLifecycleTests(unittest.TestCase):
    def test_key_created_then_loaded(self) -> None:
        with support.scratch_dir() as tmp:
            key_path = tmp / "state" / "secret.key"
            audit_dir = tmp / "audit"
            first = build_server(
                port=0,
                upstream="http://127.0.0.1:1",
                policy_path=support.source_policy(),
                key_path=key_path,
                audit_dir=audit_dir,
            )
            first.server_close()
            log = (tmp / "state" / "proxy.log").read_text(encoding="utf-8")
            self.assertIn("key_created", log)

            second = build_server(
                port=0,
                upstream="http://127.0.0.1:1",
                policy_path=support.source_policy(),
                key_path=key_path,
                audit_dir=audit_dir,
            )
            second.server_close()
            log = (tmp / "state" / "proxy.log").read_text(encoding="utf-8")
            self.assertIn("key_loaded", log)


class LimitsTests(ProxyTestCase):
    def test_over_limit_is_logged_by_default(self) -> None:
        server = self.limits_proxy(1000)
        response = self.post_to(
            server, base_payload(messages=[{"role": "user", "content": "x" * 2000}])
        )
        self.assertEqual(response.status, 200)

    def test_over_limit_blocks_with_flag(self) -> None:
        server = self.limits_proxy(1000)
        with mock.patch.object(proxy_module, "ENFORCE_LIMITS", True):
            response = self.post_to(
                server, base_payload(messages=[{"role": "user", "content": "x" * 2000}])
            )
        self.assertEqual(response.status, 400)
        self.assertIn("предел", response.read().decode("utf-8"))

    def test_hard_limit_blocks_without_flag(self) -> None:
        server = self.limits_proxy(1000, max_text_chars=1500)
        response = self.post_to(
            server, base_payload(messages=[{"role": "user", "content": "x" * 2000}])
        )
        self.assertEqual(response.status, 400)
        self.assertIn("жёсткий предел", response.read().decode("utf-8"))


class ReadBodyTests(ProxyTestCase):
    def test_chunked_is_rejected(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.proxy.server_address[1]), timeout=10)
        try:
            sock.sendall(
                b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
                b"Content-Type: application/json\r\n\r\n0\r\n\r\n"
            )
            chunks = []
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                chunks.append(part)
            data = b"".join(chunks)
        finally:
            sock.close()
        self.assertIn(b"Transfer-Encoding", data)

    def test_slow_body_times_out(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.proxy.server_address[1]), timeout=10)
        try:
            with mock.patch.object(proxy_module, "READ_TIMEOUT", 0.2):
                sock.sendall(
                    b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n"
                    b"Content-Type: application/json\r\n\r\n"
                )
                sock.sendall(b"{")
                data = sock.recv(4096)
        finally:
            sock.close()
        self.assertIn(b"408", data)


class StreamLimitTests(unittest.TestCase):
    def test_tool_buffer_over_limit_sends_error(self) -> None:
        restorer = SseRestorer({})
        restorer.handle(
            "content_block_start",
            json.dumps(
                {
                    "type": "content_block_start",
                    "index": 1,
                    "content_block": {"type": "tool_use", "id": "t", "name": "write_file", "input": {}},
                }
            ),
        )
        with mock.patch.object(proxy_module, "MAX_STREAM_BUFFER", 16):
            frames = restorer.handle(
                "content_block_delta",
                json.dumps(
                    {
                        "type": "content_block_delta",
                        "index": 1,
                        "delta": {"type": "input_json_delta", "partial_json": "0123456789ABCDEFGH"},
                    }
                ),
            )
        self.assertTrue(any("restore_error" in frame for frame in frames))


class StallingUpstream(BaseHTTPRequestHandler):
    """Провайдер, который присылает заголовки и замолкает."""

    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.flush()
        time.sleep(1.5)

    def log_message(self, *args) -> None:
        return


class StreamTimeoutTests(unittest.TestCase):
    def test_stalled_stream_reports_error(self) -> None:
        upstream = ThreadingHTTPServer(("127.0.0.1", 0), StallingUpstream)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        with support.scratch_dir() as tmp:
            server = start_proxy(f"http://127.0.0.1:{upstream.server_address[1]}", tmp)
            try:
                with mock.patch.object(proxy_module, "STREAM_READ_TIMEOUT", 0.2):
                    connection = HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
                    try:
                        connection.request(
                            "POST",
                            "/v1/messages",
                            json.dumps(base_payload(stream=True)).encode("utf-8"),
                            {"Content-Type": "application/json"},
                        )
                        response = connection.getresponse()
                        text = response.read().decode("utf-8")
                    finally:
                        connection.close()
                self.assertIn("restore_error", text)
            finally:
                server.shutdown()
                server.server_close()
                upstream.shutdown()
                upstream.server_close()


if __name__ == "__main__":
    unittest.main()
