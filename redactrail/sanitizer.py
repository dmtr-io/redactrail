"""Санитайзер запроса Anthropic Messages: маскировка, блокировки, таблица разворота.

Модуль обходит payload по явной схеме и решает три задачи:

1. **Маскировать** свободный текст и аргументы инструментов, собрав таблицу
   «токен → исходное значение» на время запроса (её использует `proxy.py` в M3,
   чтобы развернуть `tool_use` в ответе).
2. **Блокировать** то, что политика запрещает отправлять: секреты, пометки,
   вложения, неизвестные поля и типы блоков, а также `thinking` с находками —
   подпись блока не переживёт переписывания текста.
3. **Не трогать** служебные поля: `cache_control`, схемы инструментов (кроме
   описаний), идентификаторы инструментов и моделей. Иначе ломается кеш промпта
   DSH и вызовы инструментов.

Всё, что не описано схемой, блокируется. Списки разрешённого живут в
`policy.json` → `request`, чтобы новое поле API можно было разрешить без правки
кода.

Значения в таблице хранятся с исходным типом: число, замаскированное в
`tool_use.input`, вернётся числом, а не строкой.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from . import entities, scan
from .detections import Finding, apply_mask
from .policy import Policy
from .pseudonym import PREFIXES, Pseudonymizer

#: Подсказка человеку в тексте ошибки: что именно сделать.
HINTS: dict[str, str] = {
    "private_key": "удалите приватный ключ из контекста",
    "secret_token": "удалите токен из контекста",
    "secret_assign": "удалите пароль или ключ из контекста",
    "marker": "у документа пометка конфиденциальности — работайте с копией без неё",
    "blob": "в контексте двоичные или закодированные данные",
    "image": "изображения и вложения не отправляются",
    "document": "изображения и вложения не отправляются",
    "thinking": "в блоке размышлений найдены персональные данные — начните новый чат",
    "unknown_block": "неизвестный тип контент-блока",
    "unknown_field": "неизвестное поле или ключ в запросе",
    "oversize": "слишком длинный блок текста",
    "number": "числовой аргумент похож на персональные данные",
}

#: Префиксы токенов секретов: такие токены не разворачиваются, даже если попали
#: в таблицу (защита в глубину; в норме их там нет).
_REDACTED_PREFIXES = tuple(
    f"[[{PREFIXES[klass]}_" for klass in sorted(scan.REDACTED_CLASSES)
)


BLOCK_KEYS = frozenset({"private_key", "secret_token", "secret_assign", "marker", "blob"})


class BlockedRequest(Exception):
    """Запрос не должен уходить провайдеру."""

    def __init__(
        self,
        klass: str,
        where: str,
        finding: Finding | None = None,
        note: str = "",
    ) -> None:
        self.klass = klass
        self.where = where
        self.finding = finding
        hint = HINTS.get(klass, "")
        text = f"заблокировано: {klass} ({where})"
        if hint:
            text += f"; {hint}"
        if note:
            text += f"; {note}"
        super().__init__(text)

    def as_message(self) -> str:
        return f"[redactrail] {self}"


@dataclass(frozen=True)
class BlockEvent:
    """Событие для фонового ревью. Живёт в памяти, на диск значения не пишутся."""

    klass: str
    where: str
    value: str
    value_hash: str
    length: int
    window: str

    @classmethod
    def build(
        cls,
        text: str,
        finding: Finding,
        where: str,
        window: str,
        digest: Callable[[str, str], str] | None = None,
    ) -> "BlockEvent":
        if digest is None:
            value_hash = hashlib.sha256(finding.value.encode("utf-8")).hexdigest()[:16]
        else:
            value_hash = digest(finding.klass, finding.value)
        return cls(
            klass=finding.klass,
            where=where,
            value=finding.value,
            value_hash=value_hash,
            length=len(finding.value),
            window=window,
        )


@dataclass
class SanitizeResult:
    payload: dict
    table: dict[str, Any] = field(default_factory=dict)
    findings: int = 0
    classes: dict[str, int] = field(default_factory=dict)
    #: Токены по классам: стабильные псевдонимы значений. По ним видно, сколько
    #: **разных** значений замаскировано, а не сколько раз сработало правило.
    tokens: dict[str, set[str]] = field(default_factory=dict)
    #: Сколько `user`-значений в коде пропущено как идентификаторы (V2).
    skipped_user: int = 0
    #: Безопасные сэмплы пропусков: место, HMAC-хеш и длина (без значений).
    skipped_samples: list[dict] = field(default_factory=list)


#: Расширения исходников: содержимое такого tool_use — код, а не проза.
_CODE_SUFFIXES = (
    ".go", ".py", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
    ".java", ".cs", ".rs", ".c", ".h",
    ".cpp", ".hpp", ".rb", ".php", ".kt", ".swift", ".sql", ".sh", ".ps1", ".lua",
)

#: Заголовки файлов в аргументе `apply_patch`: отдельного поля `path` у него нет.
_PATCH_FILE = re.compile(
    r"^\*\*\* (?:Update|Add|Delete) File: ([^\r\n]+?)\s*$", re.MULTILINE
)
_PATCH_MOVE = re.compile(r"^\*\*\* Move to: ([^\r\n]+?)\s*$", re.MULTILINE)


def _patch_paths(text: str) -> tuple[str, ...]:
    """Пути, которые меняет `apply_patch`, из заголовков его текста."""
    if "*** Begin Patch" not in text:
        return ()
    paths = [match.group(1).strip() for match in _PATCH_FILE.finditer(text)]
    paths += [match.group(1).strip() for match in _PATCH_MOVE.finditer(text)]
    return tuple(path for path in paths if path)


def _tool_paths(value: Any) -> tuple[str, ...]:
    """Все пути файлов, которых касается `tool_use.input`."""
    if not isinstance(value, Mapping):
        return ()
    paths: list[str] = []
    for key in ("path", "file_path", "filename", "file"):
        page = value.get(key)
        if isinstance(page, str) and page:
            paths.append(page)
    if paths:
        return tuple(paths)
    patch = value.get("input")
    if isinstance(patch, str):
        return _patch_paths(patch)
    return ()


def _is_source_input(value: Any) -> bool:
    """В tool_use есть путь к файлу исходника — содержимое маскируем как код."""
    return any(path.casefold().endswith(_CODE_SUFFIXES) for path in _tool_paths(value))


#: Токен логина в тексте ответа: короткий `U` и старый `USER` (совместимость).
_LOGIN_TOKEN = re.compile(r"\[\[(?:USER|U)_[0-9A-F]{10}\]\]")


def is_source_input(value: Any) -> bool:
    """Публичная обёртка: tool_use пишет файл-исходник."""
    return _is_source_input(value)


def _source_path(value: Any) -> str:
    paths = _tool_paths(value)
    return paths[0] if paths else ""


def is_test_path(path: str) -> bool:
    """Тестовые файлы: литералы-примеры токенов в них допустимы."""
    low = path.replace("\\", "/").lower()
    name = low.rsplit("/", 1)[-1]
    if "/tests/" in low or low.startswith("tests/"):
        return True
    return (
        name.startswith("test_")
        or name.endswith("_test.go")
        or name.endswith("_test.py")
        or name.endswith("_test.rs")
        or name.endswith(
            (
                ".test.js", ".test.jsx", ".test.mjs", ".test.cjs",
                ".test.ts", ".test.tsx", ".test.mts", ".test.cts",
                ".spec.js", ".spec.jsx", ".spec.mjs", ".spec.cjs",
                ".spec.ts", ".spec.tsx", ".spec.mts", ".spec.cts",
            )
        )
    )


def _is_test_input(value: Any) -> bool:
    """Все затрагиваемые файлы — тесты: только тогда действуют поблажки."""
    paths = _tool_paths(value)
    return bool(paths) and all(is_test_path(path) for path in paths)


def is_protected_source(value: Any) -> bool:
    """Файл-исходник, где заглушка вне строки — порча кода (не тест)."""
    return _is_source_input(value) and not _is_test_input(value)


_ASSIGNMENT_KEY = re.compile(r"(?i)^(?:password|passwd|pwd|пароль)\b")
_SYNTHETIC_TOKEN_MARKERS = (
    "wrong", "test", "fake", "dummy", "example", "sample",
    "placeholder", "invalid", "mock", "demo", "unit-",
)


def _synthetic_secret_token(value: str) -> bool:
    """Токен-заглушка с очевидной меткой (`wrong`, `test`, `unit-`, …)."""
    low = value.casefold()
    return any(marker in low for marker in _SYNTHETIC_TOKEN_MARKERS)


_PASSWORD_MATCH = re.compile(
    r"(?is)^\s*(?:password|passwd|pwd|пароль)\b[ \t]*[:=][ \t]*[\"']?(.*?)[\"']?\s*$"
)
_ASSIGNMENT_TAIL = re.compile(
    r"(?i)[a-z0-9_.-]{0,40}?(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|"
    r"client[_-]?secret|auth[_-]?key|auth[_-]?token|token|secret|password|passwd|pwd|пароль)"
    r"[ \t]*[:=][ \t]*[\"']?$"
)
_PROSE_WORD = re.compile(r"[A-Za-zА-Яа-яЁё]+")
_CODE_WORDS = frozenset(
    {
        "const", "let", "var", "export", "default", "public", "private", "protected",
        "static", "readonly", "final", "val", "def", "local", "set", "global",
        "declare", "my", "our", "async", "await", "return", "function", "class",
        "new", "using", "import", "from", "package", "func", "type", "struct",
    }
)


def _synthetic_secret_assign(finding: Finding) -> bool:
    """Присваивание заведомо учебного значения с меткой (`test`, `wrong`, …)."""
    match = _PASSWORD_MATCH.match(finding.value)
    value = match.group(1) if match else finding.value.strip("\"'`")
    return bool(value) and _synthetic_secret_token(value)


def _line_prefix(text: str, position: int) -> str:
    return text[text.rfind("\n", 0, position) + 1:position]


def _prose_before_key(prefix: str) -> bool:
    """Перед словом-ключом идёт обычный текст, а не объявление или синтаксис кода."""
    raw = prefix.rstrip()
    if not raw:
        return False
    stripped = raw
    opening = "«„“\"'`([{<"
    while stripped and stripped[-1] in opening:
        stripped = stripped[:-1].rstrip()
    if not stripped:
        return False
    if stripped[-1] in ">»”":
        return True
    if stripped == raw and not prefix[-1].isspace():
        return False
    words = _PROSE_WORD.findall(stripped)
    if not words or words[-1].casefold() in _CODE_WORDS:
        return False
    return True


def _prose_secret_assign(text: str, finding: Finding) -> bool:
    """Прозаическая фраза со словом «пароль», а не присваивание в коде или конфиге.

    В JSX-тексте, Markdown и обычном сообщении модель может написать
    «Временный пароль: …» как часть предложения. Это не литерал конфигурации:
    в исходящем запросе значение маскируется, но правку и историю не блокирует.
    Присваивание в начале строки, после `const`/`let`/… или в объекте остаётся
    настоящим секретом.
    """
    prefix = _line_prefix(text, finding.start)
    if _PASSWORD_MATCH.match(finding.value):
        before_key = prefix
    else:
        tail = _ASSIGNMENT_TAIL.search(prefix)
        if tail is None:
            return False
        before_key = prefix[: tail.start()]
    return _prose_before_key(before_key)


def _synthetic_pem(value: str) -> bool:
    """PEM-заглушка: длинные повторы или слишком бедный алфавит тела ключа."""
    normalized = value.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\r", "\n")
    lines = [line.strip() for line in normalized.splitlines()]
    body = "".join(
        line for line in lines[1:] if line and not line.startswith("-----") and ":" not in line
    )
    payload = "".join(body.split())
    if len(payload) < 16:
        return False
    if len(set(payload)) <= 8:
        return True
    run = 1
    best = 1
    for index in range(1, len(payload)):
        if payload[index] == payload[index - 1]:
            run += 1
            best = max(best, run)
        else:
            run = 1
    return best >= 16


def _quoted_span(text: str, position: int) -> tuple[int, int, str] | None:
    """Границы строкового литерала на этой строке, внутри которого стоит позиция."""
    line_start = text.rfind("\n", 0, position) + 1
    line_end = text.find("\n", position)
    if line_end == -1:
        line_end = len(text)
    quote = ""
    opened = -1
    escaped = False
    index = line_start
    while index < line_end:
        char = text[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                if opened < position < index:
                    return opened, index, quote
                quote = ""
        elif char in ("'", '"', "`"):
            quote = char
            opened = index
        index += 1
    return None


def _secret_example(text: str, finding: Finding) -> bool:
    """Литерал-пример в кавычках или fenced-коде: маскируем, но не блокируем чат.

    Настоящий секрет в присваивании вне кавычек (`api_key = "..."` в конфиге
    или `$token='...'` в команде) по-прежнему блокируется. Если же ключ и
    значение целиком лежат внутри строки (`"dbPassword=hunter2"`) или весь
    фрагмент — пример в ```-блоке документации, это тестовая фикстура.
    """
    if finding.klass not in scan.REDACTED_CLASSES:
        return False
    if entities.inside_fence(text, finding.start):
        return True
    if finding.klass == "secret_assign":
        if _synthetic_secret_assign(finding) or _prose_secret_assign(text, finding):
            return True
    if finding.klass == "private_key":
        return _synthetic_pem(finding.value)
    span = _quoted_span(text, finding.start)
    if span is None:
        return False
    if finding.klass == "secret_token":
        return _synthetic_secret_token(finding.value)
    opened = span[0]
    if _ASSIGNMENT_KEY.match(text[finding.start:finding.end]):
        return True
    between = text[opened + 1:finding.start]
    return "=" in between or ":" in between


def login_tokens_outside(value: Any) -> bool:
    """Токен логина вне строкового литерала: в коде это подмена идентификатора."""
    if isinstance(value, str):
        for match in _LOGIN_TOKEN.finditer(value):
            if not entities.inside_string(value, match.start()):
                return True
        return False
    if isinstance(value, Mapping):
        return any(login_tokens_outside(item) for item in value.values())
    if isinstance(value, list):
        return any(login_tokens_outside(item) for item in value)
    return False


def suspicious_login_tokens(value: Any) -> bool:
    """По полному JSON ответа: tool_use пишет исходник и содержит токен вне строки."""
    if isinstance(value, Mapping):
        if value.get("type") == "tool_use":
            input_value = value.get("input")
            return is_protected_source(input_value) and login_tokens_outside(input_value)
        return any(suspicious_login_tokens(item) for item in value.values())
    if isinstance(value, list):
        return any(suspicious_login_tokens(item) for item in value)
    return False


#: Предел вложенности структур в запросе: глубже — блокировка (fail-closed).
MAX_INPUT_DEPTH = 64


class Sanitizer:
    """Обход payload и решение по каждому блоку."""

    def __init__(
        self,
        policy: Policy,
        pseudonymizer: Pseudonymizer,
        on_block: Callable[[BlockEvent], None] | None = None,
    ) -> None:
        self.policy = policy
        self.pseudonymizer = pseudonymizer
        self.on_block = on_block
        self._table: dict[str, Any] = {}
        self._count = 0
        #: Суммарная длина текста, прошедшего маскирование (для limits).
        self.text_chars = 0
        self._classes: dict[str, int] = {}
        self._tokens: dict[str, set[str]] = {}
        self._strict = policy.mode == "strict"
        #: Внутри tool_result содержимое — код: селекторы не логины.
        self._tool_result_depth = 0

    # --- вход ---------------------------------------------------------

    def sanitize(self, payload: Mapping[str, Any]) -> SanitizeResult:
        """Вернуть очищенную копию payload и таблицу «токен → значение»."""
        self._table = {}
        self._count = 0
        self._classes = {}
        self.text_chars = 0
        self._tokens = {}
        self._stats = {"user_skipped": 0}
        self._skips: list[dict] = []
        if self.policy.mode == "off":
            return SanitizeResult(dict(payload), {}, 0)
        if not isinstance(payload, Mapping):
            raise BlockedRequest("unknown_field", "тело запроса: ожидался объект")
        result = self._request(payload)
        return SanitizeResult(
            result,
            dict(self._table),
            self._count,
            dict(self._classes),
            {klass: set(tokens) for klass, tokens in self._tokens.items()},
            skipped_user=self._stats["user_skipped"],
            skipped_samples=list(self._skips),
        )

    # --- верхний уровень ----------------------------------------------

    def _request(self, payload: Mapping[str, Any]) -> dict:
        allowed = self.policy.request.allowed_fields
        for key in payload:
            if key not in allowed:
                raise BlockedRequest("unknown_field", f"поле {key!r}")
        result: dict[str, Any] = {}
        for key, value in payload.items():
            result[key] = self._dispatch_field(key, value)
        return result

    def _dispatch_field(self, key: str, value: Any) -> Any:
        handler = self._FIELD_HANDLERS.get(key)
        if handler is not None:
            return handler(self, value)
        return value

    # --- поля запроса -------------------------------------------------

    def _field_messages(self, value: Any) -> list:
        if not isinstance(value, list):
            raise BlockedRequest("unknown_field", "messages: ожидался список")
        allowed_roles = self.policy.request.allowed_roles
        result: list[dict] = []
        for index, message in enumerate(value):
            where = f"messages[{index}]"
            if not isinstance(message, Mapping):
                raise BlockedRequest("unknown_field", f"{where}: ожидался объект")
            extra = set(message) - {"role", "content"}
            if extra:
                raise BlockedRequest("unknown_field", f"{where}: ключ {sorted(extra)[0]!r}")
            role = message.get("role")
            if role not in allowed_roles:
                raise BlockedRequest("unknown_field", f"{where}: роль {role!r}")
            content = message.get("content")
            if isinstance(content, str):
                result.append({"role": role, "content": self._mask_text(content, where)})
            elif isinstance(content, list):
                blocks = [
                    self._block(block, f"{where}[{position}]")
                    for position, block in enumerate(content)
                ]
                result.append({"role": role, "content": blocks})
            else:
                raise BlockedRequest("unknown_field", f"{where}: content")
        return result

    def _field_system(self, value: Any) -> Any:
        if isinstance(value, str):
            return self._mask_text(value, "system")
        if isinstance(value, list):
            blocks: list[dict] = []
            for index, block in enumerate(value):
                where = f"system[{index}]"
                if not isinstance(block, Mapping) or block.get("type") != "text":
                    raise BlockedRequest("unknown_block", where)
                blocks.append(self._block(block, where, only=("text",)))
            return blocks
        raise BlockedRequest("unknown_field", "system: ожидалась строка или список")

    def _field_tools(self, value: Any) -> list:
        if not isinstance(value, list):
            raise BlockedRequest("unknown_field", "tools: ожидался список")
        result: list[dict] = []
        for index, tool in enumerate(value):
            where = f"tools[{index}]"
            if not isinstance(tool, Mapping):
                raise BlockedRequest("unknown_field", where)
            extra = set(tool) - {"name", "description", "input_schema", "cache_control", "type", "strict", "defer_loading"}
            if extra:
                raise BlockedRequest("unknown_field", f"{where}: ключ {sorted(extra)[0]!r}")
            item = dict(tool)
            if "name" in item:
                item["name"] = self._identifier(item["name"], f"{where}.name")
            if "description" in item:
                item["description"] = self._mask_text(str(item["description"]), f"{where}.description")
            if "input_schema" in item:
                item["input_schema"] = self._schema(item["input_schema"], f"{where}.input_schema")
            result.append(item)
        return result

    def _field_tool_choice(self, value: Any) -> Any:
        return self._identifiers(value, "tool_choice")

    def _field_metadata(self, value: Any) -> Any:
        if not isinstance(value, Mapping):
            raise BlockedRequest("unknown_field", "metadata: ожидался объект")
        result: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(item, str):
                result[key] = self._mask_text(item, f"metadata.{key}")
            elif isinstance(item, (int, float, bool)) or item is None:
                result[key] = item
            else:
                raise BlockedRequest("unknown_field", f"metadata.{key}")
        return result

    def _field_stop_sequences(self, value: Any) -> list:
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise BlockedRequest("unknown_field", "stop_sequences: ожидался список строк")
        return [self._mask_text(item, "stop_sequences") for item in value]

    def _field_thinking(self, value: Any) -> Any:
        return self._identifiers(value, "thinking")

    def _field_output_config(self, value: Any) -> Any:
        # {'effort': 'low' | 'high' | 'max'} — перечисление, свободного текста нет.
        return self._identifiers(value, "output_config")

    def _field_output_format(self, value: Any) -> Any:
        return self._schema(value, "output_format")

    def _field_container(self, value: Any) -> Any:
        return self._identifiers(value, "container")

    _FIELD_HANDLERS: dict[str, Callable[["Sanitizer", Any], Any]] = {
        "messages": _field_messages,
        "system": _field_system,
        "tools": _field_tools,
        "tool_choice": _field_tool_choice,
        "metadata": _field_metadata,
        "stop_sequences": _field_stop_sequences,
        "thinking": _field_thinking,
        "output_config": _field_output_config,
        "output_format": _field_output_format,
        "container": _field_container,
    }

    # --- контент-блоки ------------------------------------------------

    def _block(self, block: Any, where: str, only: Sequence[str] | None = None) -> dict:
        if not isinstance(block, Mapping):
            raise BlockedRequest("unknown_block", f"{where}: ожидался объект")
        block_type = block.get("type")
        request = self.policy.request
        if block_type in ("image", "document") and self.policy.action_for(str(block_type)) == "allow":
            # Фильтр вложений выключен в админке: блок идёт как есть.
            return dict(block)
        if block_type in request.blocked_block_types:
            raise BlockedRequest(str(block_type), where)
        if block_type not in request.allowed_block_types:
            raise BlockedRequest("unknown_block", f"{where}: тип {block_type!r}")
        if only is not None and block_type not in only:
            raise BlockedRequest("unknown_block", f"{where}: тип {block_type!r}")
        handler = self._BLOCK_HANDLERS.get(str(block_type))
        if handler is None:
            raise BlockedRequest("unknown_block", f"{where}: тип {block_type!r}")
        return handler(self, dict(block), where)

    def _block_text(self, block: dict, where: str) -> dict:
        self._allow_keys(block, {"type", "text", "cache_control", "citations"}, where)
        if not isinstance(block.get("text"), str):
            raise BlockedRequest("unknown_block", f"{where}: text")
        block["text"] = self._mask_text(block["text"], where)
        return block

    def _block_thinking(self, block: dict, where: str) -> dict:
        """Блок размышлений: маскируется как текст, если политика так велит.

        Живой прогон показал, что «блокировать thinking» делает сессию
        нерабочей: DSH пересылает прежние размышления в каждом запросе, и одно
        упоминание имени замораживает чат навсегда. По умолчанию поэтому
        маскируем текст, оставляя подпись как есть; секреты в размышлениях
        по-прежнему блокируются. Если провайдер отвергнет изменённый thinking
        из-за подписи, действие переключается в `policy.json`:
        `actions.thinking = "block"` (как было) или `"allow"`.
        """
        self._allow_keys(block, {"type", "thinking", "signature", "cache_control"}, where)
        thinking = block.get("thinking")
        if not isinstance(thinking, str):
            raise BlockedRequest("unknown_block", f"{where}: thinking")
        findings = scan.detect(thinking, self.policy)
        if not findings:
            return block

        action = self.policy.action_for("thinking")
        blocking = [finding for finding in findings if self.policy.is_block(finding.klass)]
        for finding in blocking:
            self._notify(thinking, finding, where)
            if self._strict:
                raise BlockedRequest(finding.klass, where, finding)
        if action == "block":
            finding = findings[0]
            self._notify(thinking, finding, where)
            if self._strict:
                raise BlockedRequest("thinking", where, finding)
            return block
        if action == "allow":
            return block

        maskable = [finding for finding in findings if not self.policy.is_block(finding.klass)]
        if maskable:
            self._count += len(maskable)
            for finding in maskable:
                self._count_class(finding.klass)
            block["thinking"] = apply_mask(thinking, maskable, self._token)
        return block

    def _block_redacted_thinking(self, block: dict, where: str) -> dict:
        self._allow_keys(block, {"type", "data"}, where)
        return block

    def _block_tool_reference(self, block: dict, where: str) -> dict:
        """`tool_addition` / `tool_removal`: активация объявленного инструмента по имени."""
        self._allow_keys(block, {"type", "tool", "cache_control"}, where)
        tool = block.get("tool")
        if not isinstance(tool, Mapping):
            raise BlockedRequest("unknown_block", f"{where}: tool")
        self._allow_keys(tool, {"type", "name"}, f"{where}.tool")
        if tool.get("type") != "tool_reference":
            raise BlockedRequest("unknown_block", f"{where}: тип ссылки {tool.get('type')!r}")
        if "name" in tool:
            self._identifier(tool["name"], f"{where}.tool.name")
        return block

    def _block_tool_use(self, block: dict, where: str) -> dict:
        self._allow_keys(block, {"type", "id", "name", "input", "cache_control"}, where)
        if "id" in block:
            block["id"] = self._identifier(block["id"], f"{where}.id")
        if "name" in block:
            block["name"] = self._identifier(block["name"], f"{where}.name")
        if "input" in block:
            # Содержимое файла исходника — код: селекторы в нём не логины.
            input_value = block["input"]
            code = True if _is_source_input(input_value) else None
            # В тестовых файлах литералы-примеры секретов допустимы: в исходящем
            # запросе маскируем их, но не блокируем чат из-за истории tool_use.
            block_redacted = not _is_test_input(input_value)
            block["input"] = self._input_value(
                input_value,
                f"{where}.input",
                code=code,
                block_redacted=block_redacted,
            )
        return block

    def _block_tool_result(self, block: dict, where: str) -> dict:
        self._allow_keys(block, {"type", "tool_use_id", "content", "is_error", "cache_control"}, where)
        if "tool_use_id" in block:
            block["tool_use_id"] = self._identifier(block["tool_use_id"], f"{where}.tool_use_id")
        content = block.get("content")
        if isinstance(content, str):
            block["content"] = self._mask_text(content, where, code=True)
        elif isinstance(content, list):
            self._tool_result_depth += 1
            try:
                block["content"] = [
                    self._block(item, f"{where}[{index}]")
                    for index, item in enumerate(content)
                ]
            finally:
                self._tool_result_depth -= 1
        elif content is not None:
            raise BlockedRequest("unknown_field", f"{where}: content")
        return block

    _BLOCK_HANDLERS: dict[str, Callable[["Sanitizer", dict, str], dict]] = {
        "text": _block_text,
        "thinking": _block_thinking,
        "redacted_thinking": _block_redacted_thinking,
        "tool_addition": _block_tool_reference,
        "tool_removal": _block_tool_reference,
        "tool_use": _block_tool_use,
        "tool_result": _block_tool_result,
    }

    def _allow_keys(self, block: Mapping[str, Any], keys: set[str], where: str) -> None:
        extra = set(block) - keys
        if extra:
            raise BlockedRequest("unknown_field", f"{where}: ключ {sorted(extra)[0]!r}")

    # --- значения -----------------------------------------------------

    def _input_value(
        self,
        value: Any,
        where: str,
        code: bool | None = None,
        depth: int = 0,
        block_redacted: bool = False,
    ) -> Any:
        if depth > MAX_INPUT_DEPTH:
            raise BlockedRequest("unknown_field", f"{where}: слишком глубокая вложенность")
        if isinstance(value, str):
            return self._mask_text(
                value, where, code=code, block_redacted=block_redacted
            )
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, (int, float)):
            return self._mask_number(value, where)
        if isinstance(value, list):
            return [
                self._input_value(
                    item,
                    where,
                    code=code,
                    depth=depth + 1,
                    block_redacted=block_redacted,
                )
                for item in value
            ]
        if isinstance(value, Mapping):
            return {
                str(key): self._input_value(
                    item,
                    f"{where}.{key}",
                    code=code,
                    depth=depth + 1,
                    block_redacted=block_redacted,
                )
                for key, item in value.items()
            }
        raise BlockedRequest("unknown_field", f"{where}: тип {type(value).__name__}")

    def _mask_text(
        self,
        text: str,
        where: str,
        code: bool | None = None,
        block_redacted: bool = False,
    ) -> str:
        self.text_chars += len(text)
        if code is None:
            code = self._tool_result_depth > 0 or scan.looks_like_code(text)
        skips: list[str] = []
        findings = scan.detect(text, self.policy, code=code, stats=self._stats, skips=skips)
        for value in skips:
            if len(self._skips) >= 10:
                break
            self._skips.append(
                {
                    "where": where,
                    "hash": self.pseudonymizer.value_hash("user", value),
                    "length": len(value),
                }
            )
        for finding in findings:
            if self.policy.is_block(finding.klass):
                self._notify(text, finding, where)
                if self._strict:
                    raise BlockedRequest(finding.klass, where, finding)
        if block_redacted:
            redacted = [
                finding
                for finding in findings
                if finding.klass in scan.REDACTED_CLASSES
                and not _secret_example(text, finding)
            ]
            if redacted:
                finding = redacted[0]
                self._notify(text, finding, where)
                if self._strict:
                    raise BlockedRequest(
                        finding.klass,
                        where,
                        finding,
                        note=(
                            "секрет уже в истории — начните новый чат, удалите "
                            "его из контекста или почините историю: "
                            "python -m redactrail.repair --session <файл> --redact-secrets"
                        ),
                    )
        maskable = [f for f in findings if not self.policy.is_block(f.klass)]
        if not maskable:
            return text
        self._count += len(maskable)
        return apply_mask(text, maskable, self._token)

    def _mask_number(self, value: int | float, where: str) -> Any:
        text = repr(value) if isinstance(value, float) else str(value)
        findings = scan.detect(text, self.policy)
        if not findings and text.isdigit() and len(text) == 11 and text[0] in "78":
            # В числовом поле телефон приходит без «+» и без пробелов: 79991234567.
            findings = [Finding(0, len(text), "phone", text)]
        if not findings:
            return value
        blocking = [f for f in findings if self.policy.is_block(f.klass)]
        if blocking:
            self._notify(text, blocking[0], where)
            if self._strict:
                raise BlockedRequest(blocking[0].klass, where, blocking[0])
            return value
        covered = sum(finding.length for finding in findings)
        if covered < len(text):
            # Часть числа похожа на ПДн: разрывать число на токен и хвост нельзя.
            self._notify(text, findings[0], where)
            if self._strict:
                raise BlockedRequest("number", where, findings[0])
            return value
        token = self.pseudonymizer.token(findings[0].klass, text)
        self._table[token] = value
        self._count += len(findings)
        self._count_class(findings[0].klass, len(findings))
        self._track_token(findings[0].klass, token)
        return token

    def _count_class(self, klass: str, amount: int = 1) -> None:
        self._classes[klass] = self._classes.get(klass, 0) + amount

    def _track_token(self, klass: str, token: str) -> None:
        """Запомнить токен: одинаковые псевдонимы означают одно и то же значение."""
        self._tokens.setdefault(klass, set()).add(token)

    def _token(self, finding: Finding) -> str:
        token = self.pseudonymizer.token(finding.klass, finding.value)
        if finding.klass not in scan.REDACTED_CLASSES:
            self._table[token] = finding.value
        self._count_class(finding.klass)
        self._track_token(finding.klass, token)
        return token

    # --- служебные структуры -----------------------------------------

    def _schema(self, value: Any, where: str) -> Any:
        """Схема JSON: маскируются только человекочитаемые описания."""
        if isinstance(value, Mapping):
            return {
                str(key): (
                    self._mask_text(item, f"{where}.{key}")
                    if key in ("description", "title") and isinstance(item, str)
                    else self._schema(item, f"{where}.{key}")
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self._schema(item, where) for item in value]
        if isinstance(value, str):
            self._check_only(value, where)
        return value

    def _identifier(self, value: Any, where: str) -> Any:
        if isinstance(value, str):
            self._check_only(value, where)
        return value

    def _identifiers(self, value: Any, where: str) -> Any:
        """Идентификаторы и настройки: не маскируем, но секреты не пропускаем."""
        if isinstance(value, str):
            self._check_only(value, where)
            return value
        if isinstance(value, Mapping):
            return {key: self._identifiers(item, f"{where}.{key}") for key, item in value.items()}
        if isinstance(value, list):
            return [self._identifiers(item, where) for item in value]
        return value

    def _check_only(self, text: str, where: str) -> None:
        for finding in scan.detect(text, self.policy):
            if self.policy.is_block(finding.klass):
                self._notify(text, finding, where)
                if self._strict:
                    raise BlockedRequest(finding.klass, where, finding)

    # --- события ревью -------------------------------------------------

    def _notify(self, text: str, finding: Finding, where: str) -> None:
        if self.on_block is None:
            return
        self.on_block(
            BlockEvent.build(
                text, finding, where, self._window(text, finding), digest=self.pseudonymizer.value_hash
            )
        )

    def _window(self, text: str, finding: Finding, radius: int = 200) -> str:
        """Окно вокруг находки: остальные находки заменены классами, спорная — как есть."""
        start = max(0, finding.start - radius)
        end = min(len(text), finding.end + radius)
        piece = text[start:end]
        pieces: list[str] = []
        cursor = 0
        for local in scan.detect(piece, self.policy):
            if local.start == finding.start - start and local.end == finding.end - start:
                continue
            pieces.append(piece[cursor : local.start])
            pieces.append(f"<{local.klass}>")
            cursor = local.end
        pieces.append(piece[cursor:])
        return "".join(pieces)


def restore_tokens(text: str, table: Mapping[str, Any]) -> str:
    """Развернуть известные токены в строке. Нужно только для аргументов `tool_use`."""
    if not table:
        return text
    for token, value in table.items():
        if token in text and not token.startswith(_REDACTED_PREFIXES):
            text = text.replace(token, str(value))
    return text


def restore_json(
    value: Any,
    table: Mapping[str, Any],
    depth: int = 0,
    *,
    text: bool = True,
    tool_use: bool = True,
    marker: str | None = None,
) -> Any:
    """Развернуть токены в разобранном JSON с сохранением типов.

    Если строковое значение целиком является токеном, подставляется исходное
    значение как есть — число остаётся числом. Если токен лишь часть строки
    (путь `[[USER_…]]/file.txt`), подставляется текстовое представление.
    ``text``/``tool_use`` — политика `restore`: выключенный раздел не трогаем.
    ``marker`` — заменить оставшиеся (неразвёрнутые) токены пометкой.
    """
    if depth > MAX_INPUT_DEPTH:
        return value
    if not table:
        return mark_json(value, marker) if marker is not None else value
    if isinstance(value, str):
        if value in table and not value.startswith(_REDACTED_PREFIXES):
            original = table[value]
            if not isinstance(original, str):
                return original
            value = original
        else:
            for token, original in table.items():
                if token in value and not token.startswith(_REDACTED_PREFIXES):
                    value = value.replace(token, str(original))
        if marker is not None:
            value = mark_unresolved(value, marker)
        return value
    if isinstance(value, list):
        return [
            restore_json(item, table, depth + 1, text=text, tool_use=tool_use, marker=marker)
            for item in value
        ]
    if isinstance(value, Mapping):
        kind = value.get("type")
        if kind in ("text", "thinking") and not text:
            return value
        if kind == "tool_use" and not tool_use:
            return value
        return {
            key: restore_json(
                item, table, depth + 1, text=text, tool_use=tool_use, marker=marker
            )
            for key, item in value.items()
        }
    return value


_UNRESOLVED = re.compile(r"\[\[[A-Z]+_[0-9A-F]{10}\]\]")

#: Тот же псевдоним с потерянным символом: модель иногда переписывает токен
#: короче на hex-цифру, и он уже не совпадает с таблицей запроса.
_UNRESOLVED_LOOSE = re.compile(r"\[\[[A-Z]{1,4}_[0-9A-F]{6,12}\]\]")

#: Публичный шаблон псевдонима (в том числе испорченного) для инструментов починки.
UNRESOLVED_TOKEN_PATTERN = _UNRESOLVED_LOOSE

#: Чем заменяется псевдоним, значение которого не удалось найти. В чат токен
#: попадать не должен: модель начинает его копировать, и история отравляется.
UNRESOLVED_MARKER = "[скрыто]"

#: Ключи аргументов инструмента, где неразвёрнутый токен — это путь или имя файла.
_PATH_KEYS = frozenset(
    {
        "path", "file_path", "filepath", "filename", "file", "cwd",
        "directory", "dest", "destination", "source", "target",
    }
)


def unresolved_tokens(text: str) -> int:
    """Сколько токенов осталось неразвёрнутыми: их значений не было в таблице."""
    return len(_UNRESOLVED_LOOSE.findall(text))


def mark_unresolved(text: str, marker: str = UNRESOLVED_MARKER) -> str:
    """Заменить неразвёрнутые токены пометкой."""
    return _UNRESOLVED_LOOSE.sub(marker, text)


def mark_json(value: Any, marker: str = UNRESOLVED_MARKER) -> Any:
    """То же для разобранного JSON: помечаются все строки."""
    if isinstance(value, str):
        return mark_unresolved(value, marker)
    if isinstance(value, Mapping):
        return {key: mark_json(item, marker) for key, item in value.items()}
    if isinstance(value, list):
        return [mark_json(item, marker) for item in value]
    return value


def _contains_redacted(value: Any) -> bool:
    """Есть ли в значении токен redacted-класса."""
    if isinstance(value, str):
        return any(prefix in value for prefix in _REDACTED_PREFIXES)
    if isinstance(value, Mapping):
        return any(_contains_redacted(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_redacted(item) for item in value)
    return False


def has_redacted_tokens(value: Any) -> bool:
    """Остались ли токены секретов: их значения не разворачиваются никогда."""
    return _contains_redacted(value)


def has_redacted_tool_use_tokens(value: Any) -> bool:
    """Токены redacted-классов в защищённом исходнике (не тест и не документ).

    В тестовом файле или документе литерал вида `[[SA_...]]` — пример, а не
    заглушка секрета: правка тестов и документации не должна обрывать ответ.
    """
    if isinstance(value, Mapping):
        if value.get("type") == "tool_use":
            input_value = value.get("input")
            if isinstance(input_value, Mapping) and is_protected_source(input_value):
                return _contains_redacted(input_value)
            return False
        return any(has_redacted_tool_use_tokens(item) for item in value.values())
    if isinstance(value, list):
        return any(has_redacted_tool_use_tokens(item) for item in value)
    return False


def unresolved_in_paths(value: Any) -> bool:
    """Есть ли неразвёрнутый токен в пути/имени файла аргументов инструмента.

    Токен в содержимом файла — просто заглушка, ответ отдаётся: агент увидит её
    и поправит. Токен в пути означает запись в несуществующий путь — это ошибка.
    """
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(item, str) and str(key).casefold() in _PATH_KEYS:
                if _UNRESOLVED.search(item):
                    return True
            elif unresolved_in_paths(item):
                return True
        return False
    if isinstance(value, list):
        return any(unresolved_in_paths(item) for item in value)
    return False


def tokens_outside_strings(text: str) -> bool:
    """Токен вне строкового литерала: в коде это заглушка, а не пример в кавычках."""
    for match in _UNRESOLVED.finditer(text):
        if not entities.inside_string(text, match.start()):
            return True
    return False


def unresolved_in_source_content(value: Any) -> bool:
    """Неразвёрнутый токен в содержимом файла-исходника: файл получит заглушку.

    Для `.go`/`.py`/… это всегда порча кода, поэтому ответ не отдаётся;
    в обычных документах заглушка допустима.
    """
    if not isinstance(value, Mapping) or not is_protected_source(value):
        return False
    for key, item in value.items():
        if str(key).casefold() in _PATH_KEYS:
            continue
        if isinstance(item, str):
            if tokens_outside_strings(item):
                return True
        elif isinstance(item, (Mapping, list)):
            if unresolved_in_source_content(item) or unresolved_in_paths(item):
                return True
    return False


def has_unresolved_tool_use(value: Any) -> bool:
    """То же для полного JSON ответа: ищем `tool_use` и проверяем пути."""
    if isinstance(value, Mapping):
        if value.get("type") == "tool_use":
            return unresolved_in_paths(value.get("input"))
        return any(has_unresolved_tool_use(item) for item in value.values())
    if isinstance(value, list):
        return any(has_unresolved_tool_use(item) for item in value)
    return False


def unresolved_in_source_tool_use(value: Any) -> bool:
    """То же по всему ответу: токен в содержимом файла-исходника любого `tool_use`."""
    if isinstance(value, Mapping):
        if value.get("type") == "tool_use":
            input_value = value.get("input")
            return isinstance(input_value, Mapping) and unresolved_in_source_content(
                input_value
            )
        return any(unresolved_in_source_tool_use(item) for item in value.values())
    if isinstance(value, list):
        return any(unresolved_in_source_tool_use(item) for item in value)
    return False


def _contains_unresolved(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_UNRESOLVED.search(value))
    if isinstance(value, Mapping):
        return any(_contains_unresolved(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_unresolved(item) for item in value)
    return False


def unresolved_in_tool_use_input(value: Any) -> bool:
    """4B: неразвёрнутый токен в любом `tool_use.input` — заглушка попадёт в инструмент.

    Исключение — тестовые файлы: там литералы-токены являются фикстурами.
    """
    if isinstance(value, Mapping):
        if value.get("type") == "tool_use":
            input_value = value.get("input")
            if isinstance(input_value, Mapping) and _is_test_input(input_value):
                return False
            return _contains_unresolved(input_value)
        return any(unresolved_in_tool_use_input(item) for item in value.values())
    if isinstance(value, list):
        return any(unresolved_in_tool_use_input(item) for item in value)
    return False


def _tokens_with_paths(
    value: Any, path: str, out: list[tuple[str, str]]
) -> list[tuple[str, str]]:
    """Собрать неразвёрнутые токены с JSON-путями (значения не логируются)."""
    if isinstance(value, str):
        for match in _UNRESOLVED.finditer(value):
            out.append((path, match.group(0)))
    elif isinstance(value, Mapping):
        for key, item in value.items():
            _tokens_with_paths(item, f"{path}.{key}" if path else str(key), out)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _tokens_with_paths(item, f"{path}[{index}]", out)
    return out


def unresolved_tool_use_details(
    value: Any, path: str = ""
) -> list[tuple[str, str]]:
    """Неразвёрнутые токены в ``tool_use.input``: (JSON-путь, токен).

    Тестовые файлы исключены, как и в `unresolved_in_tool_use_input`.
    """
    if isinstance(value, Mapping):
        if value.get("type") == "tool_use":
            input_value = value.get("input")
            if isinstance(input_value, Mapping) and _is_test_input(input_value):
                return []
            base = f"{path}.input" if path else "input"
            return _tokens_with_paths(input_value, base, [])
        result: list[tuple[str, str]] = []
        for key, item in value.items():
            result.extend(
                unresolved_tool_use_details(
                    item, f"{path}.{key}" if path else str(key)
                )
            )
        return result
    if isinstance(value, list):
        result = []
        for index, item in enumerate(value):
            result.extend(unresolved_tool_use_details(item, f"{path}[{index}]"))
        return result
    return []
