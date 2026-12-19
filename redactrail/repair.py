"""Починка отравленной истории сессии: псевдоним без значения → значение или пометка.

Модель иногда переписывает псевдоним с ошибкой (теряет hex-цифру) или сочиняет
новый. Значения у такого токена в запросе уже нет, поэтому прокси не может его
развернуть, а сохранённая история уходит в следующие запросы и `session_search`
разносит токены по другим чатам. Здесь токен либо восстанавливается по словарю
сессий (HMAC совпадает), либо заменяется пометкой `[скрыто]`.

Значения никуда не журналируются: отчёт хранит только токены и счётчики.
"""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from . import entities
from .pseudonym import PREFIXES, Pseudonymizer
from .sanitizer import UNRESOLVED_MARKER, UNRESOLVED_TOKEN_PATTERN
from .sessions import compress_session, decompress_session

#: Длиннее этого значения не ищем: это уже не имя и не путь.
MAX_VALUE_CHARS = 120

#: Классы, для которых имеет смысл искать значение по словарю: секреты в таблицу
#: запроса не попадают никогда, их значения не восстановить.
_CLASSES = tuple(
    klass
    for klass in PREFIXES
    if klass not in ("private_key", "secret_token", "secret_assign")
)

#: Классы, литеральные значения которых можно вычистить из истории починкой.
_SECRET_CLASSES = frozenset({"private_key", "secret_token", "secret_assign"})

#: Чем заменяется настоящий секрет в истории при `--redact-secrets`.
SECRET_MARKER = "[секрет скрыт]"


class RepairError(RuntimeError):
    """Сессию починить нельзя: не читается, не пишется или не найден ключ."""


@dataclass
class RepairReport:
    """Что сделано: сколько токенов восстановлено, помечено и где остались."""

    path: Path
    backup: Path | None = None
    tokens: int = 0
    recovered: int = 0
    marked: int = 0
    secrets: int = 0
    events: int = 0
    unknown: Counter[str] = field(default_factory=Counter)

    def summary(self) -> str:
        parts = [
            f"токенов: {self.tokens}",
            f"восстановлено: {self.recovered}",
            f"помечено: {self.marked}",
            f"событий изменено: {self.events}",
        ]
        if self.unknown:
            parts.append("не найдено: " + ", ".join(
                f"{token}×{count}" for token, count in self.unknown.most_common(5)
            ))
        if self.secrets:
            parts.append(f"секретов скрыто: {self.secrets}")
        return "; ".join(parts)


def _iter_strings(value: Any) -> Iterable[str]:
    """Все строки внутри JSON-значения."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_strings(item)


def _texts_of_events(lines: Sequence[str], *, assistant: bool = False) -> Iterable[str]:
    """Тексты событий: по умолчанию всё, кроме ответов модели (они отравлены)."""
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, Mapping):
            continue
        kind = event.get("type")
        if not assistant and kind in ("assistant/message", "tool/call"):
            continue
        data = event.get("data") or {}
        yield from _iter_strings(data)


def candidate_values(texts: Iterable[str]) -> set[str]:
    """Кандидаты в значения: слова, фразы из 2–3 слов и обрывки вокруг пунктуации."""
    candidates: set[str] = set()
    strip_chars = "\"',;:(){}<>«»`*—–…!?"
    for text in texts:
        pieces = text.split()
        for index, piece in enumerate(pieces):
            for value in (piece, piece.strip(strip_chars)):
                if 2 <= len(value) <= MAX_VALUE_CHARS:
                    candidates.add(value)
            for size in (2, 3):
                if index + size <= len(pieces):
                    joined = " ".join(pieces[index : index + size])
                    for value in (joined, joined.strip(strip_chars)):
                        if 2 <= len(value) <= MAX_VALUE_CHARS:
                            candidates.add(value)
    return candidates


def token_table(
    candidates: Iterable[str], pseudonymizer: Pseudonymizer
) -> dict[str, str]:
    """Таблица «токен → значение» из словаря кандидатов.

    Кандидаты, которые сами выглядят псевдонимом, пропускаются: это утечка из
    прошлого ответа, а не значение; подставлять её вместо токена бессмысленно.
    """
    table: dict[str, str] = {}
    for value in candidates:
        if UNRESOLVED_TOKEN_PATTERN.search(value):
            continue
        for klass in _CLASSES:
            try:
                token = pseudonymizer.token(klass, value)
            except (KeyError, ValueError):
                continue
            table.setdefault(token, value)
    return table


def _split_token(token: str) -> tuple[str, str]:
    """Префикс класса и hex-тело токена."""
    prefix, _, body = token[2:-2].partition("_")
    return prefix, body


def recover_value(token: str, table: Mapping[str, str]) -> str | None:
    """Значение по токену: точное совпадение или токен с одной потерянной цифрой.

    Модель пересказывает псевдоним и иногда теряет hex-цифру; такой токен уже не
    совпадает с таблицей, но восстанавливается однозначно.
    """
    value = table.get(token)
    if value is not None:
        return value
    prefix, body = _split_token(token)
    if len(body) < 10:
        for index in range(len(body) + 1):
            for char in "0123456789ABCDEF":
                candidate = f"[[{prefix}_{body[:index]}{char}{body[index:]}]]"
                found = table.get(candidate)
                if found is not None:
                    return found
    elif len(body) > 10:
        for index in range(len(body)):
            candidate = f"[[{prefix}_{body[:index]}{body[index + 1:]}]]"
            found = table.get(candidate)
            if found is not None:
                return found
    return None


def repair_text(
    text: str,
    table: Mapping[str, str],
    marker: str = UNRESOLVED_MARKER,
) -> tuple[str, int, int, Counter[str]]:
    """Развернуть известные токены, остальные заменить пометкой.

    Возвращает текст, число восстановленных, число помеченных и счётчик
    невосстановленных токенов (для отчёта; значения не журналируются).
    """
    recovered = 0
    marked = 0
    unknown: Counter[str] = Counter()

    def replace(match: re.Match[str]) -> str:
        nonlocal recovered, marked
        token = match.group(0)
        value = recover_value(token, table)
        if value is not None and not UNRESOLVED_TOKEN_PATTERN.search(value):
            recovered += 1
            return value
        marked += 1
        unknown[token] += 1
        return marker

    result = UNRESOLVED_TOKEN_PATTERN.sub(replace, text)
    return result, recovered, marked, unknown


def redact_literal_secrets(
    text: str, marker: str = SECRET_MARKER
) -> tuple[str, int]:
    """Заменить литеральные секреты в тексте пометкой, не трогая псевдонимы.

    Нужно для историй, где настоящий секрет попал в аргументы инструмента и
    каждый следующий запрос упирается в него. Значения не журналируются.
    """
    findings = [
        finding
        for finding in entities.find_entities(text)
        if finding.klass in _SECRET_CLASSES
    ]
    if not findings:
        return text, 0
    pieces: list[str] = []
    cursor = 0
    count = 0
    for finding in sorted(findings, key=lambda item: (item.start, item.end)):
        if finding.start < cursor:
            continue
        pieces.append(text[cursor:finding.start])
        pieces.append(marker)
        cursor = finding.end
        count += 1
    pieces.append(text[cursor:])
    return "".join(pieces), count


#: Поля, которые нельзя трогать: по ним DSH сверяет и перерисовывает поток.
_STREAM_SKIP_KEYS = frozenset({"signature", "id", "callId", "name", "model", "type", "role"})


def _iter_slots(value: Any) -> Iterable[tuple[Any, Any]]:
    """Все строковые ячейки внутри JSON: контейнер и ключ (или индекс)."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(item, str):
                if str(key) in _STREAM_SKIP_KEYS:
                    continue
                yield value, key
            else:
                yield from _iter_slots(item)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            if isinstance(item, str):
                yield value, index
            else:
                yield from _iter_slots(item)


def _iter_text_slots(event: Mapping[str, Any]) -> Iterable[tuple[Any, Any]]:
    """Места, где строка — ответ модели: блоки сообщения, поток и аргументы инструмента."""
    kind = event.get("type")
    data = event.get("data")
    if not isinstance(data, Mapping):
        return
    if kind == "tool/call":
        arguments = data.get("arguments")
        if isinstance(arguments, str):
            yield data, "arguments"
        return
    if kind not in ("assistant/message", "tool/result"):
        return
    message = data.get("message")
    if isinstance(message, Mapping):
        content = message.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    yield block, "text"
    if kind == "assistant/message":
        # DSH хранит и сырой поток: его читает session_event_read, поэтому токены
        # в нём тоже надо убрать.
        yield from _iter_slots(data.get("stream"))


def repair_lines(
    lines: Sequence[str],
    table: Mapping[str, str],
    marker: str = UNRESOLVED_MARKER,
    *,
    redact_secrets: bool = False,
) -> tuple[list[str], RepairReport]:
    """Починить строки сессии, не трогая чужие сообщения и структуру события."""
    report = RepairReport(path=Path("."))
    result: list[str] = []
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            result.append(line)
            continue
        changed = False
        for holder, key in list(_iter_text_slots(event)):
            source = holder[key]
            if redact_secrets:
                source, secrets = redact_literal_secrets(source, SECRET_MARKER)
                report.secrets += secrets
            repaired, recovered, marked, unknown = repair_text(source, table, marker)
            report.tokens += recovered + marked
            report.recovered += recovered
            report.marked += marked
            report.unknown.update(unknown)
            if repaired != holder[key]:
                holder[key] = repaired
                changed = True
        if changed:
            report.events += 1
            result.append(json.dumps(event, ensure_ascii=False))
        else:
            result.append(line)
    return result, report


def repair_session(
    path: Path | str,
    pseudonymizer: Pseudonymizer,
    *,
    pool: Sequence[Path] | None = None,
    marker: str = UNRESOLVED_MARKER,
    dry_run: bool = False,
    redact_secrets: bool = False,
    max_pool_chars: int = 30_000_000,
) -> RepairReport:
    """Починить одну сессию; словарь значений — она сама и соседние сессии.

    ``pool`` — дополнительные файлы сессий: в них значения могли остаться
    незамаскированными, и по ним токен восстанавливается однозначно.
    """
    path = Path(path)
    try:
        raw = decompress_session(path)
    except Exception as error:  # noqa: BLE001 - отчёт вместо падения
        raise RepairError(f"сессия не читается: {path}: {error}") from error
    lines = [line for line in raw.decode("utf-8-sig", "replace").splitlines() if line.strip()]

    texts: list[str] = []
    scanned = 0
    for text in _texts_of_events(lines):
        if scanned >= max_pool_chars:
            break
        texts.append(text)
        scanned += len(text)
    for extra in pool or ():
        if extra == path:
            continue
        try:
            extra_lines = [
                line
                for line in decompress_session(Path(extra))
                .decode("utf-8-sig", "replace")
                .splitlines()
                if line.strip()
            ]
        except Exception:  # noqa: BLE001 - соседняя сессия не обязательна
            continue
        for text in _texts_of_events(extra_lines):
            if scanned >= max_pool_chars:
                break
            texts.append(text)
            scanned += len(text)

    table = token_table(candidate_values(texts), pseudonymizer)
    result, report = repair_lines(lines, table, marker, redact_secrets=redact_secrets)
    report.path = path

    if dry_run or report.events == 0:
        if report.events == 0:
            report.backup = None
        return report

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = path.with_name(path.name + f".bak-{stamp}")
    try:
        shutil.copy2(path, backup)
    except OSError as error:
        raise RepairError(f"не удалось сделать копию {path}: {error}") from error
    report.backup = backup
    payload = ("\n".join(result) + "\n").encode("utf-8")
    try:
        compress_session(path, payload)
    except Exception as error:  # noqa: BLE001
        shutil.copy2(backup, path)
        raise RepairError(f"не удалось записать сессию, файл восстановлен из копии: {error}") from error
    return report


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    from .runtime import enable_utf8_output

    enable_utf8_output()
    parser = argparse.ArgumentParser(
        description="Починить историю сессии: псевдоним без значения → значение или пометка"
    )
    parser.add_argument("--session", required=True, help="файл session.v4.jsonl.zstd")
    parser.add_argument("--key", default="state/secret.key", help="ключ псевдонимов")
    parser.add_argument("--dry-run", action="store_true", help="только показать счётчики")
    parser.add_argument(
        "--redact-secrets",
        action="store_true",
        help="заменить литеральные секреты в истории пометкой (с резервной копией)",
    )
    parser.add_argument("--no-pool", action="store_true", help="не читать соседние сессии")
    args = parser.parse_args(argv)
    path = Path(args.session)
    if not path.is_file():
        print(f"[repair] нет файла: {path}", file=sys.stderr)
        return 2
    pool = [] if args.no_pool else sorted(
        path
        for path in path.parent.glob("session*.jsonl*")
        if path.suffix in (".jsonl", ".zstd")
    )
    try:
        report = repair_session(
            path,
            Pseudonymizer.from_key_file(args.key),
            pool=pool,
            dry_run=args.dry_run,
            redact_secrets=args.redact_secrets,
        )
    except RepairError as error:
        print(f"[repair] {error}", file=sys.stderr)
        return 1
    print(f"[repair] {path.name}: {report.summary()}")
    if report.backup is not None:
        print(f"[repair] копия: {report.backup}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
