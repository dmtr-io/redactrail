"""Псевдонимы на HMAC: одно значение — один токен, обратного словаря нет.

Идея: `[[PERSON_1A2B3C4D5E]]` — это первые 10 hex-символов от
`HMAC-SHA256(ключ, класс + "\0" + нормализованное значение)`. Свойства, которые
нам нужны:

* **Стабильность.** Одно и то же ФИО в разных запросах даёт один и тот же токен,
  поэтому модель не путается, а `tool_use` можно развернуть обратно.
* **Необратимость.** В токене нет значения, а ключ лежит в `state/secret.key`.
  Без ключа словарь не восстановить перебором: пространство имён и телефонов
  мало, но перебор всё равно требует ключа, а не токена.
* **Разделение классов.** Класс входит в HMAC, поэтому «Иванов» как человек
  и «Иванов» в названии организации не совпадут.

Ключ создаётся один раз (`load_or_create_key`). Его потеря не ломает работу,
но все псевдонимы становятся новыми — это описано в README.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
import unicodedata
from pathlib import Path
from typing import Iterable, Mapping

#: Короткие читаемые префиксы. Модель видит только их, остальное — хеш.
PREFIXES: dict[str, str] = {
    "person": "PERSON",
    "org": "ORG",
    "address": "ADDRESS",
    "phone": "PHONE",
    "email": "EMAIL",
    "snils": "SNILS",
    "inn": "INN",
    "ogrn": "OGRN",
    "kpp": "KPP",
    "bik": "BIK",
    "account": "ACCOUNT",
    "card": "CARD",
    "passport": "PASSPORT",
    "dob": "DOB",
    "user": "USER",
    "login": "USER",
    "private_key": "KEY",
    "secret_token": "TOKEN",
    "secret_assign": "SECRET",
    "blob": "BLOB",
    "marker": "MARKER",
}

#: Классы, у которых значение сравнивается по цифрам: «+7 999 123-45-67»
#: и «89991234567» — один и тот же телефон.
_DIGIT_ONLY = {
    "phone",
    "snils",
    "inn",
    "ogrn",
    "kpp",
    "bik",
    "account",
    "card",
    "passport",
    "dob",
}

_NON_DIGIT = re.compile(r"\D")
_WHITESPACE = re.compile(r"\s+")
_TOKEN = re.compile(r"\[\[([A-Z]+)_([0-9A-F]{10})\]\]")

DEFAULT_KEY_PATH = Path("state") / "secret.key"
KEY_BYTES = 32
TOKEN_HEX = 10


def normalize_value(klass: str, value: str) -> str:
    """Привести значение к виду, в котором оно считается одинаковым.

    Для номеров остаются только цифры; для имён, организаций и адресов —
    NFKC, схлопнутые пробелы и регистр без различия. Этого достаточно, чтобы
    «Иванов  Иван» и «иванов иван» получили один токен.
    """
    text = unicodedata.normalize("NFKC", value).strip()
    if klass in _DIGIT_ONLY:
        digits = _NON_DIGIT.sub("", text)
        if klass == "phone" and len(digits) == 11:
            # «+7 999 …» и «8 999 …» — один и тот же номер: отбрасываем код страны.
            return digits[1:]
        return digits
    text = _WHITESPACE.sub(" ", text)
    if klass == "user":
        # Регистр значим: `String` и `string` — разные идентификаторы в коде.
        return text
    return text.casefold()


def _read_key(key_path: Path) -> bytes:
    data = key_path.read_bytes()
    # Ключ — 32 случайных байта, поэтому CR/LF в конце может быть частью
    # ключа, а не переводом строки. Срезаем только явный лишний перевод строки.
    if len(data) == KEY_BYTES:
        return data
    if len(data) == KEY_BYTES + 1 and data.endswith(b"\n"):
        return data[:-1]
    if len(data) == KEY_BYTES + 2 and data.endswith(b"\r\n"):
        return data[:-2]
    if len(data) < KEY_BYTES:
        raise ValueError(f"ключ {key_path} повреждён: {len(data)} байт вместо {KEY_BYTES}")
    raise ValueError(
        f"ключ {key_path} длиннее {KEY_BYTES} байт: удалите лишние байты "
        "(иначе все псевдонимы сменятся)"
    )


def _read_key_retry(key_path: Path) -> bytes:
    """Прочитать ключ, пережидая запись параллельным процессом."""
    for _ in range(50):
        try:
            return _read_key(key_path)
        except ValueError:
            time.sleep(0.02)
    return _read_key(key_path)


def _write_all(descriptor: int, data: bytes) -> None:
    """Записать все байты: `os.write` может записать меньше за один вызов."""
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("не удалось записать ключ целиком")
        view = view[written:]


def load_or_create_key(path: Path | str = DEFAULT_KEY_PATH) -> bytes:
    """Прочитать ключ HMAC или создать его атомарно (эксклюзивно).

    Создание через `O_EXCL`: при параллельном старте двух процессов ключ
    создаёт только один, второй читает уже готовый. Длинный ключ не усекается
    молча: лишние байты — ошибка, а не смена всех псевдонимов.
    """
    key_path = Path(path)
    if key_path.exists():
        return _read_key_retry(key_path)

    key_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(key_path.parent, 0o700)
        except OSError:  # pragma: no cover - файловая система без режимов
            pass

    key = secrets.token_bytes(KEY_BYTES)
    try:
        descriptor = os.open(
            key_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        )
    except FileExistsError:
        # Параллельный процесс уже создал ключ: читаем его.
        return _read_key_retry(key_path)
    try:
        _write_all(descriptor, key)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return key


class Pseudonymizer:
    """Выдаёт стабильные токены для значений и разворачивает их по таблице запроса."""

    def __init__(self, key: bytes) -> None:
        if len(key) < KEY_BYTES:
            raise ValueError("ключ короче 32 байт")
        self._key = bytes(key)

    @classmethod
    def from_key_file(cls, path: Path | str = DEFAULT_KEY_PATH) -> "Pseudonymizer":
        return cls(load_or_create_key(path))

    def token(self, klass: str, value: str) -> str:
        """Токен для значения. Одинаковые значения дают одинаковый токен."""
        prefix = PREFIXES.get(klass)
        if prefix is None:
            raise KeyError(f"неизвестный класс псевдонима: {klass}")
        normalized = normalize_value(klass, value)
        if not normalized:
            raise ValueError("пустое значение нельзя замаскировать псевдонимом")
        digest = hmac.new(
            self._key,
            f"{klass}\x00{normalized}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return f"[[{prefix}_{digest[:TOKEN_HEX].upper()}]]"

    def value_hash(self, klass: str, value: str) -> str:
        """Короткий ключевой отпечаток значения для журнала блокировок.

        HMAC, а не голый sha256: пароли и короткие токены не должны
        перебираться по журналу — без ключа отпечаток не проверить.
        """
        digest = hmac.new(
            self._key,
            f"{klass}\x00{value}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return digest[:16]


    def table(self, pairs: Iterable[tuple[str, str]]) -> dict[str, str]:
        """Таблица запроса «токен → исходное значение» для разворота в `tool_use`.

        Хранится только в памяти на время запроса: на диск значения не попадают.
        """
        result: dict[str, str] = {}
        for klass, value in pairs:
            result[self.token(klass, value)] = value
        return result


def expand_tokens(text: str, table: Mapping[str, str]) -> str:
    """Развернуть известные токены обратно. Нужно только для аргументов `tool_use`."""

    def replace(match: re.Match[str]) -> str:
        token = match.group(0)
        return table.get(token, token)

    return _TOKEN.sub(replace, text)
