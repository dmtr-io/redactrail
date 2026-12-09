"""Чтение сессий DSH: zstd/JSONL, текстовые блоки, курсор аудита.

Вынесено из review.py: транспорт и разбор файлов отдельно от логики ревью (N7).
"""

from __future__ import annotations

import hashlib
import json
import os
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from .winutil import hidden_kwargs

#: Версия формата курсора аудита.
CURSOR_VERSION = 1


class ReviewError(RuntimeError):
    """Аудит невозможен: нет декомпрессора, недоступна модель и т. п."""


@lru_cache(maxsize=1)
def _python314() -> list[str] | None:
    """Интерпретатор, у которого есть ``compression.zstd`` (3.14+).

    Админка штатно запускается на 3.12 из бандла DSH, а сессии DSH сжаты zstd:
    без запасного интерпретатора восстановление фразы и аудит упирались бы в
    отсутствие декомпрессора. `py -3.14` есть на машинах с установленным 3.14.
    """
    import shutil
    import subprocess

    for command in (["py", "-3.14"], ["python3.14"], ["python"]):
        binary = shutil.which(command[0])
        if not binary:
            continue
        try:
            check = subprocess.run(
                [binary, *command[1:], "-c", "import compression.zstd"],
                capture_output=True,
                timeout=20,
                **hidden_kwargs(),
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if check.returncode == 0:
            return [binary, *command[1:]]
    return None


def decompress_session(path: Path) -> bytes:
    """Прочитать файл сессии: обычный JSONL или zstd с таблицей кадров."""
    if path.suffix != ".zstd":
        return path.read_bytes()
    try:  # Python 3.14+
        from compression.zstd import ZstdError, ZstdFile  # type: ignore[import-not-found]
    except ImportError:
        ZstdError = None  # type: ignore[assignment]
    else:
        try:
            with ZstdFile(path, "rb") as handle:
                return handle.read()
        except (OSError, ZstdError):
            pass  # битый кадр: пробуем zstd-CLI и запасной интерпретатор
    import shutil
    import subprocess

    binary = shutil.which("zstd")
    if binary:
        result = subprocess.run([binary, "-dc", str(path)], capture_output=True, **hidden_kwargs())
        if result.returncode == 0:
            return result.stdout
    interpreter = _python314()
    if interpreter:
        code = (
            "import sys, compression.zstd as z;"
            "sys.stdout.buffer.write(z.ZstdFile(sys.argv[1], 'rb').read())"
        )
        try:
            result = subprocess.run([*interpreter, "-c", code, str(path)], capture_output=True, timeout=300, **hidden_kwargs())
        except (OSError, subprocess.SubprocessError):
            result = None
        if result is not None and result.returncode == 0:
            return result.stdout
    raise ReviewError(
        "не читается zstd-сессия: нужен Python 3.14+ (compression.zstd), zstd в PATH "
        "или запуск админки через admin.cmd"
    )


def compress_session(path: Path, data: bytes) -> None:
    """Записать сессию в том же виде: JSONL как есть или zstd.

    Нужен для починки истории: правку нельзя оставить несжатой, иначе DSH
    перестанет читать файл. Zstd пишет Python 3.14+ или внешний `zstd`.
    """
    if path.suffix != ".zstd":
        path.write_bytes(data)
        return
    try:  # Python 3.14+
        from compression.zstd import ZstdFile  # type: ignore[import-not-found]
    except ImportError:
        ZstdFile = None  # type: ignore[assignment]
    if ZstdFile is not None:
        with ZstdFile(path, "wb") as handle:
            handle.write(data)
        return
    import shutil
    import subprocess

    binary = shutil.which("zstd")
    if binary:
        result = subprocess.run(
            [binary, "-q", "-f", "-o", str(path)],
            input=data,
            capture_output=True,
            **hidden_kwargs(),
        )
        if result.returncode == 0:
            return
    interpreter = _python314()
    if interpreter:
        code = (
            "import sys, compression.zstd as z;"
            "open(sys.argv[1], 'wb').write(z.compress(sys.stdin.buffer.read()))"
        )
        try:
            result = subprocess.run(
                [*interpreter, "-c", code, str(path)],
                input=data,
                capture_output=True,
                timeout=300,
                **hidden_kwargs(),
            )
        except (OSError, subprocess.SubprocessError):
            result = None
        if result is not None and result.returncode == 0:
            return
    raise ReviewError(
        "не записывается zstd-сессия: нужен Python 3.14+ (compression.zstd) или zstd в PATH"
    )


def session_lines(path: Path) -> list[str]:
    """Строки событий сессии без пустых: номер строки — единица курсора аудита."""
    data = decompress_session(path)
    # utf-8-sig: файл, сохранённый с BOM, иначе не разберётся и «потеряет» все события.
    return [line for line in data.decode("utf-8-sig", "replace").splitlines() if line.strip()]


def _texts_of_event(event: object) -> Iterator[str]:
    """Текстовые блоки одного события сессии."""
    if not isinstance(event, dict):
        return
    kind = event.get("type")
    if kind == "system/message":
        return
    payload = event.get("data")
    if not isinstance(payload, dict):
        return
    blocks: Sequence[Any] = ()
    if kind == "user/message":
        blocks = payload.get("content") or ()
    elif kind in ("assistant/message", "tool/result"):
        message = payload.get("message")
        if isinstance(message, dict):
            blocks = message.get("content") or ()
    for block in blocks:
        if not isinstance(block, dict):
            continue
        if isinstance(block.get("text"), str):
            yield block["text"]
        elif block.get("type") == "tool-call" and isinstance(block.get("arguments"), str):
            # Аргументы инструмента — тоже текст, и в них бывают пути и имена.
            yield block["arguments"]


def texts_from_lines(
    lines: Sequence[str], since_ms: int | None = None, start_line: int = 0
) -> Iterator[tuple[int, str]]:
    """Текст события вместе с номером его строки: по номеру двигается курсор."""
    for number in range(max(0, int(start_line)), len(lines)):
        try:
            event = json.loads(lines[number])
        except json.JSONDecodeError:
            continue
        if since_ms is not None:
            stamp = event.get("time") if isinstance(event, dict) else None
            if isinstance(stamp, (int, float)) and stamp < since_ms:
                continue
        for text in _texts_of_event(event):
            yield number, text


def session_texts_with_lines(
    path: Path, since_ms: int | None = None, start_line: int = 0
) -> Iterator[tuple[int, str]]:
    """То же, что ``session_texts``, но с номерами строк событий."""
    yield from texts_from_lines(session_lines(path), since_ms, start_line)


def session_texts(path: Path, since_ms: int | None = None) -> Iterator[str]:
    """Текстовые блоки из событий сессии: сообщения, размышления, результаты инструментов.

    Системный промпт пропускается: это шаблон DSH, он огромный и одинаковый в каждой
    сессии, а персональных данных там нет — только пути, которые и так маскируются.
    ``since_ms`` отсекает события старше периода: файл мог измениться сегодня, а
    разговор внутри — недельной давности.
    """
    for _, text in session_texts_with_lines(path, since_ms):
        yield text


def _prefix_digest(lines: Sequence[str], count: int) -> str:
    """Отпечаток первых ``count`` строк: доказательство, что файл не переписан.

    Сессии DSH только дописываются, поэтому префикс обработанных событий не меняется.
    Если отпечаток не сошёлся, файл переписали (или обрезали) — курсор по нему
    недействителен, и аудит начинает файл заново.
    """
    if count <= 0:
        return ""
    return hashlib.sha256("\n".join(lines[:count]).encode("utf-8")).hexdigest()[:16]


def load_cursor(path: Path | str | None) -> dict[str, dict]:
    """Курсор аудита: относительный путь сессии → ``{events, digest}``."""
    if not path:
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, dict):
        return {}
    return {str(key): value for key, value in files.items() if isinstance(value, dict)}


def save_cursor(path: Path | str | None, files: Mapping[str, Mapping[str, Any]]) -> None:
    """Записать курсор атомарно: половина файла хуже его отсутствия."""
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "v": CURSOR_VERSION,
        "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": {str(key): dict(value) for key, value in files.items()},
    }
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    os.replace(temp, target)
