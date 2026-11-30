"""Атомарная запись файлов: временный файл рядом + `os.replace`.

Оборванная запись `policy.json`, очереди предложений или отчёта не должна
оставлять полу-файл, который потом не прочитается. Временный файл лежит в том
же каталоге (иначе `os.replace` через границу ФС не атомарен).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def atomic_write_text(path: Path | str, text: str, encoding: str = "utf-8") -> None:
    """Записать текст целиком или не записать вовсе."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(f".{target.name}.tmp-{os.getpid()}")
    try:
        temp.write_text(text, encoding=encoding)
        os.replace(temp, target)
    finally:
        try:
            temp.unlink()
        except OSError:
            pass


def atomic_write_json(
    path: Path | str, data: Any, *, indent: int = 2, newline: bool = True
) -> None:
    """`json.dumps` + атомарная запись: так пишутся policy, очередь и отчёты."""
    text = json.dumps(data, ensure_ascii=False, indent=indent)
    if newline:
        text += "\n"
    atomic_write_text(path, text)
