"""Предложения правил: модель смотрит пропуски и предлагает регулярку, решает человек.

Цикл:

1. Берём из очереди аудита находки `missed_pii` (только ссылки, без значений).
2. Достаём исходную цитату и её окружение, известное маскируем метками.
3. Просим модель предложить регулярку для этого класса.
4. Проверяем: компилируется, находит пример, не ловит разрешённое, не содержит
   сам пример дословно, не зависает.
5. Кладём в очередь как `rule_patch` — в политику попадает только по кнопке.

Автоматически ничего не применяется: правило — это код на каждом запросе.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import date
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import review
from .policy import Policy

#: Модели нужно объяснить, что регулярка обобщает, а не запоминает пример.
SYSTEM_PROMPT = (
    "Ты аналитик правил маскирования персональных данных. Тебе дают класс, пример "
    "значения, которое правила пропустили, и окружение. Предложи регулярное выражение "
    "Python re, которое ловит этот вид значений в других текстах. Требования: обобщай, "
    "не вставляй сам пример дословно; длина до 300 символов; без вложенных квантификаторов; "
    "не лови GUID, URL, ISO-даты и хеши. Ответ — только JSON: "
    '{"pattern": "...", "flags": "i", "explanation": "...", "confidence": 0.0}'
)

#: Что новое правило не должно ловить.
SAFE_SAMPLES: tuple[str, ...] = (
    "550e8400-e29b-41d4-a716-446655440000",
    "https://example.com/docs/guide?page=2",
    "2026-11-23T10:00:00+03:00",
    "9dd8aeb3f1c2d4e5f60718293a4b5c6d7e8f9012",
    "заказ № 123456",
    "версия 2.5.1",
    "цена 100 000 руб.",
)

#: Грубый признак катастрофического бэктрекинга.
DANGEROUS = re.compile(r"(\([^)]*[+*][^)]*\)[+*?])|(\[[^\]]*[+*][^\]]*\][+*?])")
ALLOWED_FLAGS = ("", "i", "m", "im", "mi")
#: Предел на пробный прогон шаблона после готовности дочернего процесса.
PROBE_TIMEOUT_S = 1.0
#: Сколько ждать запуск дочернего интерпретатора: холодный старт не должен
#: выглядеть как катастрофический бэктрекинг.
PROBE_START_TIMEOUT_S = 30.0


def _compile(pattern: str, flags: str) -> re.Pattern[str]:
    bits = 0
    if "i" in flags:
        bits |= re.IGNORECASE
    if "m" in flags:
        bits |= re.MULTILINE
    return re.compile(pattern, bits)


def literal_fragments(value: str) -> list[str]:
    """Куски значения, которые нельзя вставлять в шаблон дословно."""
    return [chunk for chunk in re.findall(r"[0-9A-Za-zА-Яа-яЁё]{5,}", value)]


#: Пробный прогон в дочернем процессе: читает request.json, пишет ready и result.json.
_PROBE_SCRIPT = (
    "import json,re,sys,pathlib\n"
    "try:\n"
    "    request=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))\n"
    "    pathlib.Path(sys.argv[3]).write_text('ready', encoding='utf-8')\n"
    "    bits=re.IGNORECASE if 'i' in request['flags'] else 0\n"
    "    bits|=re.MULTILINE if 'm' in request['flags'] else 0\n"
    "    compiled=re.compile(request['pattern'], bits)\n"
    "    found=bool(request['value'] is not None and compiled.search(request['value']))\n"
    "    hits=[s for s in request['samples'] if compiled.search(s)]\n"
    "    payload={'found': found, 'hits': hits, 'error': None}\n"
    "except Exception as error:\n"
    "    payload={'found': False, 'hits': [], 'error': 'шаблон не проверен: '+type(error).__name__}\n"
    "pathlib.Path(sys.argv[2]).write_text(json.dumps(payload), encoding='utf-8')\n"
)


def _probe_inline(pattern: str, flags: str, value: str | None) -> tuple[bool, list[str], str | None]:
    """Запасной путь, если дочерний процесс недоступен: без таймаута."""
    try:
        compiled = _compile(pattern, flags)
    except re.error as error:
        return False, [], f"шаблон не компилируется: {error}"
    found = bool(value is not None and compiled.search(value))
    hits = [sample for sample in SAFE_SAMPLES if compiled.search(sample)]
    return found, hits, None


def _probe(pattern: str, flags: str, value: str | None) -> tuple[bool, list[str], str | None]:
    """Проверить шаблон на примере и безопасных строках с таймаутом.

    Регулярка затем выполняется на каждом запросе: патологический шаблон может
    подвесить админку. Пробуем в отдельном процессе (обмен через файлы, без
    каналов): после готовности процесса отсчитываем время пробы и убиваем его по
    таймауту; если процесс запустить нельзя — проверяем на месте.
    """
    work = Path("tmp") / "probes" / f"{os.getpid()}-{time.monotonic_ns()}"
    try:
        work.mkdir(parents=True, exist_ok=True)
        request_path = work / "request.json"
        result_path = work / "result.json"
        ready_path = work / "ready"
        request_path.write_text(
            json.dumps(
                {
                    "pattern": pattern,
                    "flags": flags,
                    "value": value,
                    "samples": list(SAFE_SAMPLES),
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        process = subprocess.Popen(
            [
                sys.executable,
                "-c",
                _PROBE_SCRIPT,
                str(request_path),
                str(result_path),
                str(ready_path),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
        )
    except (OSError, ValueError):
        return _probe_inline(pattern, flags, value)
    ready = False
    deadline = time.monotonic() + PROBE_START_TIMEOUT_S
    try:
        while True:
            now = time.monotonic()
            if not ready and ready_path.exists():
                ready = True
                deadline = now + PROBE_TIMEOUT_S
            if result_path.exists():
                try:
                    data = json.loads(result_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    time.sleep(0.02)
                    continue
                return bool(data.get("found")), list(data.get("hits") or []), data.get("error")
            if process.poll() is not None:
                break
            if now >= deadline:
                process.kill()
                if ready:
                    return (
                        False,
                        [],
                        f"шаблон не уложился в {PROBE_TIMEOUT_S:g} с: "
                        "похоже на катастрофический бэктрекинг",
                    )
                return (
                    False,
                    [],
                    f"проба не запустилась за {PROBE_START_TIMEOUT_S:g} с",
                )
            time.sleep(0.02)
        return _probe_inline(pattern, flags, value)
    finally:
        if process.poll() is None:
            process.kill()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        shutil.rmtree(work, ignore_errors=True)
        try:
            work.parent.rmdir()
        except OSError:
            pass


def validate_rule(
    pattern: str,
    flags: str,
    policy: Policy,
    klass: str,
    value: str | None = None,
) -> str | None:
    """Проверить правило; при известном примере — ещё и что оно его находит."""
    pattern = pattern.strip()
    if not 3 <= len(pattern) <= 300:
        return "длина шаблона вне 3..300"
    if flags not in ALLOWED_FLAGS:
        return "допустимы только флаги i и m"
    try:
        compiled = _compile(pattern, flags)
    except re.error as error:
        return f"шаблон не компилируется: {error}"
    if DANGEROUS.search(pattern):
        return "вложенные квантификаторы: риск зависания"
    found, hits, error = _probe(pattern, flags, value)
    if error:
        return error
    if value is not None:
        if not found:
            return "шаблон не находит пример, ради которого предложен"
        lowered = pattern.casefold()
        for fragment in literal_fragments(value):
            if fragment.casefold() in lowered:
                return "шаблон содержит значение дословно"
    if hits:
        return f"шаблон ловит разрешённое: {hits[0]}"
    for rule in policy.extra_rules:
        if rule.klass == klass and rule.pattern.pattern == pattern:
            return "такое правило уже есть"
    started = time.perf_counter()
    compiled.search("x" * 300 + (value or ""))
    if time.perf_counter() - started > 0.05:
        return "шаблон слишком медленный на тестовой строке"
    return None


def validate_pattern(
    pattern: str,
    flags: str,
    value: str,
    policy: Policy,
    klass: str,
) -> str | None:
    """Вернуть причину отказа или ``None``, если правило можно предлагать."""
    return validate_rule(pattern, flags, policy, klass, value=value)


def build_prompt(klass: str, value: str, context: str, policy: Policy) -> str:
    existing = [
        {"pattern": rule.pattern.pattern, "flags": rule.flags}
        for rule in policy.extra_rules
        if rule.klass == klass
    ]
    payload = {
        "class": klass,
        "missed_value": value,
        "context": context,
        "existing_extra_rules": existing,
    }
    return json.dumps(payload, ensure_ascii=False)


def _window(block: str, value: str, policy: Policy, width: int = 200) -> str | None:
    """Окружение пропуска: известное маскируем, сам пропуск оставляем."""
    masked, _ = review.mask_known(block, policy)
    position = masked.find(value)
    if position < 0:
        return None
    start = max(0, position - width)
    end = min(len(masked), position + len(value) + width)
    return masked[start:end]


def propose(
    item: Mapping[str, Any],
    policy: Policy,
    sessions_root: Path,
    ask: Callable[[str], dict],
) -> tuple[dict | None, str | None]:
    """Предложение по одному пропуску: (карточка, причина отказа)."""
    klass = str(item.get("class") or "")
    if klass not in policy.actions:
        return None, f"неизвестный класс {klass!r}"
    value = review.find_quote(sessions_root, item)
    if not value:
        return None, "не удалось перечитать значение"
    block = review.read_block(sessions_root, item)
    if block is None:
        return None, "блок сессии недоступен"
    context = _window(block, value, policy)
    if context is None:
        return None, "значение пересекается с уже замаскированным"

    started = time.perf_counter()
    response = ask(build_prompt(klass, value, context, policy))
    if not isinstance(response, Mapping):
        return None, "модель вернула не объект"
    pattern = str(response.get("pattern") or "").strip()
    flags = str(response.get("flags") or "")
    explanation = str(response.get("explanation") or "")[:300]
    try:
        confidence = float(response.get("confidence") or 0)
    except (TypeError, ValueError):
        confidence = 0.0
    reason = validate_pattern(pattern, flags, value, policy, klass)
    if reason is not None:
        return None, reason

    identity = hashlib.sha256(f"{klass}:{pattern}:{flags}".encode("utf-8")).hexdigest()[:12]
    card = {
        "id": "rp-" + identity,
        "class": klass,
        "kind": "rule_patch",
        "verdict": "предложено моделью",
        "count": 1,
        "window": f"pattern: {pattern}" + (f"  flags: {flags}" if flags else ""),
        "action": "проверить и принять правило",
        "payload": {
            "class": klass,
            "pattern": pattern,
            "flags": flags,
            "explanation": explanation,
            "confidence": round(max(0.0, min(1.0, confidence)), 2),
        },
        "evidence": {
            "file": item.get("file"),
            "chunk": item.get("chunk"),
            "hash": item.get("hash"),
            "length": item.get("length"),
        },
        "model_seconds": round(time.perf_counter() - started, 2),
    }
    return card, None


def suggest_rules(
    policy: Policy,
    sessions_root: Path,
    suggestions: Sequence[Mapping[str, Any]],
    ask: Callable[[str], dict],
    limit: int = 5,
    report_dir: Path | None = None,
) -> dict:
    """Пройти по пропускам и сложить предложения правил в очередь."""
    created: list[dict] = []
    skipped: list[dict] = []
    attempted = 0
    seen: set[str] = set()
    for item in suggestions:
        if len(created) >= limit:
            break
        if item.get("kind") != "missed_pii" or item.get("decision") not in (None, "pending"):
            continue
        evidence = str(item.get("hash") or "")
        if evidence and evidence in seen:
            continue
        seen.add(evidence)
        attempted += 1
        try:
            card, reason = propose(item, policy, sessions_root, ask)
        except review.ReviewError as error:
            skipped.append({"id": item.get("id"), "reason": str(error)})
            continue
        if card is None:
            skipped.append({"id": item.get("id"), "reason": reason})
            continue
        created.append(card)
    if report_dir is not None and created:
        review.merge_suggestions(report_dir, date.today().isoformat(), created)
    return {"created": len(created), "attempted": attempted, "skipped": skipped, "items": created}
