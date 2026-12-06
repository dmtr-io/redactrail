"""Локальная админка ревью: очередь предложений, сводка, применение правок.

Отдельный процесс на 127.0.0.1:8788 из стандартной библиотеки. Читает журналы и
предложения, пишет решения, применяет принятые правки в `policy.json` с бэкапом.
Ключ HMAC ей не нужен: она ничего не маскирует.

Модель доступа: токен в `state/admin-token` (создаётся при первом запуске),
сверка `Host`/`Origin`, мутации только `POST`, значения кандидатов — только по
явному запросу. Проверки и запуск описаны в `docs/admin-ui.md`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
from itertools import islice
import json
import os
import re
import secrets
import sys
import threading
import time
import webbrowser
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

from . import __version__, recover, review, rule_suggest, rules, scan, services
from .admin_page import PAGE
from .audit import append_line, prune_audit
from .atomic import atomic_write_json
from .detections import apply_mask
from .oplog import OpLog
from .policy import Policy, load_policy
from .pseudonym import DEFAULT_KEY_PATH, load_or_create_key
from .runtime import enable_utf8_output

DEFAULT_PORT = 8788
TOKEN_FILE = Path("state") / "admin-token"
DECISIONS_FILE = Path("state") / "review-decisions.json"
SUGGESTIONS_GLOB = "suggestions-*.json"
MAX_BLOCKS = 100
#: Предел запросов в секунду с одного адреса (локальная защита от циклов).
RATE_LIMIT = 60
#: Предел ожидания тела запроса от клиента, секунды.
READ_TIMEOUT = 10.0
#: Сколько дней журнала блокировок читать (история нужна только для экрана).
BLOCKS_DAYS = 7
#: Хвост файла, который читаем: больше строк всё равно не покажем.
TAIL_LINES = 200
#: Хвост файла в байтах: одна строка ~150 байт, 64 КБ хватает с запасом.
TAIL_BYTES = 65536


def load_token(path: Path = TOKEN_FILE) -> str:
    if path.exists():
        return path.read_text(encoding="ascii").strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(32)
    path.write_text(token, encoding="ascii")
    return token


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json_atomic(path: Path, data: Any) -> None:
    atomic_write_json(path, data)


def _requested(value, default: int) -> int:
    """Явный 0 — это «без ограничения», а не «взять дефолт»."""
    return int(default if value is None else value)


class AdminState:
    """Файловое состояние админки: предложения, решения, кандидаты, журналы."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.audit_dir = root / "audit"
        self.policy_path = root / "policy.json"
        self.backups_dir = root / "state" / "backups"
        self.decisions_path = root / DECISIONS_FILE
        self.blocks_dir = self.audit_dir
        self._cache: dict[tuple, list[str]] = {}
        try:
            policy = load_policy(self.policy_path)
            policy_mtime: float | None = self.policy_path.stat().st_mtime
        except (OSError, ValueError):
            # Без policy.json админка должна подниматься: показываем политику по умолчанию.
            policy = Policy()
            policy_mtime = None
        self._policy_cache = (policy_mtime, policy)
        self.retention_days = policy.limits.retention_days
        self.started_at = time.time()
        self.oplog = OpLog(root / "state" / "admin.log")
        self.runs_path = root / "state" / "audit-runs.jsonl"
        self.cursor_path = root / "state" / "audit-cursor.json"
        self._review_lock = threading.Lock()
        self._review_cancel = threading.Event()
        self._review_status: dict[str, Any] = {
            "state": "idle",
            "started": None,
            "finished": None,
            "summary": None,
            "error": None,
            "processed": 0,
        }
        prune_audit(self.audit_dir, self.retention_days)

    def _policy(self):
        """Политика с кэшем по mtime: разбор JSON и компиляция правил не бесплатны."""
        try:
            mtime = self.policy_path.stat().st_mtime
        except OSError:
            return self._policy_cache[1] if self._policy_cache else Policy()
        if self._policy_cache and self._policy_cache[0] == mtime:
            return self._policy_cache[1]
        try:
            policy = load_policy(self.policy_path)
        except (OSError, ValueError):
            return self._policy_cache[1] if self._policy_cache else Policy()
        self._policy_cache = (mtime, policy)
        return policy

    def _tail_lines(self, path: Path, limit: int = TAIL_LINES) -> list[str]:
        """Последние строки файла без чтения всего файла, с кэшем по mtime и размеру."""
        try:
            stat = path.stat()
        except OSError:
            return []
        key = (str(path), stat.st_mtime, stat.st_size)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        if len(self._cache) > 400:
            self._cache.clear()
        try:
            with path.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - TAIL_BYTES))
                lines = handle.read().splitlines()[-limit:]
        except OSError:
            return []
        decoded = [line.decode("utf-8", "replace") for line in lines]
        self._cache[key] = decoded
        return decoded

    def suggestions(self) -> list[dict]:
        items: list[dict] = []
        for path in sorted(self.audit_dir.glob(SUGGESTIONS_GLOB)):
            data = read_json(path, [])
            if isinstance(data, list):
                items.extend(item for item in data if isinstance(item, dict))
        decisions = self.decisions()
        for item in items:
            item["decision"] = decisions.get(str(item.get("id")), "pending")
        covered: set[str] = set()
        for item in items:
            if item.get("kind") == "rule_patch" and item.get("decision") in ("applied", "accepted"):
                digest = str((item.get("evidence") or {}).get("hash") or "")
                if digest:
                    covered.add(digest)
        for item in items:
            if (
                item.get("kind") == "missed_pii"
                and item.get("decision") == "pending"
                and str(item.get("hash") or "") in covered
            ):
                item["decision"] = "covered"
        # Один и тот же id может прийти из файлов разных дней (полный прогон без
        # курсора): в очередь он должен попасть один раз, побеждает последняя запись.
        unique: dict[str, dict] = {}
        for item in items:
            unique[str(item.get("id"))] = item
        merged = list(unique.values())
        return merged[-review.MAX_SUGGESTIONS :] if len(merged) > review.MAX_SUGGESTIONS else merged

    def decisions(self) -> dict[str, str]:
        data = read_json(self.decisions_path, {})
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}

    def set_decision(self, suggestion_id: str, decision: str) -> None:
        data = self.decisions()
        data[suggestion_id] = decision
        write_json_atomic(self.decisions_path, data)

    def blocks(self) -> list[dict]:
        items: list[dict] = []
        for path in sorted(self.blocks_dir.glob("blocks-*.jsonl"))[-BLOCKS_DAYS:]:
            for line in self._tail_lines(path):
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict):
                    items.append(record)
        return items[-MAX_BLOCKS:]

    def request_stats(self) -> dict:
        path = self.audit_dir / f"{date.today().isoformat()}.jsonl"
        masked: dict[str, int] = {}
        unique: dict[str, int] = {}
        blocked: dict[str, int] = {}
        restore_blocked: dict[str, int] = {}
        requests = 0
        fresh = 0
        skipped_user = 0
        skipped_requests = 0
        skipped_samples: list[dict] = []
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("restore_blocked"):
                # Restore-отказ — не новый запрос: он увеличивает `blocked`
                # и отдельный счётчик, но не `requests` (ADR-0005, D4).
                klass = str(record["restore_blocked"])
                blocked[klass] = blocked.get(klass, 0) + 1
                restore_blocked[klass] = restore_blocked.get(klass, 0) + 1
                continue
            requests += 1
            if "new" in record:
                fresh += 1
            skipped = int(record.get("skipped_user") or 0)
            if skipped:
                skipped_user += skipped
                skipped_requests += 1
            samples = record.get("skipped_user_samples")
            if isinstance(samples, list):
                skipped_samples.extend(item for item in samples if isinstance(item, dict))
                skipped_samples = skipped_samples[-5:]
            for klass, count in (record.get("masked") or {}).items():
                masked[klass] = masked.get(klass, 0) + int(count)
            for klass, values in (record.get("new") or {}).items():
                # «new» — впервые встреченные сегодня псевдонимы: их сумма и есть
                # число разных значений, в отличие от «masked» (срабатываний).
                if isinstance(values, list):
                    unique[klass] = unique.get(klass, 0) + len(values)
            if record.get("blocked"):
                klass = str(record["blocked"])
                blocked[klass] = blocked.get(klass, 0) + 1
        return {
            "day": date.today().isoformat(),
            "requests": requests,
            "masked": dict(sorted(masked.items(), key=lambda kv: -kv[1])),
            "unique": dict(sorted(unique.items(), key=lambda kv: -kv[1])),
            # Часть строк написана до появления поля new: «разные значения»
            # за такой день неполные, и сводка обязана это сказать.
            "unique_partial": 0 < fresh < requests,
            "blocked": dict(sorted(blocked.items(), key=lambda kv: -kv[1])),
            "restore_blocked": dict(sorted(restore_blocked.items(), key=lambda kv: -kv[1])),
            "skipped_user": skipped_user,
            "skipped_requests": skipped_requests,
            "skipped_samples": skipped_samples,
        }

    def cache_stats(self) -> dict | None:
        """Статистика кеша детекции из `state/cache.json`, который пишет прокси."""
        data = read_json(self.root / "state" / "cache.json", None)
        if not isinstance(data, dict) or "hits" not in data:
            return None
        hits = int(data.get("hits") or 0)
        misses = int(data.get("misses") or 0)
        total = hits + misses
        return {
            "hits": hits,
            "misses": misses,
            "hit_rate": round(hits / total * 100, 1) if total else 0.0,
            "size": int(data.get("size") or 0),
            "limit": int(data.get("limit") or 0),
            "time": data.get("time"),
        }

    def policy_summary(self) -> dict:
        policy = self._policy()
        return {
            "mode": policy.mode,
            "markers": list(policy.markers),
            "allow": [rule.name for rule in policy.allow],
            "actions": dict(policy.actions),
        }

    def settings(self) -> dict:
        policy = self._policy()
        return {
            "mode": policy.mode,
            "images_blocked": policy.action_for("image") == "block",
            "secrets": policy.action_for("secret_assign"),
            "markers": policy.action_for("marker"),
            "budget_ms": policy.limits.budget_ms,
        }

    def candidate_value(self, item: Mapping[str, Any]) -> str | None:
        """Значение по клику: цитата из сессии по хешу."""
        kind = item.get("kind")
        if kind in ("missed_pii", "boundary"):
            return self._find_missed_value(item)
        return None

    def _find_missed_value(self, item: Mapping[str, Any]) -> str | None:
        """Перечитать блок сессии и найти исходную цитату по длине и хешу.

        Хеш считается по исходному участку, поэтому смена политики не ломает показ.
        """
        root = Path(self.review_config()["sessions"])
        return review.find_quote(root, item)

    def suggest_rules(self, limit: int = 5) -> dict:
        """Попросить модель предложить правила по пропускам аудита."""
        config = self.review_config()
        reviewer = review.LocalReviewer(config["base_url"], config["model"])
        reviewer.ensure_available()
        result = rule_suggest.suggest_rules(
            self._policy(),
            Path(config["sessions"]),
            self.suggestions(),
            lambda prompt: reviewer.ask_json(prompt, rule_suggest.SYSTEM_PROMPT),
            limit=limit,
            report_dir=self.audit_dir,
        )
        self._log("rules_suggested", created=result["created"], attempted=result["attempted"])
        return result

    def rules(self) -> dict:
        """Снимок всех правил: что действует сейчас и какие значения допустимы."""
        return rules.rules_view(self._policy(), read_json(self.policy_path, {}))

    def save_rules(self, data: Mapping[str, Any]) -> dict:
        """Записать правку правил с бэкапом. Ошибка валидации — исключение."""
        raw = read_json(self.policy_path, {})
        if not isinstance(raw, dict):
            raise ValueError("policy.json повреждён: ожидался объект")
        merged = rules.apply_edits(raw, data)
        before = json.dumps(raw, ensure_ascii=False, sort_keys=True)
        backup = self._backup_policy()
        write_json_atomic(self.policy_path, merged)
        self._policy_cache = (self.policy_path.stat().st_mtime, load_policy(self.policy_path))
        self.retention_days = int(self._policy().limits.retention_days)
        self.log("rules_saved", sections=",".join(sorted(map(str, data.keys()))), backup=str(backup))
        return {
            "rules": self.rules(),
            "backup": str(backup),
            "diff": build_diff(before, json.dumps(merged, ensure_ascii=False, sort_keys=True)),
        }

    def block_value(self, record: Mapping[str, Any]) -> dict:
        """Фраза блокировки по клику: пересобираем её из журнала сессий.

        Значение не сохраняется — оно уходит только в ответ на этот запрос.
        """
        root = self.review_config()["sessions"]
        started = time.monotonic()
        try:
            key = load_or_create_key(self.root / DEFAULT_KEY_PATH)
        except (OSError, ValueError):
            key = None
        try:
            found = recover.find_phrase(record, root, self._policy(), key=key)
        except recover.RecoverError as error:
            self.log("block_value", klass=str(record.get("class") or ""), found=False)
            raise ValueError(str(error)) from None
        self.log(
            "block_value",
            klass=str(record.get("class") or ""),
            found=True,
            how=found.how,
            ms=int((time.monotonic() - started) * 1000),
        )
        return {
            "value": found.value,
            "how": found.how,
            "matches": [
                {"session": match.session, "context": match.context} for match in found.matches
            ],
        }

    def log(self, event: str, **fields: Any) -> None:
        self.oplog.write(event, **fields)

    def _log(self, event: str, **fields: Any) -> None:
        self.log(event, **fields)

    def audit_runs(self, limit: int = 10) -> list[dict]:
        """История запусков аудита: переживает перезапуск админки."""
        try:
            lines = self.runs_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        runs: list[dict] = []
        for line in lines[-limit:]:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                runs.append(record)
        return runs

    def hourly_counts(self) -> list[dict]:
        """Запросы по часам за сегодня, **в местной зоне**.

        Журнал хранит UTC; раньше час брался прямо из строки, и график был сдвинут
        на смещение зоны (для Москвы — на 3 часа).
        """
        buckets = [0] * 24
        path = self.audit_dir / f"{date.today().isoformat()}.jsonl"
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            stamp = str(record.get("time") or "")
            try:
                moment = datetime.fromisoformat(stamp)
            except ValueError:
                continue
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            hour = moment.astimezone().hour
            buckets[hour] += 1
        return [{"hour": hour, "requests": buckets[hour]} for hour in range(24)]

    def dashboard(self) -> dict:
        config = self.review_config()
        config["sessions"] = "<sessions>"
        proxy_log = OpLog(self.root / "state" / "proxy.log").tail(15)
        events = self.oplog.tail(15) + proxy_log
        events.sort(key=lambda item: str(item.get("time") or ""))
        return {
            "mode": self._policy().mode,
            "stats": self.request_stats(),
            "cache": self.cache_stats(),
            "hourly": self.hourly_counts(),
            "last_request": self.last_request(),
            "audit_runs": self.audit_runs(10),
            "last_report": self.last_report(),
            "review": config,
            "logs": events[-20:],
            "proxy": self._probe_http("http://127.0.0.1:8787/health"),
            "model": self._probe_model(config["base_url"]),
        }

    def last_request(self) -> dict | None:
        """Последняя строка журнала: когда, сколько и что замаскировано."""
        path = self.audit_dir / f"{date.today().isoformat()}.jsonl"
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return None
        for line in reversed(lines):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            masked = record.get("masked") or {}
            top = sorted(masked.items(), key=lambda item: -item[1])[:6] if isinstance(masked, dict) else []
            return {
                "time": record.get("time"),
                "bytes": record.get("bytes"),
                "blocked": record.get("blocked"),
                "masked": dict(top),
            }
        return None

    def check_text(self, text: str) -> dict:
        """Что уйдёт провайдеру: маскировка тем же кодом, что в горячем пути.

        Текст никуда не отправляется и не сохраняется: в журнал попадают только
        классы и длина. Превью показывает метки `<PERSON>`, реальный запрос получит
        псевдоним `[[P_…]]`.
        """
        policy = self._policy()
        findings = scan.detect(text, policy)
        maskable = [finding for finding in findings if not policy.is_block(finding.klass)]
        counters: dict[str, dict[str, int]] = {}
        replacer_values: dict[tuple[str, str], str] = {}

        def replacer(finding) -> str:
            key = (finding.klass, finding.value)
            if key not in replacer_values:
                per_class = counters.setdefault(finding.klass, {})
                per_class[finding.value] = len(per_class) + 1
                replacer_values[key] = f"<{finding.klass.upper()}_{per_class[finding.value]}>"
            return replacer_values[key]

        masked = apply_mask(text, maskable, replacer) if maskable else text
        classes: dict[str, int] = {}
        for finding in maskable:
            classes[finding.klass] = classes.get(finding.klass, 0) + 1
        blocked = next((finding.klass for finding in findings if policy.is_block(finding.klass)), None)
        if policy.mode == "off":
            masked, classes, blocked = text, {}, None
        self.log(
            "check_text",
            chars=len(text),
            classes=sorted(classes),
            blocked=blocked,
            mode=policy.mode,
        )
        return {
            "masked": masked,
            "classes": dict(sorted(classes.items(), key=lambda item: -item[1])),
            "findings": len(findings),
            "blocked": blocked,
            "mode": policy.mode,
        }

    # --- аудит и процессы ---------------------------------------------

    def review_config(self) -> dict:
        settings = self._policy().review
        return {
            "base_url": settings.base_url,
            "model": settings.model,
            "sessions": settings.sessions or str(Path.home() / ".dsh" / "sessions"),
            "days": settings.days,
            "limit": settings.limit,
            "per_session": settings.per_session,
        }

    def review_status(self) -> dict:
        with self._review_lock:
            status = dict(self._review_status)
        status["last_report"] = self.last_report()
        status["config"] = self.review_config()
        status["cursor"] = self.cursor_info()
        if status.get("summary") is None:
            history = self.audit_runs(1)
            status["last_run"] = history[-1] if history else None
        return status

    def cursor_info(self) -> dict:
        """Что запомнил курсор аудита: сколько сессий и событий уже проверено."""
        entries = review.load_cursor(self.cursor_path)
        return {
            "path": str(self.cursor_path),
            "sessions": len(entries),
            "events": sum(int(entry.get("events") or 0) for entry in entries.values()),
        }

    def last_report(self) -> dict | None:
        files = sorted(self.audit_dir.glob("review-*.json"), key=lambda path: path.stat().st_mtime)
        if not files:
            return None
        data = read_json(files[-1], {})
        if not isinstance(data, dict):
            return None
        return {
            "file": files[-1].name,
            "id": data.get("id"),
            "date": data.get("date"),
            "started_at": data.get("started_at"),
            "finished_at": data.get("finished_at") or data.get("generated_at"),
            "model": data.get("model"),
            "sessions": data.get("sessions"),
            "chunks": data.get("chunks"),
            "masked_known": data.get("masked_known"),
            "findings": len(data.get("findings") or []),
            "boundaries": len(data.get("boundaries") or []),
            "errors": len(data.get("errors") or []),
        }

    def start_review(
        self,
        days: int | None = None,
        limit: int | None = None,
        per_session: int | None = None,
        no_llm: bool = False,
        resume: bool = False,
    ) -> bool:
        with self._review_lock:
            if self._review_status["state"] == "running":
                return False
            self._review_cancel.clear()
            self._review_status = {
                "state": "running",
                "started": datetime.now().isoformat(timespec="seconds"),
                "finished": None,
                "summary": None,
                "error": None,
                "processed": 0,
            }
        config = self.review_config()
        self._log(
            "review_start",
            model=config["model"],
            days=_requested(days, config["days"]),
            limit=_requested(limit, config["limit"]),
            no_llm=no_llm,
            resume=resume,
        )
        thread = threading.Thread(
            target=self._review_job,
            args=(config, days, limit, per_session, no_llm, resume),
            daemon=True,
            name="review",
        )
        thread.start()
        return True

    def _review_job(self, config: dict, days, limit, per_session, no_llm, resume=False) -> None:
        try:
            policy = self._policy()
            reviewer = None
            if not no_llm:
                client = review.LocalReviewer(config["base_url"], config["model"])
                client.ensure_available()  # иначе прогон молча закончится ошибками
                reviewer = client.ask
            report = review.run_review(
                Path(config["sessions"]),
                policy,
                reviewer,
                days=_requested(days, config["days"]),
                limit=_requested(limit, config["limit"]),
                per_session=_requested(per_session, config["per_session"]),
                report_dir=self.audit_dir,
                model=config["model"],
                should_stop=self._review_cancel.is_set,
                on_progress=self._review_progress,
                cursor_path=self.cursor_path,
                resume=bool(resume),
            )
            summary = {
                "sessions": report.sessions,
                "chunks": report.chunks,
                "masked_known": report.masked_known,
                "findings": len(report.findings),
                "boundaries": len(report.boundaries),
                "errors": len(report.errors),
                "cancelled": report.cancelled,
                "resumed": report.resumed,
                "skipped_events": report.skipped_events,
            }
            self._finish_review("done", summary=summary)
        except Exception as error:  # noqa: BLE001 - фоновой задаче нельзя падать молча
            self._finish_review("error", error=f"{error.__class__.__name__}: {error}")

    def _review_progress(self, processed: int) -> None:
        with self._review_lock:
            self._review_status["processed"] = processed

    def cancel_review(self) -> bool:
        """Остановить долгий прогон: поток проверит флаг после текущего фрагмента."""
        with self._review_lock:
            if self._review_status["state"] != "running":
                return False
            self._review_cancel.set()
        self._log("review_cancel")
        return True

    def _finish_review(self, state: str, summary: dict | None = None, error: str | None = None) -> None:
        with self._review_lock:
            self._review_status.update(
                {
                    "state": state,
                    "finished": datetime.now().isoformat(timespec="seconds"),
                    "summary": summary,
                    "error": error,
                }
            )
            record = {
                "started": self._review_status["started"],
                "finished": self._review_status["finished"],
                "state": state,
                "model": self.review_config()["model"],
                "summary": summary,
                "error": error,
            }
        self._log("review_done", state=state, error=error, **(summary or {}))
        try:
            append_line(self.runs_path, json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            return

    def processes(self) -> dict:
        config = self.review_config()
        reports = sorted(self.audit_dir.glob("review-*.json"))
        journal_files = sorted(self.audit_dir.glob("*.jsonl"))
        journal = []
        for path in journal_files[-7:]:
            try:
                journal.append({"name": path.name, "bytes": path.stat().st_size})
            except OSError:
                continue
        with self._review_lock:
            review_state = self._review_status["state"]
        return {
            "admin": {
                "version": __version__,
                "uptime_s": int(time.time() - self.started_at),
                "port": getattr(self, "admin_port", None),
            },
            "proxy": self._probe_http("http://127.0.0.1:8787/health"),
            "model": self._probe_model(config["base_url"]),
            "audit": {
                "state": review_state,
                "reports": len(reports),
                "last": self.last_report(),
            },
            "journal": {
                "retention_days": self.retention_days,
                "files": journal,
                "bytes_total": sum(item["bytes"] for item in journal),
            },
            "autostart": self.autostart(),
            "review": config,
        }

    def autostart(self) -> dict:
        """Состояние задач планировщика: зарегистрированы или нет.

        `schtasks /Query` проверяется по коду возврата, а не по тексту: вывод
        локализован, и разбирать «Готово»/«Running» значило бы зависеть от локали.
        """
        return {
            "available": services.available(),
            "supervisor": {
                "task": services.SUPERVISOR_TASK,
                "installed": services.task_installed(services.SUPERVISOR_TASK),
            },
            "audit": {
                "task": services.AUDIT_TASK,
                "installed": services.task_installed(services.AUDIT_TASK),
            },
        }

    def restart_proxy(self) -> dict:
        """Перезапустить прокси. В едином процессе — только отчёт, не убийство себя."""
        if os.environ.get("REDACTRAIL_UNIFIED") == "1":
            self.log("proxy_restart", unified=True)
            return {
                "ok": True,
                "unified": True,
                "restarted": False,
                "actions": [],
                "message": (
                    "Единый процесс: политика перечитывается автоматически. "
                    "Для смены кода закройте и запустите приложение заново."
                ),
            }
        report = services.restart_proxy()
        self.log(
            "proxy_restart",
            ok=report.get("ok"),
            actions=",".join(report.get("actions") or []) or "-",
        )
        return report

    @staticmethod
    def _probe_http(url: str, timeout: float = 1.0) -> dict:
        try:
            with urlopen(url, timeout=timeout) as response:  # noqa: S310 - только локальные адреса
                body = response.read(200).decode("utf-8", "replace")
            return {"url": url, "reachable": True, "status": response.status, "body": body}
        except (URLError, OSError, ValueError) as error:
            return {"url": url, "reachable": False, "error": str(error)[:120]}

    @classmethod
    def _probe_model(cls, base_url: str) -> dict:
        models_url = base_url.rstrip("/")
        if models_url.endswith("/chat/completions"):
            models_url = models_url[: -len("/chat/completions")] + "/models"
        try:
            with urlopen(models_url, timeout=1.5) as response:  # noqa: S310 - локальный хост
                raw = response.read(65536).decode("utf-8", "replace")
                status = response.status
        except (URLError, OSError, ValueError) as error:
            return {"models_url": models_url, "reachable": False, "error": str(error)[:120]}
        models: list[str] = []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {}
        entries = data.get("data") or data.get("models") or []
        for item in entries:
            if isinstance(item, dict):
                name = item.get("id") or item.get("name")
                if name:
                    models.append(str(name))
        return {"models_url": models_url, "reachable": True, "status": status, "models": models[:10]}

    def _backup_policy(self) -> Path:
        """Копия policy.json рядом с состоянием: в корне репозитория ей не место."""
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        backup = self.backups_dir / f"policy-{datetime.now():%Y%m%d-%H%M%S-%f}.json"
        backup.write_bytes(self.policy_path.read_bytes())
        # Бэкапы не копятся бесконечно: держим 50 последних.
        try:
            older = sorted(self.backups_dir.glob("policy-*.json"))[:-50]
            for path in older:
                path.unlink(missing_ok=True)
        except OSError:
            pass
        return backup

    def update_settings(self, data: Mapping[str, Any]) -> dict:
        """Правка policy.json из админки: бэкап, атомарная запись, те же поля."""
        policy = read_json(self.policy_path, {})
        if not isinstance(policy, dict):
            raise ValueError("policy.json повреждён")
        actions = dict(policy.get("actions") or {})

        if "mode" in data:
            mode = str(data["mode"])
            if mode not in ("strict", "audit", "off"):
                raise ValueError(f"неизвестный режим {mode!r}")
            policy["mode"] = mode
        if "images_blocked" in data:
            value = "block" if bool(data["images_blocked"]) else "allow"
            actions["image"] = value
            actions["document"] = value
        if "secrets" in data:
            value = str(data["secrets"])
            if value not in ("mask", "block", "allow"):
                raise ValueError(f"недопустимое действие для секретов: {value!r}")
            for klass in ("private_key", "secret_token", "secret_assign"):
                actions[klass] = value
        if "markers" in data:
            value = str(data["markers"])
            if value not in ("mask", "block", "allow"):
                raise ValueError(f"недопустимое действие для маркеров: {value!r}")
            actions["marker"] = value
        policy["actions"] = actions

        if "review" in data:
            raw = data["review"]
            if not isinstance(raw, Mapping):
                raise ValueError("review должен быть объектом")
            current = dict(policy.get("review") or {})
            for key in ("base_url", "model", "sessions"):
                if key in raw:
                    value = raw[key]
                    if not isinstance(value, str):
                        raise ValueError(f"review.{key} должен быть строкой")
                    current[key] = value.strip()
            for key in ("days", "limit", "per_session"):
                if key in raw:
                    value = int(raw[key])
                    if value < 1:
                        raise ValueError(f"review.{key} меньше 1")
                    current[key] = value
            policy["review"] = current

        backup = self._backup_policy()
        write_json_atomic(self.policy_path, policy)
        self._log("settings_saved", keys=sorted(map(str, data.keys())), backup=str(backup))
        return {"settings": self.settings(), "backup": str(backup)}

    # --- применение правок -------------------------------------------

    def proposed_changes(self) -> list[dict]:
        """Что изменится в policy.json по принятым предложениям."""
        policy = read_json(self.policy_path, {})
        if not isinstance(policy, dict):
            policy = {}
        markers = list(policy.get("markers", []))
        allow = list(policy.get("allow", []))
        changes: list[dict] = []
        for item in self.suggestions():
            if item.get("decision") != "accepted":
                continue
            kind = item.get("kind")
            payload = item.get("payload")
            if kind == "remove_marker" and isinstance(payload, str):
                if payload in markers:
                    markers.remove(payload)
                    changes.append({"suggestion": item["id"], "action": "remove_marker", "value": payload})
            elif kind == "add_marker" and isinstance(payload, str):
                if payload not in markers:
                    markers.append(payload)
                    changes.append({"suggestion": item["id"], "action": "add_marker", "value": payload})
            elif kind == "add_allow" and isinstance(payload, Mapping):
                rule = {
                    "name": str(payload.get("name", "review")),
                    "pattern": str(payload.get("pattern", "")),
                    "classes": list(payload.get("classes", ["*"])),
                }
                if rule["pattern"] and not any(r.get("name") == rule["name"] for r in allow if isinstance(r, dict)):
                    allow.append(rule)
                    changes.append({"suggestion": item["id"], "action": "add_allow", "value": rule["name"]})
            elif kind in ("add_allowed_field", "add_allowed_block", "add_allowed_role") and isinstance(payload, str) and payload:
                key = {
                    "add_allowed_field": "allowed_fields",
                    "add_allowed_block": "allowed_block_types",
                    "add_allowed_role": "allowed_roles",
                }[kind]
                request = policy.get("request") or {}
                values = list(request.get(key) or [])
                if payload not in values:
                    values.append(payload)
                    request[key] = values
                    policy["request"] = request
                    changes.append({"suggestion": item["id"], "action": kind, "value": payload})
            elif kind in ("add_surname", "unknown"):
                changes.append({"suggestion": item["id"], "action": str(kind), "value": "требует M4"})
            elif kind == "rule_patch" and isinstance(payload, Mapping):
                pattern = str(payload.get("pattern") or "")
                flags = str(payload.get("flags") or "")
                klass = str(payload.get("class") or item.get("class") or "")
                reason = rule_suggest.validate_rule(pattern, flags, self._policy(), klass)
                if reason:
                    changes.append(
                        {"suggestion": item["id"], "action": "rule_error", "value": reason}
                    )
                    continue
                name = (
                    "model-"
                    + re.sub(r"\W+", "-", klass)[:20]
                    + "-"
                    + hashlib.sha256((klass + pattern + flags).encode("utf-8")).hexdigest()[:8]
                )
                changes.append(
                    {
                        "suggestion": item["id"],
                        "action": "add_extra_rule",
                        "value": pattern,
                        "name": name,
                        "class": klass,
                        "flags": flags,
                        "explanation": str(payload.get("explanation") or "")[:300],
                    }
                )
        return changes

    def apply(self) -> dict:
        policy = read_json(self.policy_path, {})
        if not isinstance(policy, dict):
            raise ValueError("policy.json повреждён")
        before = json.dumps(policy, ensure_ascii=False, sort_keys=True)
        changes = self.proposed_changes()

        markers = list(policy.get("markers", []))
        allow = list(policy.get("allow", []))
        for change in changes:
            if change["action"] == "remove_marker":
                markers = [m for m in markers if m != change["value"]]
            elif change["action"] == "add_marker":
                if change["value"] not in markers:
                    markers.append(change["value"])
            elif change["action"] == "add_allow":
                item = next(
                    (s for s in self.suggestions() if s.get("id") == change["suggestion"]),
                    None,
                )
                payload = (item or {}).get("payload") or {}
                allow.append(
                    {
                        "name": str(payload.get("name", "review")),
                        "pattern": str(payload.get("pattern", "")),
                        "classes": list(payload.get("classes", ["*"])),
                    }
                )
            elif change["action"] in ("add_allowed_field", "add_allowed_block", "add_allowed_role"):
                key = {
                    "add_allowed_field": "allowed_fields",
                    "add_allowed_block": "allowed_block_types",
                    "add_allowed_role": "allowed_roles",
                }[change["action"]]
                request = dict(policy.get("request") or {})
                values = list(request.get(key) or [])
                if change["value"] not in values:
                    values.append(change["value"])
                request[key] = values
                policy["request"] = request
            elif change["action"] == "add_extra_rule":
                extra = list(policy.get("extra_rules") or [])
                exists = any(
                    isinstance(entry, Mapping)
                    and entry.get("class") == change.get("class")
                    and entry.get("pattern") == change.get("value")
                    for entry in extra
                )
                if not exists:
                    extra.append(
                        {
                            "name": change.get("name"),
                            "class": change.get("class"),
                            "pattern": change.get("value"),
                            "flags": change.get("flags", ""),
                            "explanation": change.get("explanation", ""),
                        }
                    )
                    policy["extra_rules"] = extra
        policy["markers"] = markers
        policy["allow"] = allow

        backup = self._backup_policy()
        write_json_atomic(self.policy_path, policy)
        self._log("policy_apply", changes=len(changes), backup=str(backup))

        covered: set[str] = set()
        for change in changes:
            if change.get("action") != "add_extra_rule":
                continue
            item = next(
                (s for s in self.suggestions() if s.get("id") == change.get("suggestion")), None
            )
            evidence = (item or {}).get("evidence") or {}
            digest = str(evidence.get("hash") or "")
            if digest:
                covered.add(digest)

        for item in self.suggestions():
            if item.get("decision") == "accepted":
                self.set_decision(str(item["id"]), "applied")
            elif (
                item.get("kind") == "missed_pii"
                and item.get("decision") == "pending"
                and str(item.get("hash") or "") in covered
            ):
                # Находка закрыта принятым правилом: убираем из «ждут решения».
                self.set_decision(str(item["id"]), "covered")
        return {
            "applied": changes,
            "backup": str(backup),
            "diff": build_diff(before, json.dumps(policy, ensure_ascii=False, sort_keys=True)),
        }


def review_signature() -> dict:
    """Диагностика: какой модуль аудита загружен и что фильтруется."""
    import inspect

    source = inspect.getsource(review.run_review)
    sample = review.meaningful_findings([{"category": "person", "quote": "abc"}])
    return {
        "file": review.__file__,
        "noise_filter": "len(quote) < 4" in source,
        "short_quote_passes": len(sample),
    }


def build_diff(before: str, after: str) -> list[str]:
    """Простой построчный diff: достаточно, чтобы увидеть правку."""
    import difflib

    return list(
        difflib.unified_diff(
            json.dumps(json.loads(before), ensure_ascii=False, indent=2, sort_keys=True).splitlines(),
            json.dumps(json.loads(after), ensure_ascii=False, indent=2, sort_keys=True).splitlines(),
            "policy.json",
            "policy.json (новый)",
            lineterm="",
        )
    )


class AdminHandler(BaseHTTPRequestHandler):
    server: "AdminServer"
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        if self._limited():
            self._json(429, {"error": "слишком много запросов"})
            return
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        # Локальный браузер может не присылать cookie (настройки приватности, IP-хост).
        # Чтение по loopback разрешаем без токена; мутации всё равно требуют его.
        trusted = self._authorised() or self._bootstrap_allowed(query)
        if parts.path in ("/", "/admin"):
            if not trusted:
                self._json(401, {"error": "нужен токен"})
                return
            self._cookie_header = True
            if parts.path == "/admin":
                self._redirect("/")
            else:
                self._html()
            return
        if not trusted:
            self._json(401, {"error": "нужен токен"})
            return
        if parts.path == "/api/state":
            self._json(200, self._state())
        elif parts.path == "/api/dashboard":
            self._json(200, self.server.state.dashboard())
        elif parts.path == "/api/processes":
            self._json(200, self.server.state.processes())
        elif parts.path == "/api/review/status":
            self._json(200, self.server.state.review_status())
        elif parts.path == "/api/rules":
            self._json(200, self.server.state.rules())
        elif parts.path.startswith("/api/candidates/"):
            # Значения ПДн — только по явному клику из админки (с токеном).
            if not self._authorised():
                self._json(401, {"error": "нужен токен"})
                return
            self._value(parts.path.rsplit("/", 1)[-1])
        else:
            self._json(404, {"error": "неизвестный путь"})

    def do_POST(self) -> None:  # noqa: N802
        if self._limited():
            self._json(429, {"error": "слишком много запросов"})
            return
        # Тело читаем сразу и целиком: иначе в keep-alive остаются байты и следующий
        # запрос на том же соединении ломается («{}POST» в строке запроса).
        body = self._read_body()
        if not self._authorised(origin_check=True) and not self._same_origin_post():
            self._json(403, {"error": "отказано"})
            return
        if self._bad_body:
            self._json(400, {"error": "тело запроса не UTF-8"})
            return
        parts = urlsplit(self.path)
        if parts.path == "/api/policy/apply":
            try:
                self._json(200, self.server.state.apply())
            except Exception as error:  # noqa: BLE001
                self._json(400, {"error": str(error)})
            return
        if parts.path == "/api/settings":
            try:
                payload = json.loads(body or "{}")
                self._json(200, self.server.state.update_settings(payload))
            except (ValueError, json.JSONDecodeError) as error:
                self._json(400, {"error": str(error)})
            return
        if parts.path == "/api/rules":
            try:
                payload = json.loads(body or "{}")
                self._json(200, self.server.state.save_rules(payload))
            except (ValueError, json.JSONDecodeError) as error:
                self._json(400, {"error": str(error)})
            return
        if parts.path == "/api/rules/suggest":
            try:
                payload = json.loads(body or "{}")
                limit = int(payload.get("limit") or 5)
                self._json(200, self.server.state.suggest_rules(limit=limit))
            except Exception as error:  # noqa: BLE001 - модель может быть недоступна
                self._json(400, {"error": str(error)})
            return
        if parts.path == "/api/blocks/value":
            try:
                payload = json.loads(body or "{}")
            except json.JSONDecodeError:
                payload = {}
            try:
                self._json(200, self.server.state.block_value(payload))
            except ValueError as error:
                self._json(404, {"error": str(error)})
            return
        if parts.path == "/api/blocks/review":
            try:
                items = review.block_suggestions(
                    self.server.state.audit_dir, days=7, policy=self.server.state._policy()
                )
                added = review.merge_suggestions(
                    self.server.state.audit_dir, date.today().isoformat(), items
                )
                self.server.state.log("blocks_review", found=len(items), added=added)
                self._json(200, {"found": len(items), "added": added})
            except Exception as error:  # noqa: BLE001
                self._json(400, {"error": str(error)})
            return
        if parts.path == "/api/blocks/suggest":
            try:
                payload = json.loads(body or "{}")
            except json.JSONDecodeError:
                payload = {}
            where = str(payload.get("where") or "")
            klass = str(payload.get("class") or "")
            detail = review.block_detail(where)
            if not detail or klass not in ("unknown_field", "unknown_block"):
                self._json(400, {"error": "в записи нет имени поля или типа блока"})
                return
            kind = (
                "add_allowed_role"
                if "роль" in where
                else ("add_allowed_field" if klass == "unknown_field" else "add_allowed_block")
            )
            allowed = {
                "add_allowed_field": set(self.server.state._policy().request.allowed_fields),
                "add_allowed_block": set(self.server.state._policy().request.allowed_block_types),
                "add_allowed_role": set(self.server.state._policy().request.allowed_roles),
            }[kind]
            if detail in allowed:
                self._json(200, {"added": 0, "detail": detail, "note": "уже разрешено"})
                return
            item = {
                "id": "b-" + hashlib.sha256(f"{kind}:{detail}".encode("utf-8")).hexdigest()[:10],
                "class": klass,
                "kind": kind,
                "payload": detail,
                "verdict": "частое срабатывание",
                "count": 1,
                "window": f"поле или тип: {detail}",
                "action": f"разрешить {detail}",
            }
            added = review.merge_suggestions(
                self.server.state.audit_dir, date.today().isoformat(), [item]
            )
            self._json(200, {"added": added, "detail": detail})
            return
        if parts.path == "/api/review/cancel":
            self._json(200, {"cancelled": self.server.state.cancel_review()})
            return
        if parts.path == "/api/review/run":
            try:
                payload = json.loads(body or "{}")
            except json.JSONDecodeError:
                payload = {}
            started = self.server.state.start_review(
                days=payload.get("days"),
                limit=payload.get("limit"),
                per_session=payload.get("per_session"),
                no_llm=bool(payload.get("no_llm")),
                resume=bool(payload.get("resume")),
            )
            self._json(200 if started else 409, {"started": started, "status": self.server.state.review_status()})
            return
        if parts.path == "/api/proxy/restart":
            self._json(200, self.server.state.restart_proxy())
            return
        if parts.path == "/api/check":
            try:
                payload = json.loads(body or "{}")
            except json.JSONDecodeError:
                self._json(400, {"error": "не JSON"})
                return
            text = payload.get("text") if isinstance(payload, dict) else None
            if not isinstance(text, str):
                self._json(400, {"error": "нужно поле text"})
                return
            if len(text) > 20000:
                self._json(400, {"error": "слишком длинный текст, максимум 20 000 символов"})
                return
            self._json(200, self.server.state.check_text(text))
            return
        segments = parts.path.strip("/").split("/")
        if len(segments) == 4 and segments[0] == "api" and segments[1] == "suggestions":
            suggestion_id, action = segments[2], segments[3]
            if action in ("accept", "reject"):
                known = {str(s.get("id")) for s in self.server.state.suggestions()}
                if suggestion_id not in known:
                    self._json(404, {"error": "нет такого предложения"})
                    return
                self.server.state.set_decision(suggestion_id, "accepted" if action == "accept" else "rejected")
                self._json(200, {"ok": True})
                return
        self._json(404, {"error": "неизвестный путь"})

    # --- проверки -----------------------------------------------------

    def _limited(self) -> bool:
        """Простой лимит запросов в секунду с одного адреса."""
        now = time.monotonic()
        with self.server._rate_lock:
            window = self.server._rate.setdefault(self.client_address[0], [])
            window[:] = [stamp for stamp in window if now - stamp < 1.0]
            if len(window) >= RATE_LIMIT:
                return True
            window.append(now)
        return False

    def _fetch_metadata_ok(self) -> bool:
        """Fetch Metadata: чужой сайт не должен инициировать запросы к админке.

        Заголовок присылают современные браузеры; без него (скрипты, тесты)
        проверка не мешает — Origin/Host остаются основным барьером.
        """
        site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        return site in ("", "same-origin", "none")

    def _authorised(self, origin_check: bool = False) -> bool:
        if not self._fetch_metadata_ok():
            return False
        token = self.headers.get("X-Admin-Token") or ""
        cookie = self.headers.get("Cookie") or ""
        if not token and "admin_token=" in cookie:
            token = cookie.split("admin_token=", 1)[1].split(";", 1)[0]
        if not hmac.compare_digest(token, self.server.token):
            return False
        if origin_check:
            origin = self.headers.get("Origin")
            if origin and origin not in (f"http://127.0.0.1:{self.server.port}", f"http://localhost:{self.server.port}"):
                return False
        return True

    def _same_origin_post(self) -> bool:
        """Запрос со страницы самой админки: Origin совпадает с адресом сервера.

        Нужен на случай, когда браузер не присылает cookie. Чужой Origin не пройдёт,
        запрос без Origin (сторонний скрипт) — тоже.
        """
        if not self._fetch_metadata_ok():
            return False
        origin = self.headers.get("Origin") or ""
        port = self.server.port
        if origin not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
            return False
        return self.client_address[0] in ("127.0.0.1", "::1")

    def _bootstrap_allowed(self, query: Mapping[str, list[str]]) -> bool:
        """Вход для локального браузера: без токена, но только с этого хоста.

        Токен остаётся вторым способом. Смысл послабления: админка живёт на loopback,
        а набирать 64 символа вручную неудобно. Чужая страница не пройдёт: запрос с
        `Origin` отклоняется, `Host` сверяется с портом сервера.
        """
        if "token" in query:
            return query["token"][0] == self.server.token
        if not self._fetch_metadata_ok():
            return False
        if self.headers.get("Origin"):
            return False
        host = (self.headers.get("Host") or "").lower()
        port = self.server.port
        if host not in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"):
            return False
        return self.client_address[0] in ("127.0.0.1", "::1")

    def _redirect(self, location: str) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if getattr(self, "_cookie_header", False):
            self.send_header("Set-Cookie", f"admin_token={self.server.token}; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()

    def _read_body(self) -> str:
        self._bad_body = False
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return ""
        if length <= 0 or length > 65536:
            return ""
        try:
            self.connection.settimeout(READ_TIMEOUT)
            raw = self.rfile.read(length)
        except (TimeoutError, OSError):
            return ""
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            self._bad_body = True
            return ""

    def _state(self) -> dict:
        suggestions = self.server.state.suggestions()
        return {
            "version": __version__,
            "mode": self.server.state.policy_summary()["mode"],
            "settings": self.server.state.settings(),
            "stats": self.server.state.request_stats(),
            "cache": self.server.state.cache_stats(),
            "suggestions": suggestions,
            "blocks": self.server.state.blocks(),
            "changes": self.server.state.proposed_changes(),
            "pending": sum(1 for s in suggestions if s.get("decision") == "pending"),
            "build": review_signature(),
        }

    def _value(self, suggestion_id: str) -> None:
        items = {str(s.get("id")): s for s in self.server.state.suggestions()}
        item = items.get(suggestion_id)
        if item is None:
            self._json(404, {"error": "нет такого предложения"})
            return
        value = self.server.state.candidate_value(item)
        if value is None:
            self._json(
                403,
                {"error": "значение показывается только для кандидатов в allow-лист и находок аудита"},
            )
            return
        self._json(200, {"value": value})

    # --- ответы -------------------------------------------------------

    def _cookie(self) -> None:
        self._cookie_header = True

    def _json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _html(self) -> None:
        body = PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'none'; frame-ancestors 'none'",
        )
        self.send_header("X-Frame-Options", "DENY")
        if getattr(self, "_cookie_header", False):
            self.send_header("Set-Cookie", f"admin_token={self.server.token}; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class AdminServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address: tuple[str, int], root: Path, token: str) -> None:
        super().__init__(address, AdminHandler)
        self.root = root
        self.token = token
        self.state = AdminState(root)
        self.state.admin_port = self.server_address[1]
        self.state._log("admin_start", port=self.server_address[1], root=str(root), version=__version__)
        self.port = self.server_address[1]
        self._rate_lock = threading.Lock()
        self._rate: dict[str, list[float]] = {}




def build_server(
    port: int = DEFAULT_PORT, root: str | Path = ".", token: str | None = None
) -> AdminServer:
    root_path = Path(root).resolve()
    admin_token = token or load_token(root_path / TOKEN_FILE)
    return AdminServer(("127.0.0.1", port), root_path, admin_token)


def _open_browser(url: str) -> None:
    """Открыть админку в браузере. Не критично, если не получилось."""
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001 - окружение без браузера не должно валить админку
        return


def write_admin_url(root: str | Path, port: int, token: str) -> str:
    """Сохранить ссылку на админку без токена; вернуть полную ссылку для консоли.

    Токен не должен попадать в файлы и логи: в файле — только базовый адрес,
    полная ссылка печатается в консоль и открывается в браузере.
    """
    base = f"http://127.0.0.1:{port}/"
    try:
        path = Path(root) / "state" / "admin-url.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(base + "\n", encoding="utf-8")
    except OSError:
        pass
    return f"{base}?token={token}"


def main(argv: list[str] | None = None) -> int:
    enable_utf8_output()
    parser = argparse.ArgumentParser(description="Админка ревью redactrail")
    parser.add_argument("--port", type=int, default=int(os.environ.get("REDACTRAIL_ADMIN_PORT", DEFAULT_PORT)))
    parser.add_argument("--root", default=os.environ.get("REDACTRAIL_ROOT", "."))
    parser.add_argument("--no-browser", action="store_true", help="не открывать браузер автоматически")
    args = parser.parse_args(argv)

    server = build_server(port=args.port, root=args.root)
    url = write_admin_url(args.root, server.server_address[1], server.token)
    print(f"[redactrail admin] {url}")
    print("[redactrail admin] ссылка сохранена: state/admin-url.txt")
    if not args.no_browser:
        threading.Timer(0.7, _open_browser, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("[redactrail admin] остановлен")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
