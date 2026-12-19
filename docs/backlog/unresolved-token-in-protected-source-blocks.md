---
worth: maybe
where: redactrail/proxy.py:SseRestorer._must_block
added: 2026-12-14
moved: 2026-12-19
wiki: Память/Беклог/redactrail/unresolved-token-in-protected-source-blocks
fixed: 2026-12-19
---

# Неразвёрнутый токен в исходнике/команде всё ещё обрывает ответ (4B)

Симптомы (MSK):

- 27.11–28.11.2026: `session-73798c7f-ae86-4ab8-abf3-faa21102d64b`
  («Правила работы из GitLab», 15 попыток), `session-7654de4c-1327-42eb-8e1c-fc96759919b8`
  (finance-app, 1), `session-47adb0f2-6014-4e37-a0b4-20fc21f5dbcd`
  (privacy-proxy, 38 ошибок, 4 смертельных хода). Сообщение версии до 0.1.58:
  «ответ содержит неразвёрнутый токен в tool_use — повторите запрос».
  06.12.2026: `session-f6957d77-0dc1-46e2-bf0c-01bd51c4289a` (10 ошибок,
  один мёртвый ход), `session-0b52abbe-4023-4bb6-9410-f82b930d93a1` (2).
- 08.12.2026: `session-04612d2d-7835-4401-b143-56ae415d7f58` (wiki,
  `restore_blocked tool_use input.command`, токен `[[U_…]]`),
  `session-b9c66952-bcb2-4d46-9f59-5b1637e66f7b` (edt, `input.command`,
  `[[U_…]]`).
- 09.12.2026: `session-8b437f00-6d86-44fb-9425-045ba24a064f` (геокодирование)
  — `restore_blocked tool_use` с токенами `user`/`person` в `input.content`
  и `input.new_string` (часть записей — документация, см.
  `redacted-token-in-docs-restore-blocked.md`).
- 14.12.2026: `session-1138c6d1-afba-45a5-a3e9-07cf12324f8c` — шесть
  `restore_blocked` в `apply_patch` тестов (закрыто
  `apply-patch-test-paths-not-recognized.md`).

Что уже не воспроизводится. С 0.1.58 неразвёрнутые токены в тексте и
содержимом документов заменяются пометкой `[скрыто]`, а тестовые файлы
(включая `apply_patch` и правки документации после 14.12) не блокируются.
Повторный прогон показывает, что старые события 08–09.12 в `input.command`
и `input.content` вне защищённых исходников теперь проходят как marker/pass.

Что осталось. Для защищённого исходника (`.go`, `.py`, `.ts`, … не из
тестового пути) неразвёрнутый токен вне строки по-прежнему даёт
`restore_blocked`: запись заглушки в код — порча файла. Это осознанный
4B/fail-closed, а не ложное срабатывание. Для пользователя выход — новый чат
или `python -m redactrail.repair --session <файл> --dry-run`; для агента —
писать тесты через тестовый путь или не копировать токены из вывода.
Нужно решить, добавлять ли автоматическую пометку/ремонт для исходников или
оставить отказ. Закреплено `tests/test_proxy.py`
`test_source_tool_use_token_is_blocked`,
`test_stream_tool_use_token_blocks_by_default` и
`tests/test_hardening.py::ToolUseBlockTests`.
