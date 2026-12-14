---
worth: yes
where: redactrail/sanitizer.py:_tool_paths
added: 2026-12-14
fixed: 2026-12-14
---

# apply_patch не передавал пути файлов, поэтому правки тестов блокировали чат

Симптом. 14.12.2026 в 16:44:37 MSK сессия
`session-c3df868a-8b0b-4fea-9103-ba58894638f0` (воркспейс `G:\project\wiki`)
после успешного `apply_patch` в `mcp/test/setup.test.mjs` получила на следующем
запросе отказ `secret_token (messages[81][1].input.input)`, HTTP 400,
`INVALID_REQUEST`. В `audit/blocks-2026-12-14.jsonl` — `hash`
`1057160230f920ba`, `length` 34, `decision` strict; хеш и длина совпали с
находкой `secret_token` в сохранённом аргументе `apply_patch`.
В тесте был синтетический литерал `Bearer unit-http-bearer-…` (34 символа).
Чат после отказа не продолжался.

Вторая сторона того же дефекта. В сессии
`session-1138c6d1-afba-45a5-a3e9-07cf12324f8c` (16:43:27–16:44:33 MSK)
модель пыталась дописать регрессионные тесты через `apply_patch` и шесть раз
получала `restore_blocked`: `ответ содержит неразвёрнутый токен в tool_use`
(`input.input`, токен redacted-класса). Она копировала в патч тестов
токеновидные фикстуры, которые до этого увидела в маскированном выводе чтения
тестов. Для `write_file` тестовый путь исключается, для `apply_patch` — нет.

Причина. У `apply_patch` нет отдельного поля `path`: целевые файлы перечислены
заголовками `*** Update File:` / `*** Add File:` / `*** Delete File:` /
`*** Move to:` внутри `input`. `_source_path` и `_is_source_input` смотрели
только ключи `path`, `file_path`, `filename`, `file`, поэтому для любого
`apply_patch` возвращали пустой путь. В результате:

- в исходящем запросе `block_redacted` оставался `True`, и литерал-пример в
  тестовом патче давал `BlockedRequest`, хотя тот же литерал в `write` по
  тестовому пути только маскировался;
- при разборе ответа `unresolved_tool_use_details` не видел тестового пути,
  считал токеновидные фикстуры незаменёнными токенами и обрывал поток
  `restore_error`.

Что сделано. `_tool_paths` разбирает заголовки `apply_patch`; `_is_test_input`
разрешает поблажки только когда все затронутые файлы — тесты. Пути учитываются
в `_is_source_input`, `_block_tool_use`, `_is_test_input`,
`unresolved_in_tool_use_input`, `unresolved_tool_use_details` и в новой
проверке `has_redacted_tool_use_tokens`. Смешанный патч, патч без заголовков и
не тестовый исходник по-прежнему блокируют токены и redacted-классы.
Добавлены регрессионные тесты в `tests/test_sanitizer.py`,
`tests/test_hardening.py` и `tests/test_proxy.py`.

Откуда всплыло. Сессия `session-c3df868a-8b0b-4fea-9103-ba58894638f0`,
шаг 38, `apply_patch` в `mcp/test/setup.test.mjs`; и сессия
`session-1138c6d1-afba-45a5-a3e9-07cf12324f8c`, шаг 47, попытки
`apply_patch` в `tests/test_entities.py` и `tests/test_sanitizer.py`.
