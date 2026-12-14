---
worth: yes
where: redactrail/sanitizer.py:_secret_example
added: 2026-12-14
fixed: 2026-12-14
---

# Примеры секретов в кавычках и here-string блокировали чаты

Симптомы (время MSK):

- 14.12.2026 16:29:42 — `session-c04f491f-8dda-422c-8b92-aba3eb97bb0e`
  (privacy-proxy, «Исправление ошибки анимайзера в сеансе») и 16:35:09 —
  `session-140bebb3-eed7-445c-b5d7-49061a38c8a8` («Исправление ошибки
  анонимайзера и перезапуск»): `secret_assign` длины 26 в
  `input.command`, `messages[179]` и `messages[41]`. В `pwsh` here-string
  с Python-проверкой лежала строка `"password = 'hunter2secret'"` внутри
  двойных кавычек; оба чата умерли. Это закрыто ещё в коммите `2414816`
  (`_quoted_assignment_example`), здесь оставлено для полноты.
- 06.12.2026 23:49:33 и 23:49:54 — сессия
  `session-0b52abbe-4023-4bb6-9410-f82b930d93a1` (privacy-proxy,
  «Ты — независимый ревью…»), `secret_assign` длины 14 в
  `messages[59][1].input.command`. В `pwsh` была Python-заготовка
  в here-string, где внутри двойных кавычек лежал словарь с элементом
  `"dbPassword=hunter2hunter2"`. Чат умер после двух попыток.
- 09.12.2026 08:33:31 — сессия `session-c2a1ab65-700b-46a0-9770-cad09f0aa229`
  (DSH-1C, «Отладка обработки Яндекс Карт»), `secret_assign` длины 36 в
  `messages[35][1].input.content`, `secret_assign` в `write` файла
  `tools/probe-yandex.mjs`. В однокавычечной строке URL был синтетический
  `apikey=00000000-0000-0000-0000-000000000000`.
- 09.12.2026 10:36:09 — сессия `session-e8375d94-092c-4a49-a488-bf14dca0ce7c`
  (DSH-1C), тот же `secret_assign` длины 36 в `messages[43][1].input.content`
  при записи `tools/probe-route-now.mjs`. Оба чата DSH-1C умерли.
- 14.12.2026 17:12:00 — сессия `session-c3df868a-8b0b-4fea-9103-ba58894638f0`
  (wiki, «Что осталось из беклога»), `secret_token` длины 34 в
  `messages[119][1].input.command`. Это была повторная проверка после
  перезапуска: в `pwsh` here-string с JS-диагностикой лежал синтетический
  заголовок `Authorization: 'Bearer definitely-wrong-0123456789'`.
  Строка уже была в истории, и чат снова умер.
- Повторный прогон истории также нашёл `secret_token` длины 24 в нашем
  `apply_patch` к `docs/backlog/apply-patch-test-paths-not-recognized.md`:
  в inline-коде был пример `Bearer unit-http-bearer-…`. При включении strict
  этот патч тоже заблокировал бы сессию `session-edc3397c-3f83-47cc-b283-f961b0712637`,
  хотя в журнале блокировка не успела появиться (режим был `off`).

Причина. Бывшая `_quoted_assignment_example` срабатывала только для
`secret_assign`, только при `code=True` и только для двойных кавычек/бэктиков.
`scan.looks_like_code` узнаёт Go-подобные признаки (`func`, `return`, `!=`),
поэтому Python-here-string и JS-here-string в `pwsh` считались прозой.
Однокавычечные строки не отслеживались вовсе, `secret_token` и `private_key`
не исключались. В результате тестовые литералы в `write`/`pwsh`/`apply_patch`
оставались в истории и блокировали каждый следующий запрос.

Что сделано. `_secret_example` теперь:

- считает примером литерал в fenced-блоке документации;
- ищет строковый литерал в текущей строке с учётом `'`, `"`, `` ` `` и
  экранирования;
- для `secret_assign` исключает только случай, когда ключ и значение целиком
  лежат внутри одной строки (URL с `apikey=…`, `"dbPassword=…"`, пример
  в кавычках/бэктиках). Настоящее присваивание `$token='…'` или
  `password = '…'` вне кавычек по-прежнему блокируется;
- для `secret_token` исключает только очевидные заглушки (`wrong`, `test`,
  `fake`, `unit-`, `example`, …); реальный `Bearer` в кавычках остаётся
  блокируемым;
- `_secret_token_ok` не считает токеном обрезанный placeholder с `…`/`...`.

Значение всё равно маскируется в исходящем запросе; меняется только отказ
блокировать историю. Регрессии: `tests/test_sanitizer.py` —
`test_python_here_string_secret_example_is_masked_not_blocked`,
`test_single_quoted_url_apikey_example_is_masked_not_blocked`,
`test_inline_js_wrong_bearer_in_pwsh_is_masked_not_blocked`,
`test_real_bearer_in_pwsh_is_still_blocked`,
`test_fenced_markdown_token_example_is_masked_not_blocked`,
`test_markdown_placeholder_bearer_with_ellipsis_is_not_secret`.
