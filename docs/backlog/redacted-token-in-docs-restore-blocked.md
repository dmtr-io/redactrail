---
worth: yes
where: redactrail/sanitizer.py:has_redacted_tool_use_tokens
added: 2026-12-14
fixed: 2026-12-14
---

# Токены-примеры в правках документации обрывали ответ restore_blocked

Симптом. В сессии `session-8b437f00-6d86-44fb-9425-045ba24a064f`
(privacy-proxy, «Анонимайзер в чате геокодирования Яндекса») 09.12.2026
с 10:23:52 по 10:43:28 и с 15:47:19 по 15:57:59 MSK модель 19 раз получала
`ответ содержит неразвёрнутый токен в tool_use — удалите его из контекста
или начните новый чат`; один ход завершился смертью чата. В `state/proxy.log`
этим отказам соответствуют записи `restore_blocked tool_use input.content`
и `input.new_string` с токенами классов `user`, `person` и `secret_assign`.

По разбору сохранённых размышлений и следующих успешных вызовов это была
работа над `docs/backlog/*.md`, `CHANGELOG.md` и `AGENTS.md`: модель
переносила в текст документации идентификаторы токенов, которые только что
видела в журналах и диагностике. Ответы с такими примерами обрывались до
записи, и агенту приходилось повторять правку.

Причина. `has_redacted_tool_use_tokens` считал любой литерал вида
`[[SA_…]]`/`[[TK_…]]` в любом `tool_use.input` (кроме тестового файла)
заглушкой секрета, которую нельзя отдавать инструменту. Для документации
это неверно: токен там — пример/ссылка, он не разворачивается и не является
секретом. `_must_block` в `SseRestorer` проверял redacted-токены так же
широко.

Что сделано. `has_redacted_tool_use_tokens` и проверка в `_must_block`
срабатывают только на `is_protected_source(input)`: не тестовый файл-исходник.
В документации и тестах токен остаётся пометкой/примером; для `write` в
`notes.md` он заменяется на `[скрыто]` штатным `restore.unresolved=marker`,
а не рвёт поток. Секрет в реальном исходнике по-прежнему блокируется.
Регрессии: `tests/test_proxy.py::UnresolvedTokenTests`
`test_document_redacted_token_is_marked_not_blocked`,
`test_apply_patch_non_test_file_token_is_blocked` (protected source),
`test_apply_patch_test_file_token_is_allowed`.

Откуда всплыло. Разбор всех ошибок `restore_blocked` за 08–14.12.2026 и
повторный прогон сохранённых `tool/call` под текущим кодом.
