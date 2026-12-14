---
worth: yes
where: redactrail/policy.py:request
added: 2026-12-14
fixed: 2026-11-24
---

# Новые поля и роли запроса DSH блокировались как unknown_field

Симптом. 19.11.2026 в сессии `session-5d454908-bf36-4308-bb03-eb0184e37405`
(privacy-proxy, «Обсуждение и продолжение работы») анонимайзер 14 раз
отклонил запросы DSH с классом `unknown_field`:

- 14:41 MSK — неизвестное поле `output_config`;
- 15:30:50–15:34:34 MSK — роль `system` в `messages[649]` и `messages[0]`
  (запись `audit/blocks-2026-11-19.jsonl` для `messages[649]`);
- 15:36:55 MSK — ключ `defer_loading` у `tools[0]`.

Причина. Схема запроса была уже́е фактического Anthropic-совместимого
формата DSH: новые поля/роли считались нарушением и блокировались по
fail-closed. Это останавливало весь чат, хотя угрозы для ПДн поля не несли.

Что сделано. В `policy.json` → `request.allowed_fields` добавлен
`output_config`; в `allowed_roles` — `system`; `_field_tools` допускает
`defer_loading`. Сейчас эти запросы проходят. Тесты:
`tests/test_sanitizer.py` (разрешённые поля/роли) и
`tests/test_policy.py::DefaultPolicyTests`.

Откуда всплыло. Повторный разбор всех 100 сессий и журналов
`audit/blocks-*.jsonl`, 14.12.2026.
