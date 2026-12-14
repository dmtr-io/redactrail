---
worth: yes
where: redactrail/policy.py:actions.marker
added: 2026-12-14
fixed: 2026-11-24
---

# Пометка конфиденциальности блокировала чат вместо маскировки

Симптом. 19.11.2026 в сессии `session-5d454908-bf36-4308-bb03-eb0184e37405`
анонимайзер отклонил:

- 15:09:16 MSK — `marker (messages[4][0][0])` в документе (запись
  `audit/blocks-2026-11-19.jsonl`: `class=marker`, `length=18`);
- 15:27:45 и 15:27:53 MSK — `marker (messages[43][1].input.content)`
  в аргументе `write` (два отказа подряд).

Причина. В ранней строгой политике `marker` имел действие `block`, хотя гриф
— обычный текст, который можно замаскировать; из-за блокировки история с
грифом делала чат неотправляемым.

Что сделано. Действие `marker` переведено в `mask`; содержание
маскируется токеном, а не блокирует запрос. Тесты:
`tests/test_sanitizer.py::BlockingTests.test_marker_is_masked`,
`test_audit_still_masks_marker`.
