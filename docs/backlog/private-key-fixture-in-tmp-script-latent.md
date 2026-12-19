---
worth: later
where: redactrail/sanitizer.py:_secret_example
added: 2026-12-14
moved: 2026-12-19
wiki: Память/Беклог/redactrail/private-key-in-tool-input-blocks-chat
fixed: 2026-12-19
---

# Синтетический PEM в tmp/apply_tests.py ещё даёт private_key в tool_use

Симптом. Повторный прогон истории 14.12.2026: в сессии
`session-47adb0f2-6014-4e37-a0b4-20fc21f5dbcd` (privacy-proxy) `write`
файла `tmp/apply_tests.py` с тестовым примером
`text = "ключ:\n-----BEGIN PRIVATE KEY-----\n…"` под текущим strict-кодом
даёт `private_key` длины 78 и `BlockedRequest`. В журнале 27–28.11 эта
запись проходила (тогда версия была мягче), но сейчас воспроизводится.
В том же файле был ещё `private_key` длины 78 в соседних `write`.

Причина. `_secret_example` намеренно не исключает `private_key` в
кавычках, чтобы не ослаблять защиту реальных ключей; путь `tmp/…` не
считается тестовым.

Что решить. Либо разрешать синтетический PEM только в заведомо тестовом
пути/по маркеру, либо оставить отказ и переносить генераторы тестов в
`tests/`. Сейчас оставлено консервативно; событие зафиксировано.
