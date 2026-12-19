---
worth: maybe
where: tests/support.py:source_policy
added: 2026-12-14
moved: 2026-12-19
wiki: Память/Беклог/redactrail/tests-depend-on-live-policy-mode
fixed: 2026-12-19
---

# Полный набор тестов зависит от режима живого policy.json

Симптом. 14.12.2026 после переключения анонимайзера в `mode: off` полный
прогон `python -m unittest discover -s tests -t .` в рабочем дереве дал
21 падение и 1 ошибку (`test_proxy`, `test_hardening`, `test_policy`,
`test_verify`, `test_phrases`). На копии без `policy.json` тот же код даёт
619 тестов, `OK (skipped=1)`.

Причина. `tests/support.py::source_policy` выбирает локальный `policy.json`,
если он есть, а многие тесты напрямую зовут `load_policy()` и ожидают
`mode: strict` и `restore.unresolved: marker`. Локальный `policy.json`
меняется из админки; при `off`/`audit` строгие проверки перестают срабатывать
не из-за регрессии кода. Это противоречит комментарию в `support.py`, что
тесты и CI не должны зависеть от `policy.json`.

Что нужно для решения. Изолировать тестовый загрузчик политики: всегда брать
`policy.example.json` либо задавать путь через тестовый env/fixture, не меняя
поведение `load_policy()` в рантайме. Закрепить тестом, что набор зелёный при
локальном `policy.json` с `mode: off` и `restore.block_unresolved: false`.

Откуда всплыло. Проверка полного набора при выключенном пользователем
анонимайзере, 14.12.2026.
