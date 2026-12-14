---
worth: yes
where: redactrail/entities.py:_SECRET_ASSIGN_PASSWORD
added: 2026-12-14
fixed: 2026-12-14
---

# secret_assign принимал YAML-ключ после слова password за значение секрета

Симптом. При повторном прогоне истории 14.12.2026 нашлась ложная находка в
сессии `session-7654de4c-1327-42eb-8e1c-fc96759919b8` (finance-app,
«Изучение плана миграции бекенда на Go»): `write` файла
`docs/api-contract/openapi.yaml` с маршрутом
`/api/v1/admin/users/{id}/reset-password:` и следующей строкой `post:`.
`secret_assign` видел присваивание длины 19 со значением
`"password:\n    post:"`. Под strict запись такого файла в `tool_use`
блокировала бы чат, хотя секрета в YAML нет.

Причина. В `_SECRET_ASSIGN_TOKEN` и `_SECRET_ASSIGN_PASSWORD` после ключа
стоял `\s*[:=]\s*`, а `\s` включает перевод строки. Двоеточие после
`password` в имени YAML-маршрута и слово `post:` на следующей строке
склеивались в «значение секрета».

Что сделано. Разделитель и пробелы вокруг него теперь только горизонтальные:
`[ \t]*[:=][ \t]*`. Многострочный YAML-ключ больше не даёт находку;
однострочные `password: qwerty123`, `password = '...'` и `api_key=...`
остаются секретами. Тест:
`tests/test_entities.py::SecretTests.test_yaml_key_after_password_is_not_secret`.

Откуда всплыло. Повторный прогон всех 18 711 сохранённых `tool/call` из 100
сессий под текущим strict-кодом, 14.12.2026.
