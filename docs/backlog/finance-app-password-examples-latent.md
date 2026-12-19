---
worth: maybe
where: redactrail/entities.py:_SECRET_ASSIGN_PASSWORD
added: 2026-12-14
moved: 2026-12-19
wiki: Память/Беклог/redactrail/finance-app-password-examples-latent
fixed: 2026-12-19
---

# Русский текст и тестовые пароли в finance-app дают secret_assign при повторе

Симптом. При повторном прогоне сохранённых `tool/call` под strict-кодом
14.12.2026 нашлись ложные срабатывания, которых нет в журнале отказов
(видимо, тогда режим был мягче или версия другая), но которые заблокировали
бы чат сейчас:

- `session-0a1e9e8c-109e-4409-b206-95833bd9175c`, `edit`
  `src/app/profile/page.tsx`: фраза «Временный пароль: смените его, чтобы…»
  даёт `secret_assign` длины 15 со значением `пароль: смените`;
- `session-7654de4c-1327-42eb-8e1c-fc96759919b8`, `write`/`edit`:
  `const password = 'test-pass-123'` в `.tools/parity-run.mjs`,
  `password: 'wrong-password'` в `.tools/parity-public.mjs`,
  `password: 'test-pass-123'` в `scripts/dev-go-prepare.mjs`,
  `Пароль:  test-pass-123'` в `scripts/dev-go-stack.ps1`
  (`secret_assign` длины 23–26);
- там же `write`/`edit` `src/db/seed/seed.ts`, `reset-admin.ts`:
  `password: 'admin123'` (`secret_assign` длины 8) — возможно, реальный
  дефолтный пароль, его блокировка может быть уместна.

Причина. `_SECRET_ASSIGN_PASSWORD` ловит слово `пароль` с двоеточием в
обычном русском тексте/JSX; `_SECRET_ASSIGN_TOKEN`/`PASSWORD` считают
литералы вида `key = 'value'` в тестовых вспомогательных скриптах вне
`tests/` секретами, потому что ключ стоит вне кавычек. D1 в `tool_use`
превращает находку в отказ, даже если это фикстура.

Что решить. Не ослаблять правило для настоящих присваиваний вне кавычек.
Варианты: эвристика на тестовые значения (`test-pass`, `wrong-password`,
`admin123` — спорно), исключение для `.tools/`/`scripts/` только для
очевидно синтетических литералов либо переносить фикстуры в тестовые пути.
Нужно решение по политике; пока запись в этих файлах под strict блокируется.
