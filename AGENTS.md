# AGENTS.md

Инструкции для AI-ассистентов и контрибьюторов, работающих с этим репозиторием.
Человеку сначала стоит прочитать `README.md` и `CONTRIBUTING.md`; здесь — только
то, что важно знать перед изменениями кода.

## Что это за проект

Локальный прокси между **DeepSeek Harness** и провайдером: маскирует ПДн,
реквизиты и секреты в исходящих запросах, блокирует неразбираемые структуры,
разворачивает псевдонимы в ответе. Плюс локальная админка и ночной аудит сессий.
Только стандартная библиотека Python, Windows-first, область — только DSH.

- Устройство и гарантии: `README.md`, `docs/threat-model.md`
- Админка и аудит: `docs/admin-ui.md`, `docs/audit.md`
- Правила и хранилище: `docs/rules.md`, `docs/storage.md`
- Как внести вклад: `CONTRIBUTING.md`; уязвимости — `SECURITY.md`

## Быстрые команды

Всё запускается из корня репозитория, `python` — 3.12+.

| Задача | Команда |
|---|---|
| Все тесты | `python -m unittest discover -s tests -t .` |
| Один модуль тестов | `python -m unittest tests.test_scan -v` |
| Гейт бенчмарка (как в CI) | `python scripts/bench_detectors.py --corpus tests/corpus/pii_bench.jsonl --gate` |
| Прокси и админка одним процессом | `python -m redactrail.app` |
| Меню управления (старт/стоп/статус/логи) | `.\menu.cmd` |
| Только админка | `python -m redactrail.admin --root . --port 8788 --no-browser` |
| Только прокси | `python -m redactrail.proxy` |
| Ночной аудит | `python -m redactrail.review --days 1 --limit 50` |
| Проверка утечек | `python -m redactrail.verify` |
| Синтаксис (как в CI) | `python -m compileall -q redactrail tests scripts` |
| Импорт точек входа (как в CI) | `python -c "import redactrail, redactrail.app, redactrail.admin, redactrail.review, redactrail.verify"` |
| Собрать релизный архив | `python scripts/build_release.py` |
| Проверить установщик из архива | `powershell -ExecutionPolicy Bypass -File .\install.ps1 -SourcePath .\dist\redactrail-0.1.56.zip -NoPython -NoStart` |
| Скан секретов локально | `gitleaks detect --source . --redact -v` (gitleaks 8.30.1) |
| Статус и health прокси | `powershell -ExecutionPolicy Bypass -File .\menu.ps1 -Action status` |
| Поднять автозапуск сейчас | `schtasks /run /tn redactrail` |
| Доказать, что DSH идёт через прокси | `Get-Content .\audit\$(Get-Date -Format yyyy-MM-dd).jsonl -Tail 1` |
| Журнал единого процесса | `Get-Content .\state\app.log -Tail 20` |

Перед коммитом должны проходить тесты, гейт бенчмарка и скан секретов.
CI: `.github/workflows/ci.yml` (Windows-тесты, installer smoke, secret scan);
релиз: `.github/workflows/release.yml` (по тегу `v*`).

## Жёсткие правила

1. **Только стандартная библиотека.** Никаких `pip install` в пути прокси,
   админки и тестов. Внешняя зависимость в горячем пути недопустима.
2. **Windows-first.** Скрипты — PowerShell 5.1-совместимые; пути — Windows;
   Linux/macOS официально не поддерживаются. Не добавляйте допущений, что код
   запустят на Linux.
3. **Вывод в UTF-8.** Любая CLI-точка входа при старте вызывает
   `redactrail.runtime.enable_utf8_output()`: консоль Windows может быть cp1252,
   и кириллица не должна ронять команду. PowerShell-скрипты с кириллицей
   сохраняются в UTF-8 с BOM.
4. **Значения не логируются.** В журналы, ответы API и сообщения об ошибках
   попадают только классы, хеши, длины и смещения. Секреты маскируются и
   **никогда не разворачиваются**; обычные ПДн разворачиваются только в ответе
   провайдера по таблице текущего запроса.
5. **Не коммитить локальное состояние:** `policy.json`, `state/` (ключ
   псевдонимов, кеш, курсор аудита), `audit/`, `tmp/`, `dist/`, `*.log`.
   Публичный пример политики — `policy.example.json`.
6. **Тесты — только `unittest`**, без сети и без реальных ПДн: только
   синтетические данные и `tests.support.scratch_dir()`. Не ослабляйте
   существующие проверки; новые тесты добавляйте рядом с изменением.
7. **Политика по умолчанию консервативна:** неизвестная структура блокируется,
   а не пропускается. Ослабление правил (`allow`, `extra_rules`) — отдельное
   осознанное изменение с тестом.
8. **Секреты и действия в CI фиксируются по версии и хешу.** Например, gitleaks
   скачивается с проверкой SHA256; GitHub Actions — `checkout@v5`,
   `setup-python@v6` (Node 24). Не подключайте непроверенные действия.
9. **`main` — рабочая ветка.** Не переписывайте опубликованную историю и не
   перемещайте теги после публикации. Релизный тег `vX.Y.Z` запускает сборку.
10. **Документация:** русский — основной, английские версии (`README.en.md`,
    `CONTRIBUTING.en.md`) держим в актуальном состоянии; CHANGELOG — Keep a
    Changelog. Ссылки на файлы должны работать.

## DSH-интеграция (не ломать)

Маршрут задаётся **двумя** рядками в `%USERPROFILE%\.dsh\profiles\desktop\cordis.patch.yml`:
`llm-deepseek-account.baseURL = http://127.0.0.1:8787/anthropic` и
`deepseek-account.inferenceOrigin = http://127.0.0.1:8787`. Одного `baseURL` мало:
сервис аккаунта не приложит токен, и провайдер ответит 401.

- `desktopPlatform` в патч не добавлять: базовый слой DSH выставляет его сам
  (`ctx.get('profileContext')?.name === 'desktop' && …`). Дубликат разъедется
  при обновлении DSH.
- Порядок: прокси (`/health` ok) → правка патча → перезапуск DSH → новая строка
  в `audit/`. Если маршрут включён, а прокси лежит, DSH молчит без ошибок.
- Автозапуск — задача `redactrail` (`scripts\install-autostart.ps1`), интерпретатор
  берётся из `~/.dsh/dsh-runtimes/dsh-primary-runtime/dependencies/python`.
  Этот рантайм не удалять: без него задача не стартует.
- Новая версия DSH с новыми полями запроса: сначала `policy.json`
  (`request`, `extra_rules`), потом код. Неизвестное блокируется — правило 7.
- Ручная проверка после правок этого рода: `.\menu.ps1 -Action status` и хвост
  `audit/YYYY-MM-DD.jsonl` после одного запроса к модели.

## Карта кода

```
redactrail/
  proxy.py        HTTP-транспорт, разворот псевдонимов
  sanitizer.py    маскирование/блокировка запроса, склейка находок
  scan.py         координация детекторов
  detections.py   Finding, MASK/BLOCK, применение маски
  entities.py     ФИО, организации, адреса, логины (в коде — только по контексту)
  ner.py          локальная NER-модель (опционально)
  ru_names.py     словари имён и отчеств
  checksums.py    контрольные суммы ИНН/СНИЛС/карт
  pseudonym.py    ключ и таблица токенов на запрос
  policy.py       загрузка политики, allow, extra_rules
  atomic.py       атомарная запись файлов (временный файл + os.replace)
  audit.py        журнал запросов, блокировки, статистика
  oplog.py        журнал операций для админки
  admin.py        HTTP-админка: очередь, правила, процессы
  admin_page.py   HTML/JS-страница админки (шаблон)
  review.py       ночной аудит сессий локальной моделью
  sessions.py     чтение сессий DSH (zstd/JSONL), текстовые блоки, курсор
  recover.py      восстановление значений по хешу (по клику)
  rules.py        просмотр и правка правил
  rule_suggest.py предложения регулярных правил
  verify.py       самопроверка утечек через локальную заглушку
  app.py          единый процесс: прокси + админка
  services.py     планировщик, процессы, health
  runtime.py      настройка консольного вывода
scripts/          установка автозапуска, релиз, корпус, бенчмарк, демо
tests/            unit-тесты и синтетический корпус (pii_bench.jsonl)
docs/             threat model, аудит, админка, правила, хранилище, ADR (decisions/)
install.ps1       установщик; uninstall.ps1 — удаление
policy.example.json  публичный пример политики
```

## Логины и код (0.1.54+)

- `user` в коде маскируется только при контексте: слово-ключ
  (`login/user/email/...`), комментарий (`//`, `#`, `--`, `/* */`) или
  path-логин (`Users\`, `/home/`, `Profiles`, `/mnt/`, `/var/`). Точечные
  идентификаторы вне строк и селекторы `pkg.Name` в строках без ключа — не логины.
- 3C: NER в коде — только по комментариям; имена в строковых литералах кода
  могут не находиться (быстрее).
- 4B: неразвёрнутый токен в любом `tool_use.input` — 502; текст только журнал.
- 1B: в `audit/*.jsonl` — `skipped_user` и сэмплы `where/hash/length`; в
  админке строки «Пропущено в коде».
- 6B: path-логины также в `Profiles`, `Documents and Settings`, `/mnt/`,
  `/var/`, `/opt/`, `/srv/`, `/root/`.
- V6: короткие префиксы токенов (`[[P_...]]`, `[[U_...]]`, `[[SA_...]]`), хеш
  и стабильность прежние.
- Проза, строки в прозе и `extra_rules` работают как раньше; ослабление
  правил — только осознанно, с тестом и прогоном корпуса.
## Определение готовности (definition of done)

- `python -m unittest discover -s tests -t .` — зелёный;
- гейт бенчмарка — зелёный;
- gitleaks — без находок (ложные срабатывания помечены `gitleaks:allow` или
  `.gitleaksignore`, с комментарием, почему это синтетика);
- затронутые документы и `CHANGELOG.md` обновлены;
- если менялось подключение DSH (патч профиля, версия DSH, формат запросов) —
  обновлены `README.md`, `README.en.md`, `docs/dsh.md` и раздел
  «DSH-интеграция» в этом файле;
- в diff нет секретов, локальных путей и имён пользователя;
- для изменений установщика — прогон `install.ps1`/`uninstall.ps1` из архива;
- CI зелёный, включая `Secret scan` и `Installer smoke test`.

## Пуш и релиз (особенности, проверено на 0.1.56)

1. **Пуш требует полного доступа.** В песочнице credential helper Git падает
   (`couldn't create signal pipe, Win32 error 5` → `could not read Username`).
   Запускайте `git push` с `sandbox_permissions: danger-full-access`.
2. **`GIT_TERMINAL_PROMPT` задаётся как переменная PowerShell:**
   `$env:GIT_TERMINAL_PROMPT='0'`; запись `GIT_TERMINAL_PROMPT=0` в pwsh — ошибка.
3. **Порядок:** сначала `git push origin main`, затем `git push origin vX.Y.Z`.
   Пуш тега запускает `.github/workflows/release.yml`: он собирает архив,
   `SHA256SUMS` и `install.ps1` и **сам создаёт GitHub Release**
   (`--generate-notes`). Руками релиз не создавать — будет дубль.
4. **`.gitleaksignore` хранит отпечатки истории.** При squash старые записи
   (`<commit>:<file>:<rule>:<line>`) удалять нельзя, если коммит ещё достижим:
   иначе CI падает на шаге «Scan history». Для актуального дерева синтетические
   секреты помечаются inline-комментарием `# gitleaks:allow`.
5. **Локального `gitleaks` нет**, скачать бинарь в песочнице не удаётся: перед
   пушем проверяем секреты своим сканом, а арбитр — CI-шаг «Secret scan».
6. **Тег указывает на релизный коммит.** CI-фиксы после тега остаются на `main`
   отдельным коммитом; опубликованный тег не перемещать.
7. **Хеш локального архива ≠ хеш ассета на GitHub:** workflow пересобирает архив
   на Linux через `git archive` (нормализация переводов строк). Сверяйте
   `digest` ассета через API релиза, а не локальный `SHA256SUMS`.
8. **После пуша проверить:** `git ls-remote origin refs/heads/main 'refs/tags/v*'`,
   прогоны Actions через API (`gh` не установлен), наличие ассетов релиза.
9. **Правка PowerShell-скриптов с кириллицей:** edit-инструмент снимает BOM.
   После правки вернуть UTF-8 BOM и проверить парсером PowerShell 5.1, иначе
   установщик падает с «The string is missing the terminator».
10. **Squash:** сначала резервная ветка (`pre-squash-<дата>`), затем
    `git reset --soft origin/main`; проверить `git diff <ветка> HEAD` — должны
    остаться только изменения версии/документации.
11. **Логи CI без токена недоступны:** `gh` не установлен, API отдаёт только
    `conclusion` и аннотации. Для разбора падения воспроизводите локально на
    бандле Python 3.12:
    `%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`
    (CI гоняет 3.12 и 3.13 — падение только на одной версии обычно флейк).
12. **Тесты не зависят от реального времени.** Rate limit проверяется через
    `mock.patch.object(admin, "RATE_LIMIT", 5)` и 10 запросов, а не серией из 70
    запросов в окно 1 с: на медленном раннере такой тест флейкует.

## Чего не делать

- не добавлять сторонние зависимости и не превращать проект в «фреймворк»;
- не логировать и не возвращать в API исходные значения;
- не коммитить `policy.json`, `state/`, `audit/`, `tmp/`, `dist/`;
- не менять `policy.example.json` под свою локальную машину;
- не ослаблять проверки и не удалять тесты ради зелёного CI;
- не пушить публичную историю в архивный remote (`internal`);
- не делать force-push в `main` и не переписывать историю после публикации.

## Контакты

Ошибки в поведении и предложения — обычные issue по шаблонам. Уязвимости —
приватно, по `SECURITY.md` (не в публичный issue).
