# redactrail

Русский · [English](README.en.md)

[![CI](https://github.com/dmtr-io/redactrail/actions/workflows/ci.yml/badge.svg)](https://github.com/dmtr-io/redactrail/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)

Локальный прокси между **DeepSeek Harness** и провайдером: маскирует
персональные данные, реквизиты и секреты в запросах, а неразбираемые
структуры блокирует. Работает без внешних зависимостей, только стандартная
библиотека Python.

> **Статус: 0.1.57, beta.** Область — только DeepSeek Harness. Windows-first.
> Это не DLP и не юридическая гарантия: эвристики, локальные словари и правила.

## Установка (Windows)

Скачать установщик из последнего релиза и запустить его:

```powershell
irm https://github.com/dmtr-io/redactrail/releases/latest/download/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Установщик без прав администратора:

- ставит Python 3.12+, если его нет (winget или официальный установщик python.org);
- распаковывает релиз в `%LOCALAPPDATA%\redactrail`;
- создаёт `policy.json` из примера (существующий не трогает);
- запускает прокси и админку и проверяет `/health`;
- открывает админку в браузере и подсказывает адрес для DSH.

Флаги: `-Autostart` (задачи планировщика), `-Port 8787`, `-NoStart`, `-NoPython`,
`-SourcePath <zip>` (установка из локального архива).

Удаление: `uninstall.ps1` из каталога установки; по умолчанию сохраняет
`policy.json`, `state/` и `audit/`, с `-Purge` удаляет всё.

## Область применения

| | |
|---|---|
| Клиент | DeepSeek Harness (DSH), протокол Anthropic Messages |
| ОС | Windows 10/11 |
| Python | 3.12+ (аудит с zstd-сессиями — 3.14 или `zstd` в `PATH`) |
| Другие клиенты | не тестировались; протокол совместим, но поведение не гарантируется |

Прокси проверен на DSH 0.2.x. Другие версии могут присылать новые поля — они
разрешаются в `policy.json` без правки кода; неизвестная структура по умолчанию
блокируется.

## Что делает

- **Маскирование ПДн**: ФИО, телефоны, почта, ИНН, ОГРН, СНИЛС, карты,
  паспорт, даты рождения, адреса, логины, организации.
- **Секреты**: ключи, токены, пароли и PEM; они маскируются и **никогда не
  разворачиваются** обратно.
  Присваивание результата выражения, команды PowerShell (`Join-Path`,
  `Get-ChildItem`) или голой ссылки на константу в коде (`WIKIJS_TOKEN:
  WIKI_TOKEN`) секретом не считается; литерал значения по-прежнему
  маскируется и блокируется в `tool_use`. Пример присваивания внутри строкового
  литерала (`'…'`, `"…"`, `` `…` ``), here-string команды или fenced-блока
  документации маскируется, но не блокирует правку; токен-заглушка с `…`
  не считается токеном.
- **Блокировка структуры**: неизвестные поля, блоки, документы, изображения,
  слишком большие запросы — отказ, а не «пропустить на всякий случай».
- **Разворот псевдонимов** в ответе: текст (включая `thinking`) и `tool_use`.
  Токен, значения которого нет в таблице запроса (модель скопировала его из
  старой истории или потеряла hex-цифру), в тексте заменяется пометкой
  `[скрыто]`, чтобы он не попал в чат и не отравил следующие ответы. В
  `tool_use` такой токен в **пути** или в файле-исходнике — отказ (400 до
  провайдера, в потоке — событие `error`); в остальном содержимом — тоже
  пометка, иначе запись падает 502 по кругу. Режим задаёт `restore.unresolved`:
  `marker` (по умолчанию), `pass`, `block`. Флаг `restore.block_unresolved`
  сохраняет прежнее строгое поведение (равен `unresolved: block`) и добавляет
  проверки подозрительного логина в исходнике. Redacted-классы (`secret_assign`,
  `secret_token`, `private_key`) в `tool_use` не разворачиваются никогда:
  секрет в присваивании вне кавычек в истории блокирует ход до нового чата.
  Исключения — тестовые файлы (пути из `path`/`file_path` или заголовков
  `apply_patch`: `*** Update/Add/Delete File`, `*** Move to`), документация и
  примеры в кавычках/fenced-коде: литералы-фикстуры и токеновидные примеры
  маскируются или получают пометку `[скрыто]`, но не рвут чат. Смешанный патч
  и присваивание реального секрета вне кавычек в не тестовом исходнике
  по-прежнему блокируются.
  Отказы учитываются в `blocked` и отдельно в `restore_blocked`.
- **Кеш детекции**: повторная история не сканируется заново.
- **Нормализация**: zero-width, bidi и полноширинные глифы не обходят правила.
- **Админка и аудит**: очередь предложений, правила, журналы; локальная модель
  ищет пропуски и предлагает регулярки, решение принимает человек.

## Как это работает

```
DSH ──► 127.0.0.1:8787 ──► api.deepseek.com
         │
         ├── sanitizer: маскирование / блокировка
         ├── audit/YYYY-MM-DD.jsonl: классы, хеши, счётчики
         └── 127.0.0.1:8788: админка (только loopback)
```

Значения не пишутся на диск. Таблица «токен → значение» живёт один запрос.
Ответ провайдера разворачивается той же таблицей; если токен пришёл из старого
запроса, он заменяется пометкой `[скрыто]` (`restore.unresolved`), а не
остаётся в чате — иначе модель начинает его копировать.

## Быстрый старт

```powershell
# 1. Python 3.12+ и исходники
copy policy.example.json policy.json

# 2. Прокси и админка одним процессом
python -m redactrail.app
```

Проверка: `http://127.0.0.1:8787/health` → `{"status": "ok", "mode": "strict"}`.

Меню управления (запуск, остановка, перезапуск, статус, логи, админка,
автозапуск, удаление) — `.\menu.cmd`. Для скриптов те же действия доступны как
`powershell -ExecutionPolicy Bypass -File .\menu.ps1 -Action status`
(`start`, `stop`, `restart`, `logs`, `admin`, `autostart`, `noautostart`,
`uninstall`). Только прокси без админки: `.\run.cmd` или `.\run.ps1`
(`-Port`, `-Mode audit`).

## Подключение DSH

DSH обращается к `http://127.0.0.1:8787/anthropic`, прокси маскирует запрос и
пересылает его в `api.deepseek.com`, а ответ разворачивает обратно. Поэтому в
профиле DSH нужны **два** изменения: адрес провайдера и разрешённый origin для
токена аккаунта.

1. **Поднимите прокси и проверьте health.**

   ```powershell
   .\menu.cmd                     # или: .\menu.ps1 -Action status
   ```

   `http://127.0.0.1:8787/health` → `{"status": "ok", "mode": "strict"}`.
   Не пропускайте этот шаг: если маршрут в DSH включён, а прокси лежит, DSH
   просто перестаёт отвечать на сообщения.

2. **Добавьте оба рядка в патч профиля DSH.**
   Файл: `%USERPROFILE%\.dsh\profiles\desktop\cordis.patch.yml`
   (на другой машине — `$DSH_HOME/profiles/desktop/cordis.patch.yml`).

   ```yaml
   # ── redactrail: трафик модели идёт через локальный маскировщик ──
   - id: llm-deepseek-account
     name: "@deepseek-ai/dsh-llm-deepseek-account"
     config:
       baseURL: http://127.0.0.1:8787/anthropic

   # Сервис аккаунта выдаёт токен только для разрешённого inferenceOrigin;
   # без этой записи прокси получил бы запрос без авторизации.
   - id: deepseek-account
     name: "@deepseek-ai/dsh-deepseek-account"
     config:
       inferenceOrigin: http://127.0.0.1:8787
   ```

   `desktopPlatform` задавать не нужно: базовый слой DSH уже выставляет его сам
   для desktop-профиля на macOS и Windows. `/anthropic` в конце `baseURL`
   обязателен — это префикс, который прокси срезает перед `/v1/messages`.

3. **Перезапустите DSH и проверьте, что трафик пошёл через прокси.**

   ```powershell
   Get-Content .\audit\$(Get-Date -Format yyyy-MM-dd).jsonl -Tail 1
   ```

   Новая строка (`"mode": "strict"`, ненулевые `bytes`) — маршрут работает;
   классы в `masked` показывают, что именно замаскировано.

**Откат.** Уберите оба рядка (или верните файл из резервной копии) и
перезапустите DSH.

### Если что-то не работает

| Симптом | Куда смотреть |
|---|---|
| DSH не отвечает на сообщения | прокси не запущен: `.\menu.ps1 -Action status`, `state\app.log`, `http://127.0.0.1:8787/health` |
| DSH отвечает 401 / «unauthorized» | в патче нет `deepseek-account.inferenceOrigin` или он не равен `http://127.0.0.1:8787` |
| Прокси отвечает 400 / `restore_error` | в `tool_use` остался неразвёрнутый токен или redacted-класс: уберите секрет из истории или начните новый чат; смотрите `restore_blocked` в `audit\*.jsonl` и `/stats` |
| Прокси отвечает `blocked` с классом | сработало правило: `audit\*.jsonl` (`"blocked"`), админка → журнал; ослаблять только осознанно (`allow`, `extra_rules`) |
| Трафик идёт, но в `audit` нет новых строк | DSH не перезапущен или `baseURL` не применился: перечитайте `cordis.patch.yml` |
| Задача `redactrail` есть, а прокси не поднимается | нет Python 3.12+: `state\app.log`, `REDACTRAIL_PYTHON` |

Подробности — [docs/dsh.md](docs/dsh.md).

## Постоянная работа

Задача планировщика через `pythonw.exe`, без консоли и без браузера:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -NoAudit
```

Автозапуск берёт интерпретатор из `%USERPROFILE%\.dsh\dsh-runtimes\…`; если его
нет — из `PATH`. На машинах с заглушкой Microsoft Store задайте
`REDACTRAIL_PYTHON` на настоящий Python 3.12+.

Админка открывается вручную: **http://127.0.0.1:8788/**.

## Конфигурация

Всё в `policy.json` (пример — [policy.example.json](policy.example.json)):

| Раздел | Что задаёт |
|---|---|
| `mode` | `strict`, `audit`, `off` |
| `actions` | `mask` / `block` / `allow` для класса |
| `markers` | фразы-маркеры конфиденциальности |
| `allow` | GUID, URL, ISO-даты, свои токены |
| `restore` | разворачивать текст и `tool_use`; `unresolved` — что делать с токеном без значения (`marker`/`pass`/`block`); `block_unresolved` — строгий режим и дополнительные проверки подозрительного логина/исходника |
| `request` | разрешённые поля, роли и типы блоков |
| `limits` | куски текста, мягкий предел `request_chars` (в журнал), жёсткий `max_text_chars` (fail-closed) и бюджет разбора; `REDACTRAIL_ENFORCE_LIMITS=1` делает жёстким и `request_chars`; retention |
| `review` | адрес и модель локального аудита |
| `extra_rules` | дополнительные регулярки, принятые человеком |

Адрес модели аудита задаётся в **Процессы → Адрес модели** или через
`REDACTRAIL_REVIEW_URL`; в публичном примере — localhost.

## Переменные окружения

| Переменная | Смысл |
|---|---|
| `REDACTRAIL_PYTHON` | интерпретатор для `run.cmd`/установщика |
| `REDACTRAIL_POLICY`, `REDACTRAIL_KEY`, `REDACTRAIL_AUDIT` | пути к политике, ключу, аудиту |
| `REDACTRAIL_PORT` | порт прокси (по умолчанию 8787) |
| `REDACTRAIL_READ_TIMEOUT` | предел ожидания тела запроса, с (30) |
| `REDACTRAIL_STREAM_TIMEOUT` | предел ожидания строки SSE, с (60) |
| `REDACTRAIL_STREAM_MAX_BUFFER` | предел буфера блока в стриме, байт (32 МБ) |
| `REDACTRAIL_ENFORCE_LIMITS=1` | блокировать запрос сверх `limits.request_chars` (жёсткий `max_text_chars` действует всегда) |
| `REDACTRAIL_REVIEW_URL` | адрес локальной модели аудита |

## Скриншоты

Демонстрационные данные, без реальных ПДн:

![Сводка](docs/images/admin-dashboard.png)
![Очередь предложений](docs/images/admin-queue.png)
![Правила](docs/images/admin-rules.png)

## Бенчмарк

Синтетический корпус: 199 документов, 421 сущность.

```
python scripts/bench_detectors.py --corpus tests/corpus/pii_bench.jsonl --gate
```

Текущий результат: recall 1.00 (overlap), precision 1.00, FP 0 на ~14 тыс.
символов, p95 < 1 мс. Это проверка правил на синтетике, **не** валидация на
реальных данных. Методика, корпус и ограничения — [docs/benchmark.md](docs/benchmark.md).

## Ограничения

- Эвристики: незнакомые формы имён, редкие адреса и транслит могут пропускаться.
- Аудит — советы, а не гарантия; модель может ошибаться.
- Секреты не разворачиваются, но могут остаться в истории DSH, если попали туда
  до включения прокси.
- Windows-only: Linux/macOS не тестировались.
- **Поставляется «как есть»**, без гарантий; используете на свой страх и риск.
  Автор не гарантирует защиту персональных данных и не несёт ответственности
  в пределах, допускаемых применимым правом.
- В коде (файлы-исходники по `path`, `tool_result`, блоки с `package`/`func`/`:=`)
  и в прозе точечные идентификаторы вне кавычек и без слова-ключа не
  маскируются как логины; логины в путях, комментариях, кавычках и рядом с
  `login/user/email/…` маскируются. Пропущенные идентификаторы считаются в
  `audit/*.jsonl` как `skipped_user`.
- NER в коде ищет имена только в комментариях; в строковых литералах кода имена
  могут не находиться — там работают регулярные правила и секреты.

## Безопасность

Прокси и админка слушают только `127.0.0.1`. Админка не предназначена для
сети. О проблемах — приватно, по [SECURITY.md](SECURITY.md); модель угроз —
[docs/threat-model.md](docs/threat-model.md).

## Документация

[docs/admin-ui.md](docs/admin-ui.md) · [docs/audit.md](docs/audit.md) ·
[docs/benchmark.md](docs/benchmark.md) · [docs/rules.md](docs/rules.md) ·
[docs/storage.md](docs/storage.md) · [docs/threat-model.md](docs/threat-model.md) ·
[docs/dsh.md](docs/dsh.md) · [docs/pii-code-context.md](docs/pii-code-context.md) ·
[docs/decisions/](docs/decisions/README.md) (ADR)

## Вклад

См. [CONTRIBUTING.md](CONTRIBUTING.md) и [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Тесты и бенчмарк: `scripts/test.ps1`. В фикстурах — только синтетические данные.

## Лицензия

[MIT](LICENSE).
