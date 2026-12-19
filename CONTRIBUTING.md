# Как внести вклад

Спасибо, что заглянули. redactrail — локальный прокси для DeepSeek Harness. Он
работает на Windows и обходится только стандартной библиотекой Python.

Если вы используете AI-ассистента, дайте ему [AGENTS.md](AGENTS.md): там
команды, ограничения и определение готовности.

Русский · [English](CONTRIBUTING.en.md)

## Подготовка

- Windows 10/11, Python 3.12+.
- Сторонних runtime-зависимостей нет и быть не должно: не добавляйте
  `pip install` в путь прокси или админки.
- Для ночного аудита zstd-сессий нужен Python 3.14+ или `zstd` в `PATH`. Сам
  прокси и тесты работают на Python 3.12.

```powershell
copy policy.example.json policy.json   # локальная политика, не коммитить
python -m unittest discover -s tests -t .
powershell -ExecutionPolicy Bypass -File scripts/test.ps1
python -m compileall -q redactrail tests scripts
python -c "import redactrail, redactrail.app, redactrail.admin, redactrail.review, redactrail.verify"
```

`scripts/test.ps1` запускает тесты и гейт бенчмарка. Pull request должен
оставлять его зелёным. CI дополнительно проверяет синтаксис (`compileall`) и
импорт точек входа — эти команды стоит прогнать и локально.

PowerShell-скрипты с кириллицей сохраняйте в UTF-8 **с BOM**: PowerShell 5.1 без
BOM читает такой файл как ANSI и ломает кавычки.

## Тесты и фикстуры

- **Только синтетические данные.** Не вставляйте реальные имена, телефоны,
  адреса, ключи и логи сессий в тесты, корпус, скриншоты.
- Новое поведение детектора — тест в `tests/corpus/` или `tests/test_entities.py`.
- Новое поведение прокси — сквозной тест в `tests/test_proxy.py`.
- Для тестов используйте `policy.example.json`; `policy.json` локальный и
  игнорируется git.

## Стиль кода

- Только стандартная библиотека; у публичных функций есть типы.
- Детекторы детерминированы и работают по принципу fail closed: неизвестная
  форма блока отклоняется, а не пересылается.
- Значения не логируются. Только хеши, классы и длины.
- Пользовательские изменения отражайте в `CHANGELOG.md`.

## Чек-лист pull request

- [ ] тесты добавлены или обновлены;
- [ ] `scripts/test.ps1` зелёный;
- [ ] в коде, фикстурах, документации и скриншотах нет реальных персональных
  данных;
- [ ] нет новых runtime-зависимостей;
- [ ] есть запись в `CHANGELOG.md`;
- [ ] описано влияние на модель угроз.

## Ошибки и безопасность

Обычные ошибки — через шаблон issue. Уязвимости — приватно, по
[SECURITY.md](SECURITY.md).

## Кодекс поведения

Участие регулируется [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
([русский перевод](docs/code-of-conduct.ru.md)).
