"""Детерминированные детекторы: ПДн, реквизиты, секреты и двоичные блобы.

Каждое правило — пара «форма + проверка». Форма задаётся регулярным выражением,
проверка — контрольной суммой или структурой (`checksums.py`). Правило без
проверки допускается только там, где форма сама по себе однозначна (e-mail,
заголовок PEM-ключа).

Модуль не знает про маскировку и блокировку: он возвращает находки с классом,
а решение принимает `policy.py`. Это позволяет менять политику, не переписывая
детекторы, и тестировать их отдельно.

Смещения находок — всегда в исходном тексте, в символах Python (кодовых точках).
Регулярные выражения не нормализуют текст: юникод-дефисы и неразрывные пробелы
включены в шаблоны явно, чтобы не сдвигать координаты.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cached_property
from typing import Callable, Iterable, Sequence

from . import checksums
from .detections import Finding

#: Дефисы, которые встречаются в скопированном из Word тексте.
_DASH = "\\-\u2010\u2011\u2012\u2013\u2014\u2015"
#: Пробелы, которые не ломают номер: обычный, неразрывный, узкий неразрывный.
_SPACE = " \u00a0\u202f\u2009"

_DIGIT_ONLY = re.compile(r"\D")

Validator = Callable[[str], bool]


def _digits(value: str) -> str:
    return _DIGIT_ONLY.sub("", value)


def _phone_ok(value: str) -> bool:
    number = _digits(value)
    return len(number) == 11 and number[0] in "78"


def _kpp_ok(value: str) -> bool:
    return checksums.kpp_ok(value)


def _bik_ok(value: str) -> bool:
    return checksums.bik_ok(value)


def _account_ok(value: str) -> bool:
    return len(_digits(value)) == 20


@dataclass(frozen=True)
class Rule:
    """Одно правило детектора.

    ``span`` — что именно закрывать находкой: всё совпадение (``"match"``) или
    только группу ``group`` (``"group"``). Второе нужно там, где смысл несёт
    число, а слово-подсказка («КПП», «БИК») служит лишь контекстом.

    ``precheck`` — подстроки, без которых правило заведомо не сработает. Проверка
    идёт по заранее опущенному в нижний регистр тексту и стоит на два порядка
    дешевле регулярного выражения. Для прокси это существенно: правила про
    паспорт, КПП и БИК в типичном запросе не встречаются вообще.
    """

    name: str
    pattern: re.Pattern[str]
    validator: Validator | None = None
    #: Проверка по всему совпадению: нужна там, где смысл зависит от контекста
    #: (`password = …`), а не только от значения.
    match_validator: Callable[[re.Match[str]], bool] | None = None
    #: Проверка с учётом режима текста: второй аргумент — признак исходника.
    context_validator: Callable[[re.Match[str], bool], bool] | None = None
    group: int = 0
    span: str = "match"
    precheck: tuple[str, ...] = ()
    #: Обрезка хвоста у значения (пробелы, точки): маска не должна съедать точку.
    clean: Callable[[str], str] | None = None

    def __post_init__(self) -> None:
        if self.span not in ("match", "group"):
            raise ValueError(f"{self.name}: span={self.span!r}")
        if self.span == "group" and self.group == 0:
            raise ValueError(f"{self.name}: span='group' требует group > 0")

    def may_match(self, lowered: str) -> bool:
        """Быстрая проверка: стоит ли запускать правило на этом тексте."""
        if not self.precheck:
            return True
        if len(self.precheck) == 1:
            return self.precheck[0] in lowered
        return self._precheck_re.search(lowered) is not None

    @cached_property
    def _precheck_re(self) -> re.Pattern[str]:
        return re.compile("|".join(re.escape(fragment) for fragment in self.precheck))


def _pattern(source: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(source, flags)


# --- Персональные данные -------------------------------------------------

_EMAIL = _pattern(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}"
)

_PHONE = _pattern(
    rf"(?<![\d+])"
    rf"(?:\+7|8)[{_SPACE}\({_DASH}]{{0,2}}"
    rf"\d{{3}}[{_SPACE}\){_DASH}]{{0,2}}"
    rf"\d{{3}}[{_SPACE}{_DASH}]{{0,2}}"
    rf"\d{{2}}[{_SPACE}{_DASH}]{{0,2}}"
    rf"\d{{2}}"
    rf"(?!\d)"
)

_PASSPORT = _pattern(
    rf"(?i)\bпаспорт\w*\s*(?:серия|сер\.?)?\s*[:№]?\s*"
    rf"(\d{{2}}[{_SPACE}]?\d{{2}})\s*(?:№|N|номер|no\.?)?\s*(\d{{6}})(?!\d)"
)

_DOB = _pattern(
    rf"(?i)\b(?:дата\s+рождения|д\.\s?р\.|родил(?:ся|ась)|род\.)\s*[:{_DASH}]?\s*"
    rf"(\d{{1,2}}[.\-/]\d{{1,2}}[.\-/]\d{{2,4}}"
    rf"|\d{{1,2}}\s+[а-яё]+\s+\d{{4}})"
)

#: Дата, после которой стоит «г.р.» — частая форма в анкетах и выписках.
_DOB_AFTER = _pattern(
    rf"(\d{{1,2}}[.\-/]\d{{1,2}}[.\-/]\d{{4}})\s*(?:г\.\s?р\.|года\s+рождения)"
)

#: «ФИО иванов петр сергеевич» — метка снимает требование заглавных букв.
_FIO_LABEL = _pattern(
    r"(?i)\b(?:фио|ф\.\s?и\.\s?о\.?)\s*[:\-]?\s*"
    r"([а-яёa-z][а-яёa-z'\-]{1,}(?:\s+[а-яёa-z][а-яёa-z'\-]{1,}){1,2})"
)

#: «адрес питер, малевича 2в» — тип улицы и город не обязательны, если есть метка.
#: Останавливаемся перед пометками вроде «тел.» и «номер», иначе адрес съедает телефон.
_ADDRESS_LABEL = _pattern(
    r"(?i)\b(?:адрес|проживает|прописан[аы]?|зарегистрирован[аы]?)\s*[:\-]?\s*"
    r"([^\n;]{4,76}?)"
    r"(?=\s*(?:[;\n]|$|\b(?:тел|телефон|моб|номер|почта|e-?mail|инн|снилс|паспорт|огрн|"
    r"получател\w*|клиент\w*|плательщик\w*|грузополучател\w*|отправ\w*|кому|фио|контакт\w*)\b))"
)

#: «ИНН 7712345670» — метка снимает проверку контрольной суммы.
_INN_LABEL = _pattern(r"(?i)\bинн\b\s*[:№]?\s*(\d{10}|\d{12})(?!\d)")


def _fio_label_ok(value: str) -> bool:
    words = value.split()
    return len(words) >= 2 and all(word.replace("-", "").isalpha() for word in words)


def _dob_after_ok(value: str) -> bool:
    match = re.fullmatch(r"(\d{1,2})[.\-/](\d{1,2})[.\-/](\d{4})", value)
    if not match:
        return False
    day, month, year = (int(part) for part in match.groups())
    return 1 <= day <= 31 and 1 <= month <= 12 and 1900 <= year <= 2100


def _address_label_ok(value: str) -> bool:
    return any(char.isdigit() for char in value) and len(value.strip()) >= 6


def _address_clean(value: str) -> str:
    return value.strip().rstrip(".,;:")

_USER_PATH = _pattern(
    r"(?i)(?:[A-Z]:[\\/]{1,2}(?:Users|Пользователи|Profiles|Documents and Settings)[\\/]{1,2}"
    r"|/(?:home|Users|mnt|var|opt|srv|root)/)"
    r"([^\\/\s\"'<>|]+)"
)

#: Логин без пути: `ivan.petrov`, `a.kuznetsova`. Это не файл и не домен.
_LOGIN = _pattern(
    r"(?i)(?<![\w./\\@-])([a-z][a-z0-9]{2,20}\.[a-z][a-z0-9]{2,20})(?![\w./\\@-])(?!\()"
)
_LOGIN_STOP = frozenset(
    {
        "doc", "docx", "xls", "xlsx", "pdf", "txt", "md", "json", "csv", "py", "js",
        "ts", "tsx", "html", "htm", "xml", "yaml", "yml", "log", "zip", "rar", "png",
        "jpg", "jpeg", "gif", "svg", "exe", "dll", "ini", "cfg", "toml", "lock",
        "com", "ru", "org", "net", "io", "dev", "local", "example", "test", "su",
        # файлы и артефакты проектов — не логины
        "form", "mdo", "mxlx", "bsl", "cmd", "jar", "prefs", "ps1", "app",
        "admin", "proxy", "review", "verify", "zstd", "java", "php", "swift",
        "sql", "lua", "tar", "raw", "parquet", "ipynb", "css",
        # частые имена атрибутов и служебных полей в коде/JSON
        "testcase", "status", "root", "path", "name", "value", "text", "key",
        "payload", "error", "length", "mode", "start", "end", "kind", "where",
    }
)

#: Пакеты, чьи селекторы — код, а не логин: `time.Date`, `http.MethodGet`.
#: Список ограничен: логин вида `Ivan.Petrov` под него не попадает и маскируется.
_CODE_PACKAGES = frozenset(
    {
        "time", "sort", "strings", "strconv", "bytes", "context", "fmt", "os", "io",
        "ioutil", "bufio", "errors", "sync", "atomic", "regexp", "unicode", "utf8",
        "json", "xml", "csv", "base64", "hex", "sha256", "sha1", "md5", "hmac",
        "rand", "math", "url", "http", "httptest", "sql", "driver", "filepath",
        "path", "fs", "net", "tls", "x509", "mail", "smtp", "testing", "quick",
        "reflect", "runtime", "debug", "pprof", "trace", "log", "slog", "flag",
        "signal", "syscall", "unsafe", "cmplx", "big", "bits", "maps", "slices",
        "cmp", "iter", "structs", "require", "assert", "mock", "gomock", "suite",
        "xerrors", "zap", "logrus", "zerolog",
        "unittest", "redactrail", "self", "sys", "pathlib", "typing",
    }
)


def _login_ok(value: str) -> bool:
    """Отсечь файлы, домены и Go-селекторы: `report.docx`, `time.Date` — не логин."""
    left, _, right = value.casefold().partition(".")
    return (
        bool(left and right)
        and not left.isdigit()
        and not right.isdigit()
        and right not in _LOGIN_STOP
        # Go: селектор известного пакета (`time.Date`, `http.MethodGet`) — код, не логин.
        and left.casefold() not in _CODE_PACKAGES
    )

# --- Реквизиты с контекстом ----------------------------------------------

_KPP = _pattern(r"(?i)\bКПП\b\s*[:№]?\s*(\d{4}[0-9A-Za-z]{2}\d{3})")
_BIK = _pattern(r"(?i)\bБИК\b\s*[:№]?\s*(\d{9})(?!\d)")
_ACCOUNT = _pattern(
    rf"(?i)\b(?:р/с|р\.\s?с\.?|расч[её]тн\w*\s+сч[её]т|лицев\w*\s+сч[её]т|"
    rf"сч[её]т\s*№)\s*[:№]?\s*(\d{{20}})(?!\d)"
)

# --- Секреты --------------------------------------------------------------

_PEM_BEGIN = r"-----BEGIN (?:[A-Z0-9 ]{0,40} )?PRIVATE KEY-----"
_PEM_END = r"-----END (?:[A-Z0-9 ]{0,40} )?PRIVATE KEY-----"
_PRIVATE_KEY = _pattern(
    rf"(?s)(?:{_PEM_BEGIN}.*?{_PEM_END}|{_PEM_BEGIN}.*\Z)"
)

_PEM_HEADER = _pattern(r"^[A-Za-z][A-Za-z0-9-]*:[ \t]")
_BASE64_BODY = _pattern(r"[A-Za-z0-9+/=]+")


def _private_key_ok(value: str) -> bool:
    """PEM-блок, а не кусок кода между заголовками BEGIN и END.

    Правило ищет границы ключа, но в исходниках и диагностических командах
    между ними часто стоит выражение вроде конкатенации строк. Тело настоящего
    PEM состоит из base64 и, для зашифрованных ключей, нескольких заголовков
    вида `Proc-Type:`/`DEK-Info:`. Кавычки, плюсы и звёзды выражений сюда
    не проходят, поэтому такой фрагмент не считается приватным ключом.
    """
    begin = re.match(_PEM_BEGIN, value)
    if begin is None:
        return False
    rest = value[begin.end():]
    end = re.search(_PEM_END, rest)
    if end is not None:
        rest = rest[: end.start()]
    if not rest.strip():
        return True
    normalized = rest.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\r", "\n")
    lines = [line.strip() for line in normalized.splitlines()]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and _PEM_HEADER.match(lines[0]) and not _BASE64_BODY.fullmatch(lines[0]):
        lines.pop(0)
    payload = "".join(lines).replace(" ", "")
    if len(payload) < 16:
        return False
    return _BASE64_BODY.fullmatch(payload) is not None


_SECRET_TOKEN = _pattern(
    r"(?:"
    r"AKIA[0-9A-Z]{16}"
    r"|ASIA[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|sk-[A-Za-z0-9\-_]{32,}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
    r"|(?i:Bearer)\s+[A-Za-z0-9\-._~+/]{16,}=*"
    r")"
)

_SECRET_ASSIGN_TOKEN = _pattern(
    r"(?i)(?<![a-z0-9_])[a-z0-9_.-]{0,40}?"
    r"(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|"
    r"client[_-]?secret|auth[_-]?key|auth[_-]?token|token|secret|"
    r"password|passwd|pwd)"
    r"[ \t]*[:=][ \t]*[\"']?(?P<value>[A-Za-z0-9+/=_-]{8,})[\"']?"
)

_SECRET_ASSIGN_PASSWORD = _pattern(
    r"(?i)\b(?:password|passwd|pwd|пароль)\b[ \t]*[:=][ \t]*[\"']?[^\s\"',;]{3,}[\"']?"
)


def _secret_token_ok(match: re.Match[str], code: bool = False) -> bool:
    """Не считать токеном начало placeholder-примера с многоточием."""
    tail = match.string[match.end():match.end() + 3]
    return not (tail.startswith("…") or tail.startswith("..."))


def _secret_assign_ok(value: str) -> bool:
    """Не принимать за секрет обычное имя функции/переменной."""
    if len(value) < 8:
        return False
    if value.isalpha() and len(value) < 16:
        return False
    if value.islower() and ("_" in value or "-" in value):
        return False
    return True


#: Правая часть присваивания — выражение кода: вызов, доступ к члену, индекс.
#: Строковый литерал (`password = "s3cret"`) так не выглядит.
#: Утверждённые глаголы PowerShell и ходовые legacy-глаголы встроенных cmdlet.
_POWERSHELL_VERBS = frozenset(
    """
    Add Approve Assert Backup Block Checkpoint Clear Close Compare Complete Compress
    Confirm Connect Convert ConvertFrom ConvertTo Copy Debug Deny Disable Disconnect
    Dismount Edit Enable Enter Exit Expand Export Find ForEach Format Get Grant Group
    Hide Import Initialize Install Invoke Join Limit Lock Measure Merge Mount Move New
    Open Optimize Out Ping Pop Protect Publish Push Read Receive Redo Register Remove
    Rename Repair Request Reset Resize Resolve Restart Restore Resume Revoke Save Search
    Select Send Set Show Skip Sort Split Start Step Stop Submit Suspend Switch Sync Tee
    Test Trace Unblock Undo Uninstall Unlock Unprotect Unpublish Unregister Update Use
    Wait Watch Where Write
    """.split()
)
#: Команда PowerShell в правой части: `Join-Path`, `Get-ChildItem`, `ConvertTo-Json`.
_POWERSHELL_CMDLET_RHS = _pattern(
    r"([A-Z][a-z]+(?:[A-Z][a-z]+)*)-[A-Z][A-Za-z]*(?![A-Za-z0-9])"
)
_EXPRESSION_RHS = _pattern(r"[A-Za-z_$][A-Za-z0-9_$]*\s*[.\[(]")
_ASSIGNMENT_SEPARATOR = _pattern(r"[:=]")
#: Верхнерегистровое имя константы: буквы и подчёркивания, без цифр и дефисов.
_CONSTANT_REFERENCE = _pattern(r"[A-Z][A-Z]*(?:_[A-Z]+)+")


def _expression_value(value: str, code: bool = False) -> bool:
    """Правая часть присваивания похожа на выражение кода, а не на значение."""
    separator = _ASSIGNMENT_SEPARATOR.search(value)
    if separator is None:
        return False
    right = value[separator.end():].strip().rstrip(".,;:!?…")
    if len(right) >= 2 and right[0] in "\"'" and right[-1] == right[0]:
        return False
    if "(" in right or ")" in right:
        return True
    if _EXPRESSION_RHS.match(right) is not None:
        return True
    if _CONSTANT_REFERENCE.fullmatch(right) and (
        code or separator.group(0) == ":"
    ):
        return True
    cmdlet = _POWERSHELL_CMDLET_RHS.match(right)
    return cmdlet is not None and cmdlet.group(1) in _POWERSHELL_VERBS


def _expression_continues(match: re.Match[str]) -> bool:
    """Выражение продолжается сразу за совпадением: `password = generatePassword(16)`."""
    tail = match.string[match.end():match.end() + 1]
    if tail in ("(", "["):
        return True
    if tail == ".":
        following = match.string[match.end() + 1:match.end() + 2]
        return bool(following) and (following.isalnum() or following in "_$")
    return False


def _assignment_value_ok(match: re.Match[str], code: bool = False) -> bool:
    """Справа значение, а не выражение: `password = crypto.randomBytes(18)`.

    Присваивание результата генератора секретом не является, а блокировка такой
    строки в истории сессии делает чат неотправляемым: сообщение остаётся
    в `messages` каждого следующего запроса. В исходнике голая ссылка на
    константу — тоже выражение, а не литерал секрета.
    """
    return not _expression_value(match.group(0), code) and not _expression_continues(match)

# --- Двоичные и закодированные данные ------------------------------------

_BLOB = _pattern(r"[A-Za-z0-9+/]{512,}+={0,2}")


RULES: tuple[Rule, ...] = (
    Rule("private_key", _PRIVATE_KEY, _private_key_ok, precheck=("-----begin",)),
    Rule("secret_token", _SECRET_TOKEN, precheck=("akia", "asia", "ghp_", "github_pat_",
                                                  "xox", "sk_", "sk-", "aiza", "eyj", "bearer"),
         context_validator=_secret_token_ok),
    Rule("secret_assign", _SECRET_ASSIGN_TOKEN, _secret_assign_ok, group=1,
         span="group", precheck=("key", "token", "secret", "pass"),
         context_validator=_assignment_value_ok),
    Rule("secret_assign", _SECRET_ASSIGN_PASSWORD,
         precheck=("password", "passwd", "pwd", "пароль"),
         context_validator=_assignment_value_ok),
    Rule("blob", _BLOB),
    Rule("user", _USER_PATH, group=1, span="group", precheck=("users", "/home/", "пользователи", "profiles", "/mnt/", "/var/", "/opt/", "/srv/", "/root/", "documents and settings")),
    Rule("user", _LOGIN, _login_ok, group=1, span="group", precheck=(".",)),
    Rule("phone", _PHONE, _phone_ok, precheck=("+7", "8")),
    Rule("email", _EMAIL, precheck=("@",)),
    Rule("passport", _PASSPORT, precheck=("паспорт",)),
    Rule("dob", _DOB, precheck=("рождени", "родил", "д.р", "д. р")),
    Rule(
        "dob",
        _DOB_AFTER,
        _dob_after_ok,
        group=1,
        span="group",
        precheck=("г.р", "г. р", "года рождения"),
    ),
    Rule(
        "person",
        _FIO_LABEL,
        _fio_label_ok,
        group=1,
        span="group",
        precheck=("фио", "ф.и.о", "ф. и. о"),
    ),
    Rule(
        "address",
        _ADDRESS_LABEL,
        _address_label_ok,
        group=1,
        span="group",
        precheck=("адрес", "проживает", "прописан", "зарегистрирован"),
        clean=_address_clean,
    ),
    Rule("inn", _INN_LABEL, group=1, span="group", precheck=("инн",)),
    Rule("kpp", _KPP, _kpp_ok, group=1, span="group", precheck=("кпп",)),
    Rule("bik", _BIK, _bik_ok, group=1, span="group", precheck=("бик",)),
    Rule("account", _ACCOUNT, _account_ok, group=1, span="group", precheck=("сч", "р/с", "р.с")),
)

#: Номера разбираются одним проходом: ИНН, СНИЛС, ОГРН и карта отличаются
#: длиной и контрольной суммой, а не формой. Четыре отдельных регулярных
#: выражения по одному и тому же тексту стоили больше, чем весь остальной разбор.
_NUMBER_RUN = _pattern(
    rf"(?<!\d)\d[\d{_SPACE}{_DASH}]{{6,32}}\d(?!\d)"
)

#: Метки, при которых число с пробелами/дефисами всё ещё реквизит:
#: «ИНН 7707 083 843», «СНИЛС 112-233-445 94», «карта 4111 1111 1111 1111».
_NUMBER_LABEL = re.compile(
    r"(?i)\b(?:инн|огрн|огрнип|снилс|карта|карты|карту|картой|"
    r"сч[её]т|р/с|расч[её]тн\w*)\b"
)

#: Дата или время внутри цифровой цепочки: «2026-11-28 11» — не ИНН.
_DATE_TIME = re.compile(r"\d{4}-\d{1,2}-\d{1,2}|\d{1,2}:\d{2}")

#: Хвост имени файла: «1234567890123.log» — не ОГРН.
_FILE_SUFFIX = re.compile(r"\.[A-Za-z0-9]{1,8}")


def _number_labeled(text: str, start: int) -> bool:
    line_start = text.rfind("\n", 0, start) + 1
    prefix = text[max(line_start, start - 40) : start]
    return bool(_NUMBER_LABEL.search(prefix))


def _number_findings(text: str) -> list[Finding]:
    """Классифицировать числовые цепочки: ИНН, СНИЛС, ОГРН, карта.

    Число с пробелами/дефисами без метки — не реквизит: так дата-время
    `2026-11-28 11` переставала быть ИНН, а хвост имени лога — ОГРН.
    Форматированные реквизиты по-прежнему ловятся меткой или `_INN_LABEL`.
    """
    findings: list[Finding] = []
    for match in _NUMBER_RUN.finditer(text):
        value = match.group(0)
        start, end = match.span(0)
        # Дата/время и число из имени файла — не реквизиты, даже если
        # контрольная сумма случайно сходится.
        if _DATE_TIME.search(value) or text[end : end + 1] == ":":
            continue
        if _FILE_SUFFIX.match(text, end):
            continue
        if any(char in " -" for char in value) and not _number_labeled(text, start):
            continue
        number = _digits(value)
        length = len(number)

        if length == 10 and checksums.inn10_ok(number):
            findings.append(Finding(start, end, "inn", value))
        elif length == 12:
            if checksums.inn12_ok(number):
                findings.append(Finding(start, end, "inn", value))
        elif length == 11 and checksums.snils_ok(number):
            findings.append(Finding(start, end, "snils", value))

        if length in (13, 15) and checksums.ogrn_ok(number):
            findings.append(Finding(start, end, "ogrn", value))
        if 13 <= length <= 19 and checksums.luhn_ok(number):
            findings.append(Finding(start, end, "card", value))
    return findings


def _go_selector(value: str) -> bool:
    """`store.NewStore`, `time.Date` — Go-селектор, не логин."""
    left, dot, right = value.partition(".")
    return bool(dot and right) and left[:1].islower() and right[:1].isupper()


def _path_login(text: str, position: int) -> bool:
    """Логин из пути (`C:\\Users\\...`, `/home/...`) — его маскирует _USER_PATH."""
    prefix = text[max(0, position - 120) : position].casefold().replace("\\", "/")
    return any(
        marker in prefix
        for marker in (
            '/users/',
            '/home/',
            '/profiles/',
            '/documents and settings/',
            '/пользователи/',
            '/mnt/',
            '/var/',
            '/opt/',
            '/srv/',
            '/root/',
        )
    )


def _in_comment(text: str, position: int) -> bool:
    """Позиция в комментарии кода: там логин — это проза, маскировать нужно.

    Проверка намеренно консервативная (без разбора строк): если сомневаемся,
    считаем комментарием и оставляем маскирование.
    """
    line_start = text.rfind("\n", 0, position) + 1
    line = text[position - 80 : position] if position - 80 > line_start else text[line_start:position]
    if "//" in line or line.lstrip().startswith(("#", "--")):
        return True
    before = text[:position]
    return before.rfind("/*") > before.rfind("*/")


_CREDENTIAL = re.compile(
    r"(?i)\b(login|username|user|email|e-mail|account|password|passwd|pass|auth|token|credential"
    r"|логин|пользователь|учётка|учетка|аккаунт|пароль|почта)\b"
    r"[\"']?\s*(?:[:=]|\()"
)

#: Сколько слов перед находкой смотреть на слово-ключ. Presidio для контекста
#: берёт окно из пяти слов до сущности, а не всю строку: иначе любое `"user"`
#: в строке делает логином соседний `finding.klass`.
_CREDENTIAL_WINDOW = 5


#: Кавычки вокруг значения: `"ivan.petrov"` — это значение, а не селектор кода.
_QUOTE_CHARS = "\"'«»“”„"


def _quoted_context(text: str, start: int, end: int) -> bool:
    """Значение стоит в кавычках? Тогда это не имя API, а скорее логин."""
    before = text[start - 1] if start else ""
    after = text[end] if end < len(text) else ""
    return bool((before and before in _QUOTE_CHARS) or (after and after in _QUOTE_CHARS))


def _credential_context(text: str, start: int, end: int) -> bool:
    """Слово-ключ логина/конфига перед значением? Тогда это ПДн.

    Окно из пяти слов до находки и требования присваивания или вызова
    (`login=`, `user:`, `"user":`, `login(`) — как у Presidio. Слова после
    находки не считаются: `finding.klass == "user"` — сравнение с ролью,
    а не логин. Само значение исключается из окна.
    """
    line_start = text.rfind("\n", 0, start) + 1
    before = text[line_start:start]
    window = " ".join(before.split()[-_CREDENTIAL_WINDOW:])
    return bool(_CREDENTIAL.search(window))


def comment_ranges(text: str) -> list[tuple[int, int]]:
    """Диапазоны комментариев кода: NER в коде имеет смысл только там.

    Строки пропускаются, чтобы `//` в URL не считался комментарием. Разбор
    намеренно простой: `//`, `#`, `--` до конца строки и `/* … */`.
    """
    ranges: list[tuple[int, int]] = []
    index = 0
    length = len(text)
    quote: str | None = None
    escape = False
    while index < length:
        char = text[index]
        if quote is not None:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in ('"', "'", "`"):
            quote = char
            index += 1
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            end = length if end < 0 else end + 2
            ranges.append((index, end))
            index = end
            continue
        if text.startswith("//", index) or char == "#" or text.startswith("--", index):
            end = text.find("\n", index)
            end = length if end < 0 else end
            ranges.append((index, end))
            index = end
            continue
        index += 1
    return ranges


def _inside_string(text: str, position: int) -> bool:
    """Находка внутри строкового литерала (кавычки/бэктики)? Логин в строке — ПДн."""
    in_double = False
    in_raw = False
    escape = False
    index = 0
    while index < position:
        char = text[index]
        if escape:
            escape = False
        elif char == "\\":
            escape = True
        elif char == '"':
            in_double = not in_double
        elif char == "`":
            if text.startswith("```", index):
                # Маркер fenced-блока, а не строковый литерал.
                index += 2
            else:
                in_raw = not in_raw
        index += 1
    return in_double or in_raw


_FENCE = re.compile(r"(?m)^[ \t]*```")


def _fence_ranges(text: str) -> list[tuple[int, int]]:
    """Диапазоны fenced-блоков: код в сообщении."""
    ranges: list[tuple[int, int]] = []
    start: int | None = None
    for match in _FENCE.finditer(text):
        if start is None:
            start = match.start()
        else:
            ranges.append((start, match.end()))
            start = None
    if start is not None:
        ranges.append((start, len(text)))
    return ranges


def _in_ranges(position: int, ranges: Sequence[tuple[int, int]]) -> bool:
    return any(start <= position < end for start, end in ranges)


def inside_string(text: str, position: int) -> bool:
    """Публичная обёртка: позиция внутри строкового литерала."""
    return _inside_string(text, position)


def inside_fence(text: str, position: int) -> bool:
    """Позиция внутри fenced-блока markdown: пример в документации."""
    return _in_ranges(position, _fence_ranges(text))


def find_entities(
    text: str,
    rules: Sequence[Rule] = RULES,
    lowered: str | None = None,
    code: bool = False,
    stats: dict[str, int] | None = None,
    skips: list[str] | None = None,
) -> list[Finding]:
    """Прогнать все правила по тексту и вернуть находки без разрешения пересечений.

    ``code`` — текст похож на исходник: селекторы вида `store.NewStore` вне
    строковых литералов считаются кодом, а не логином.
    """

    findings: list[Finding] = []
    findings.extend(_number_findings(text))
    fences = _fence_ranges(text) if "```" in text else []
    if lowered is None:
        lowered = text.casefold() if any(rule.precheck for rule in rules) else text
    for rule in rules:
        if not rule.may_match(lowered):
            continue
        for match in rule.pattern.finditer(text):
            value = match.group(rule.group) if rule.group else match.group(0)
            if not value:
                continue
            if rule.validator is not None and not rule.validator(value):
                continue
            if rule.match_validator is not None and not rule.match_validator(match):
                continue
            if rule.context_validator is not None and not rule.context_validator(match, code):
                continue
            if rule.span == "group":
                start, end = match.span(rule.group)
            else:
                start, end = match.span(0)
            if rule.name == "user":
                # V3: точечный идентификатор (`ymaps.route`) — логин только при
                # явном контексте: путь, комментарий или слово-ключ. Без контекста
                # это код или имя API: замаскированный, он возвращается в ответ
                # токеном и отравляет историю (чат «Геокодирование», 2026-12-09).
                if _path_login(text, start) or _in_comment(text, start):
                    pass
                elif _credential_context(text, start, end):
                    pass
                elif _quoted_context(text, start, end) and not (
                    code or _in_ranges(start, fences)
                ):
                    # Кавычки в прозе — признак значения (`"alice.ivanov"`);
                    # в коде строка без слова-ключа остаётся кодом.
                    pass
                elif "." in value or code or _in_ranges(start, fences):
                    if stats is not None:
                        stats["user_skipped"] = stats.get("user_skipped", 0) + 1
                    if skips is not None:
                        skips.append(value)
                    continue
            if rule.clean is not None:
                cleaned = rule.clean(value)
                if cleaned != value:
                    value = cleaned
                    end = start + len(value)
            findings.append(Finding(start, end, rule.name, value))
    # Один и тот же участок мог найтись двумя правилами (метка «ИНН» и числовая
    # эвристика): оставляем первое совпадение, иначе значение маскируется дважды.
    seen: set[tuple[int, int, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.start, finding.end, finding.klass)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _is_list_item(text: str, start: int, end: int) -> bool:
    """Строка-элемент списка (JSON/Python) — это конфигурация, а не гриф."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end < 0:
        line_end = len(text)
    line = text[line_start:line_end].strip().rstrip(",")
    quote = line[:1]
    return quote in ('"', "'") and len(line) >= 2 and line.endswith(quote)


def marker_findings(
    text: str, patterns: Sequence[re.Pattern[str]] | None
) -> list[Finding]:
    """Находки класса ``marker`` по правилам из политики (позиция грифа)."""
    if not patterns:
        return []
    findings: list[Finding] = []
    seen: set[tuple[int, int]] = set()
    fences = _fence_ranges(text) if "```" in text else []
    for pattern in patterns:
        named = "m" in pattern.groupindex
        for match in pattern.finditer(text):
            start, end = match.span("m") if named else match.span(0)
            if (start, end) in seen:
                continue
            seen.add((start, end))
            if _in_ranges(start, fences) or _is_list_item(text, start, end):
                continue
            findings.append(Finding(start, end, "marker", text[start:end]))
    return findings


def nonprintable_ratio(text: str) -> float:
    """Доля символов, которые не являются печатными.

    Используется в M2 как дополнительный признак блоба: текст с большим числом
    управляющих символов — это, скорее всего, двоичные данные, а не сообщение.
    """
    if not text:
        return 0.0
    bad = sum(1 for char in text if not char.isprintable() and char not in "\n\r\t")
    return bad / len(text)


def iter_rule_names() -> Iterable[str]:
    for rule in RULES:
        yield rule.name
