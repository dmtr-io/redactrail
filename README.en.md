# redactrail

Русский(README.md) · [English](README.en.md)

[![CI](https://github.com/dmtr-io/redactrail/actions/workflows/ci.yml/badge.svg)](https://github.com/dmtr-io/redactrail/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)

A local privacy proxy between **DeepSeek Harness** and the provider. It masks
personal data, bank details and secrets in outbound requests and blocks request
shapes it cannot parse. Standard library only.

> **Status: 0.1.57, beta.** Scope: DeepSeek Harness only, Windows-first.
> This is not a DLP product and not a compliance guarantee.

## Installation (Windows)

Download the installer from the latest release and run it:

```powershell
irm https://github.com/dmtr-io/redactrail/releases/latest/download/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer needs no administrator rights. It:

- installs Python 3.12+ when missing (winget or the official python.org installer);
- unpacks the release into `%LOCALAPPDATA%\redactrail`;
- creates `policy.json` from the example (never overwrites an existing one);
- starts the proxy and admin UI and checks `/health`;
- opens the admin UI and prints the address to put into DSH.

Flags: `-Autostart`, `-Port 8787`, `-NoStart`, `-NoPython`,
`-SourcePath <zip>` (install from a local archive).

Uninstall with `uninstall.ps1` from the install directory; by default it
keeps `policy.json`, `state/` and `audit/`; `-Purge` removes everything.

## Scope

| | |
|---|---|
| Client | DeepSeek Harness (DSH), Anthropic Messages wire format |
| OS | Windows 10/11 |
| Python | 3.12+ (zstd session audit needs 3.14 or `zstd` in `PATH`) |
| Other clients | untested; the wire format is compatible, behavior is not guaranteed |

## What it does

- masks names, phones, emails, INN/OGRN/SNILS, cards, passports, dates of
  birth, addresses, logins and organizations;
- masks secrets (keys, tokens, passwords, PEM) and **never restores them**;
  assigning the result of a code expression, a PowerShell cmdlet (`Join-Path`,
  `Get-ChildItem`) or a bare constant reference in code (`WIKIJS_TOKEN:
  WIKI_TOKEN`) is not treated as a secret; a literal value is still masked and
  blocked in `tool_use`. A secret-like example inside a string literal (`'…'`,
  `"…"`, `` `…` ``), a command here-string or a fenced documentation block is
  masked without blocking the edit; a token placeholder ending in `…` is not
  treated as a token;
- blocks unknown fields, block types, images, documents and oversized requests
  (fail closed);
- restores pseudonyms in responses: text, `thinking` and `tool_use`; an
  unresolved token in `tool_use.input` is always rejected (400 before the
  provider, an SSE `error` in a stream; test files excepted), and redacted
  classes are never restored: a secret in history blocks the turn until a new
  chat. Test files are excepted (paths come from `path`/`file_path` or
  `apply_patch` headers: `*** Update/Add/Delete File`, `*** Move to`), as are
  documentation and quoted/fenced examples: token-like fixtures are masked or
  marked `[скрыто]` without breaking the chat. Mixed patches and real
  unquoted secret assignments in non-test source still block. Rejections count
  in `blocked` and separately in `restore_blocked`;
- caches detection results per text hash and policy fingerprint;
- normalizes zero-width, bidi and full-width characters before detection;
- ships an admin UI and a local-model audit that suggests rules for missed PII;
  a human approves every change.

## Quick start

```powershell
copy policy.example.json policy.json
python -m redactrail.app
```

## Connecting DSH

DSH talks to `http://127.0.0.1:8787/anthropic`; the proxy masks the request,
forwards it to `api.deepseek.com` and restores pseudonyms in the response. The
DSH profile needs **two** entries: the provider address and the allowed token
origin.

1. **Start the proxy and check its health.**

   ```powershell
   .\menu.cmd                     # or: .\menu.ps1 -Action status
   ```

   `http://127.0.0.1:8787/health` → `{"status": "ok", "mode": "strict"}`.
   Do not skip this: with the route enabled and the proxy down, DSH simply stops
   answering.

2. **Add both entries to the DSH profile patch.**
   File: `%USERPROFILE%\.dsh\profiles\desktop\cordis.patch.yml`
   (on other machines — `$DSH_HOME/profiles/desktop/cordis.patch.yml`).

   ```yaml
   # ── redactrail: route model traffic through the local masker ──
   - id: llm-deepseek-account
     name: "@deepseek-ai/dsh-llm-deepseek-account"
     config:
       baseURL: http://127.0.0.1:8787/anthropic

   # The account service issues a token only for the allowed inferenceOrigin;
   # without this entry the proxy would receive an unauthenticated request.
   - id: deepseek-account
     name: "@deepseek-ai/dsh-deepseek-account"
     config:
       inferenceOrigin: http://127.0.0.1:8787
   ```

   Do not set `desktopPlatform`: the DSH base layer already sets it for desktop
   profiles on macOS and Windows. The `/anthropic` suffix in `baseURL` is
   required — the proxy strips it before `/v1/messages`.

3. **Restart DSH and confirm traffic goes through the proxy.**

   ```powershell
   Get-Content .\audit\$(Get-Date -Format yyyy-MM-dd).jsonl -Tail 1
   ```

   A new line (`"mode": "strict"`, non-zero `bytes`) means the route works;
   classes in `masked` show what was masked.

**Rollback.** Remove both entries (or restore the file from a backup) and
restart DSH.

### When something is wrong

| Symptom | Where to look |
|---|---|
| DSH stops answering | the proxy is down: `.\menu.ps1 -Action status`, `state\app.log`, `/health` |
| 401 / "unauthorized" | `deepseek-account.inferenceOrigin` is missing or is not `http://127.0.0.1:8787` |
| Proxy returns 400 / `restore_error` | a `tool_use` still contains an unresolved token or a redacted class: remove the secret from history or start a new chat; see `restore_blocked` in `audit\*.jsonl` and `/stats` |
| Proxy returns `blocked` with a class | a rule fired: `audit\*.jsonl` (`"blocked"`), admin UI log; relax only deliberately (`allow`, `extra_rules`) |
| Traffic flows but `audit` does not grow | DSH was not restarted, or `baseURL` did not apply: re-read `cordis.patch.yml` |
| The `redactrail` task exists but the proxy does not start | no Python 3.12+: `state\app.log`, `REDACTRAIL_PYTHON` |

Details — [docs/dsh.md](docs/dsh.md).

## Autostart

A scheduler task runs `pythonw.exe` without a console window or browser:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -NoAudit
```

Autostart looks for the interpreter in `%USERPROFILE%\.dsh\dsh-runtimes\…`, then
in `PATH`. On machines with the Microsoft Store stub, point `REDACTRAIL_PYTHON`
at a real Python 3.12+.

The admin UI is opened manually: **http://127.0.0.1:8788/**.

## Configuration

Everything lives in `policy.json` (see [policy.example.json](policy.example.json)):
`mode`, per-class `actions`, `markers`, `allow`, `restore`, `request` fields,
`limits`, `review` and `extra_rules`. The model endpoint is a setting
(**Processes → Model endpoint** or `REDACTRAIL_REVIEW_URL`), localhost by
default.

`restore.block_unresolved: true` adds checks for a suspicious login or source
content; the generic unresolved-`tool_use` rejection is always on. `limits.request_chars` is
advisory by default; `limits.max_text_chars` is always a hard fail-closed cap, and
`REDACTRAIL_ENFORCE_LIMITS=1` makes `request_chars` hard too.
Transport timeouts: `REDACTRAIL_READ_TIMEOUT` (30 s), `REDACTRAIL_STREAM_TIMEOUT`
(60 s), stream buffer cap `REDACTRAIL_STREAM_MAX_BUFFER` (32 MB).

Source files and `tool_result` are treated as code: selectors outside string
literals are not masked as logins, so the agent does not get pseudonyms instead
of identifiers.

## Control menu

`.\menu.cmd` (or `.\menu.ps1 -Action status`) starts/stops/restarts the proxy,
shows logs, opens the admin UI, toggles autostart and uninstalls.

## Screenshots

Synthetic demo data only:

![Dashboard](docs/images/admin-dashboard.png)
![Queue](docs/images/admin-queue.png)
![Rules](docs/images/admin-rules.png)

## Benchmark

199 synthetic documents / 421 entities:

```
python scripts/bench_detectors.py --corpus tests/corpus/pii_bench.jsonl --gate
```

Current result: recall 1.00 (overlap), precision 1.00, FP 0, p95 < 1 ms.
This measures the rules on a synthetic corpus, **not** production validation.
Method and limitations: [docs/benchmark.md](docs/benchmark.md) (Russian).

## Limitations

- Heuristics: unusual name forms, rare addresses and transliteration can pass.
- Audit is advice, not a guarantee; the local model can be wrong.
- Secrets are never restored, but they may already be in DSH history from
  before the proxy was enabled.
- Windows-only: Linux/macOS are untested.
- **Provided AS IS**, without warranties; use at your own risk. The author does
  not guarantee PII protection and is not liable to the extent permitted by law.
- In code (source files by `path`, `tool_result`, blocks with `package`/`func`/`:=`)
  dotted identifiers outside strings and `pkg.Name` selectors are not masked as
  logins; logins in prose, comments, paths and next to `login/user/email/...` are
  masked. Skipped identifiers are counted in `audit/*.jsonl` as `skipped_user`.
- In code, NER looks for names only in comments; names inside code string literals
  may be missed — regex rules and secrets still apply there.

## Security

Proxy and admin listen on loopback only; the admin UI is not designed for a
network. Report issues privately per [SECURITY.md](SECURITY.md); threat model in
[docs/threat-model.md](docs/threat-model.md) (Russian).

## Documentation

Detailed documentation is currently in Russian:
[docs/admin-ui.md](docs/admin-ui.md) · [docs/audit.md](docs/audit.md) ·
[docs/benchmark.md](docs/benchmark.md) · [docs/rules.md](docs/rules.md) ·
[docs/storage.md](docs/storage.md) · [docs/threat-model.md](docs/threat-model.md) ·
[docs/dsh.md](docs/dsh.md) · [docs/pii-code-context.md](docs/pii-code-context.md).

## Contributing and license

[CONTRIBUTING.en.md](CONTRIBUTING.en.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) ·
[MIT](LICENSE).
