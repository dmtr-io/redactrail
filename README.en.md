# redactrail

Russian · English

[![CI](https://github.com/dmtr-io/redactrail/actions/workflows/ci.yml/badge.svg)](https://github.com/dmtr-io/redactrail/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)

A local proxy between DeepSeek Harness and the DeepSeek API. It inspects outbound
model requests, replaces personal data, bank details and secrets with pseudonyms,
and puts the original values back in the response. Requests it cannot parse
safely are rejected. There are no third-party dependencies: Python standard
library only.

> Status: early beta 0.1.x. DeepSeek Harness on Windows only. This is not a DLP
> product and not a legal guarantee: it relies on heuristics, dictionaries and
> rules, and they can be wrong.

## What it does

- **Hides personal data.** Names, phone numbers, emails, Russian tax and pension
  IDs (INN, OGRN, SNILS), card and account numbers, passports, dates of birth,
  addresses, logins and company names. The model sees a pseudonym instead of the
  value.
- **Hides secrets.** Keys, tokens, passwords and private keys. Unlike other data,
  secrets are never handed back. What counts as a secret is described in
  [docs/rules.md](docs/rules.md).
- **Rejects what it cannot understand.** Unknown fields and block types,
  attachments and oversized requests. If a request cannot be parsed safely, it
  never reaches the provider.
- **Restores original values in the response.** Text, `thinking` blocks and tool
  arguments get the masked values back. Secrets are never restored.
- **Helps find gaps.** The admin UI has a review queue and rule editor. A nightly
  audit reads DSH sessions with a local model and suggests what else might need
  masking. A human always makes the decision.

Repeated history is not scanned again: detection results are cached. Invisible
characters (zero-width, bidi) and full-width glyphs are normalized before
detection, so they cannot be used to bypass the rules.

### How it works

```
DSH ──► 127.0.0.1:8787 ──► api.deepseek.com
         │
         ├── sanitizer: mask or block
         ├── audit/YYYY-MM-DD.jsonl: classes, hashes, counters
         └── 127.0.0.1:8788: admin UI, loopback only
```

Values are never written to disk. The "pseudonym → value" table lives in memory
for one request, and the provider's response is restored from that same table.
If the model returns a pseudonym that is not in the current request's table (for
example, copied from old history), it is replaced with `[скрыто]` in text. In
tool arguments, a pseudonym in a file path or in a source file causes a refusal.
Synthetic examples and prose are masked instead of blocking the chat; a real
secret in history blocks it until removed with
`python -m redactrail.repair --session <file> --redact-secrets`.
Details are in [docs/rules.md](docs/rules.md).

## Installation

You need Windows 10/11 and Python 3.12+. The installer does not need
administrator rights: download it from the latest release and run it.

```powershell
irm https://github.com/dmtr-io/redactrail/releases/latest/download/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer installs Python 3.12+ if it is missing (via winget or the
python.org installer), unpacks the program into `%LOCALAPPDATA%\redactrail`,
creates `policy.json` from the example (an existing one is left alone), starts
the proxy and the admin UI, checks `/health`, opens the admin UI and prints the
address to use in DSH.

Flags: `-Autostart` (set up autostart right away), `-Port 8787`, `-NoStart`,
`-NoPython`, `-SourcePath <zip>` (install from a local archive).

To uninstall, run `uninstall.ps1` from the installation directory. By default it
keeps `policy.json`, `state/` and `audit/`; with `-Purge` it removes those too.

## Quick start from source

```powershell
copy policy.example.json policy.json
python -m redactrail.app
```

This starts the proxy and the admin UI in one process. Check
`http://127.0.0.1:8787/health`: it should answer
`{"status": "ok", "mode": "strict"}`. Open the admin UI manually at
**http://127.0.0.1:8788/**.

The easiest way to run and stop the proxy is the menu, `.\menu.cmd`: start, stop,
restart, status, logs, admin UI, autostart and uninstall. Scripts can use the
same actions via `powershell -ExecutionPolicy Bypass -File .\menu.ps1 -Action status`;
the available actions are `start`, `stop`, `restart`, `logs`, `admin`,
`autostart`, `noautostart`, `uninstall`. If you only need the proxy without the
admin UI, use `.\run.cmd` or `.\run.ps1` with `-Port` and `-Mode audit`.

### Autostart

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -NoAudit
```

The `redactrail` scheduled task runs `pythonw.exe` without a console window;
`-NoAudit` turns off the nightly audit. The interpreter is taken from
`%USERPROFILE%\.dsh\dsh-runtimes\…`, then from `PATH`. On machines with the
Microsoft Store stub, point `REDACTRAIL_PYTHON` at a real Python 3.12+.

## Connecting DSH

DSH sends requests to `http://127.0.0.1:8787/anthropic`. The proxy masks the
request, forwards it to `api.deepseek.com` and restores the response. So the DSH
profile needs two entries: the provider address and the origin that the account
service is allowed to issue a token for.

1. **Start the proxy and check `/health`.** If the route in DSH is enabled while
   the proxy is down, DSH simply stops answering messages, with no clear error in
   the UI.

2. **Add both entries to the profile patch.**
   File: `%USERPROFILE%\.dsh\profiles\desktop\cordis.patch.yml`
   (on another machine — `$DSH_HOME/profiles/desktop/cordis.patch.yml`).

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

   The `/anthropic` suffix in `baseURL` is required: the proxy strips it before
   `/v1/messages`. Do not set `desktopPlatform`; the DSH base layer sets it.

3. **Restart DSH and send a message.** Then look at the latest audit record:

   ```powershell
   Get-Content .\audit\$(Get-Date -Format yyyy-MM-dd).jsonl -Tail 1
   ```

   A new line with `"mode": "strict"` and non-zero `bytes` means traffic goes
   through the proxy. The `masked` field shows which classes were masked.

**Rollback.** Remove both entries (or restore the file from a backup) and restart
DSH.

### If something goes wrong

| Symptom | What to check |
|---|---|
| DSH stops answering messages | the proxy is down: `.\menu.ps1 -Action status`, `state\app.log`, `/health` |
| DSH returns 401 / "unauthorized" | `deepseek-account.inferenceOrigin` is missing from the patch or is not `http://127.0.0.1:8787` |
| Proxy returns 400 / `restore_error` | a `tool_use` still has an unresolved pseudonym or a secret: start a new chat or repair history with `python -m redactrail.repair --session <file>` (add `--redact-secrets` for literal secrets); check `restore_blocked` in `audit\*.jsonl` and `/stats` |
| Error `blocked` with a class | a rule fired: `audit\*.jsonl` (`"blocked"`), the log in the admin UI; relax rules only deliberately (`allow`, `extra_rules`) |
| Traffic flows but `audit` gets no new lines | DSH was not restarted or `baseURL` did not take effect: re-read `cordis.patch.yml` |
| The `redactrail` task exists but the proxy does not start | Python 3.12+ is missing: check `state\app.log` and `REDACTRAIL_PYTHON` |

More details are in [docs/dsh.md](docs/dsh.md).

## Configuration

All settings live in `policy.json`; see [policy.example.json](policy.example.json)
for the defaults.

| Section | What it controls |
|---|---|
| `mode` | `strict`, `audit` or `off` |
| `actions` | what to do with each class: `mask`, `block` or `allow` |
| `markers` | confidentiality marker phrases |
| `allow` | what not to mask: GUIDs, URLs, ISO dates, your own patterns |
| `restore` | whether to restore text and `tool_use`; `unresolved` sets what happens to a pseudonym without a value (`marker`, `pass`, `block`); `block_unresolved` enables strict mode and extra checks |
| `request` | allowed fields, roles and block types |
| `limits` | chunk and request sizes, scanning budget, log retention. `max_text_chars` is a hard cap; `request_chars` is only logged by default |
| `review` | local audit model and endpoint, sessions directory, period and volume |
| `extra_rules` | extra regular-expression rules approved by a human |

The audit model endpoint can be set in the admin UI (**Processes → Model
endpoint**) or with `REDACTRAIL_REVIEW_URL`.

### Environment variables

| Variable | Meaning |
|---|---|
| `REDACTRAIL_PYTHON` | interpreter for `run.cmd`, the menu and the installer |
| `REDACTRAIL_POLICY`, `REDACTRAIL_KEY`, `REDACTRAIL_AUDIT` | paths to the policy, pseudonym key and audit log |
| `REDACTRAIL_PORT` | proxy port (default 8787) |
| `REDACTRAIL_READ_TIMEOUT` | how long to wait for a request body, seconds (30) |
| `REDACTRAIL_STREAM_TIMEOUT` | how long to wait for a stream line, seconds (60) |
| `REDACTRAIL_STREAM_MAX_BUFFER` | stream block buffer limit, bytes (32 MB) |
| `REDACTRAIL_ENFORCE_LIMITS=1` | make `limits.request_chars` a hard cap; `max_text_chars` always applies |
| `REDACTRAIL_REVIEW_URL` | local audit model endpoint |

## Screenshots

Demo data, no real personal information:

![Dashboard](docs/images/admin-dashboard.png)
![Review queue](docs/images/admin-queue.png)
![Rules](docs/images/admin-rules.png)

## Benchmark

The corpus is synthetic: 207 documents, 424 entities, about 13.8 thousand
characters.

```powershell
python scripts/bench_detectors.py --corpus tests/corpus/pii_bench.jsonl --gate
```

The latest run: recall 1.00 (overlap), precision 1.00, no false positives, p95
around 0.6 ms. The `user` class (logins) has recall 0.97: one of 33 examples is
missed. This measures the rules on synthetic data; it is not validation on real
data. Method and limitations are in [docs/benchmark.md](docs/benchmark.md)
(Russian).

## Limitations

- Heuristics can miss unusual name forms, rare addresses and transliteration.
- Logins in code and prose without context are not masked, and NER may miss
  names inside code string literals. See [docs/rules.md](docs/rules.md) for how
  these rules work (Russian).
- The nightly audit gives advice, not guarantees: the local model can be wrong.
- Secrets are never restored. If a real secret got into DSH history, repair with
  `--redact-secrets` replaces it with a marker, but treat the secret as
  compromised: it had already been in history before the repair.
- Linux and macOS are untested.
- The project is provided "as is", without warranties; use it at your own risk.
  The author does not guarantee protection of personal data and accepts no
  liability to the extent permitted by applicable law.

## Security

The proxy and the admin UI listen on `127.0.0.1` only; the admin UI is not meant
to be exposed to a network. Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md). The threat model is in
[docs/threat-model.md](docs/threat-model.md) (Russian).

## Documentation

The detailed guides are in Russian for now.

- [docs/dsh.md](docs/dsh.md) — connecting DSH, checks and logs.
- [docs/rules.md](docs/rules.md) — rules, logins, secrets and unresolved
  pseudonyms.
- [docs/threat-model.md](docs/threat-model.md) — what the proxy protects against
  and what it does not.
- [docs/admin-ui.md](docs/admin-ui.md) — the admin UI.
- [docs/audit.md](docs/audit.md) — nightly session audit.
- [docs/storage.md](docs/storage.md) — what is stored and where.
- [docs/benchmark.md](docs/benchmark.md) — detector benchmark.
- [docs/pii-code-context.md](docs/pii-code-context.md) — why logins in code
  trigger so many false positives.
- [docs/decisions/](docs/decisions/README.md) — architecture decision records.

## Contributing and license

See [CONTRIBUTING.en.md](CONTRIBUTING.en.md) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Tests and the benchmark run via
`scripts/test.ps1`; fixtures must contain synthetic data only.

License: [MIT](LICENSE).
