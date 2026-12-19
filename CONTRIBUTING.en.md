# Contributing

Thanks for stopping by. redactrail is a local privacy proxy for DeepSeek
Harness. It runs on Windows and deliberately uses only the Python standard
library.

If you are using an AI assistant, give it [AGENTS.md](AGENTS.md) first: it has
the commands, constraints and definition of done.

[Русский](CONTRIBUTING.md) · English

## Setup

- Windows 10/11, Python 3.12+.
- There are no third-party runtime dependencies, and there should not be any:
  do not add `pip install` requirements to the proxy or admin path.
- Reading zstd sessions for the nightly audit needs Python 3.14+ or `zstd` in
  `PATH`. The proxy itself and the tests run on Python 3.12.

```powershell
copy policy.example.json policy.json   # local policy, never commit it
python -m unittest discover -s tests -t .
powershell -ExecutionPolicy Bypass -File scripts/test.ps1
python -m compileall -q redactrail tests scripts
python -c "import redactrail, redactrail.app, redactrail.admin, redactrail.review, redactrail.verify"
```

`scripts/test.ps1` runs the tests and the detector benchmark gate. A pull
request must keep it green. CI also checks syntax (`compileall`) and imports of
the entry points; run those locally too.

Save PowerShell scripts that contain Cyrillic as UTF-8 **with BOM**: without the
BOM, PowerShell 5.1 reads them as ANSI and breaks quoting.

## Tests and fixtures

- **Synthetic data only.** Do not paste real names, phone numbers, addresses,
  keys or session logs into tests, benchmark fixtures or screenshots.
- New detector behavior needs a test in `tests/corpus/` or
  `tests/test_entities.py`.
- New proxy behavior needs an end-to-end test in `tests/test_proxy.py`.
- Use `policy.example.json` for tests; `policy.json` is local and ignored by
  git.

## Code style

- Standard library only; type hints on public functions.
- Detectors are deterministic and fail closed: an unknown block shape is
  rejected, not forwarded.
- Never log values. Hashes, classes and lengths only.
- Mention user-visible changes in `CHANGELOG.md`.

## Pull request checklist

- [ ] tests added or updated;
- [ ] `scripts/test.ps1` is green;
- [ ] no real personal data in code, fixtures, docs or screenshots;
- [ ] no new runtime dependencies;
- [ ] a `CHANGELOG.md` entry;
- [ ] the description covers the impact on the threat model.

## Bugs and security

Ordinary bugs go through the issue template. Report vulnerabilities privately
as described in [SECURITY.md](SECURITY.md).

## Code of conduct

Participation is covered by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
([Russian translation](docs/code-of-conduct.ru.md)).
