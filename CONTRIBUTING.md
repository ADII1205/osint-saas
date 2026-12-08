# Contributing

Thanks for taking a look. This project favours small, well-tested changes over
large rewrites.

## Setup

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1      # or: source .venv/bin/activate
pip install -e ".[dev]"
python -m app
```

## Before opening a PR

```bash
ruff check .
ruff format .
pytest -q
```

All three must pass. New behaviour needs a test that fails without it.

## Adding a scanner

1. Create `app/scanners/<name>.py` with a class that exposes `key`, `label`,
   `category`, `weight` and an async `run(ctx)` returning `FindingDraft`s.
2. Raise `ScannerError` for expected failures — the orchestrator converts those
   into informational findings and keeps the scan alive.
3. Register it in `app/scanners/__init__.py` and honour the matching
   `include_*` option.
4. Add a test that exercises it through `execute_scan` with a fake context.

Scanners must be passive by default. Anything that could modify state, brute
force, or touch non-public endpoints does not belong here.

## Style

- Python 3.11+, type hints on public functions, `from __future__ import annotations`.
- 4-space indent, 100-column lines (`ruff format` enforces this).
- No new runtime dependencies without discussing it first.
- Findings should explain *why it matters*, not just what was observed.

## Commit messages

Conventional commits: `feat(scan): …`, `fix(auth): …`, `docs(readme): …`.
