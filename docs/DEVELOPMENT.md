# Development and release verification

Use Python 3.12 or newer. Run release checks from an isolated environment synchronized from the committed `uv.lock` file. `--locked` fails rather than silently changing the dependency resolution.

```bash
uv sync --locked --extra dev
uv run --locked python -m compileall -q src tests
uv run --locked pytest --cov=src/korona --cov-report=term --cov-report=xml --cov-fail-under=60
uv run --locked ruff check src tests
uv run --locked mypy src/korona
uv run --locked bandit -q -r src/korona
uv run --locked pip-audit
```

The CI coverage gate is 60 percent for `src/korona`. Inspect built distribution artifacts separately before publication. Do not run active scans for release verification; use static analysis, synthetic fixtures, mocked subprocesses, and non-networked tests only.

A passing command must be recorded with its actual output. Do not disable tests, broadly suppress findings, or weaken policy controls to manufacture a release result.
