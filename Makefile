.PHONY: verify lint typecheck test security

UV ?= uv
UV_RUN = $(UV) run --locked

verify:
	$(UV) sync --locked --extra dev
	$(UV_RUN) python -m compileall -q src tests
	$(UV_RUN) ruff check src tests
	$(UV_RUN) mypy src/korona
	$(UV_RUN) pytest --cov=src/korona --cov-report=term --cov-report=xml --cov-fail-under=60
	$(UV_RUN) bandit -q -r src/korona
	$(UV_RUN) pip-audit

lint:
	$(UV_RUN) ruff check src tests

typecheck:
	$(UV_RUN) mypy src/korona

test:
	$(UV_RUN) pytest --cov=src/korona --cov-report=term --cov-report=xml --cov-fail-under=60

security:
	$(UV_RUN) bandit -q -r src/korona
	$(UV_RUN) pip-audit
