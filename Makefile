VENV := .venv
# Once "make install" has created the virtualenv, every target uses it; PYTHON=... still wins.
PYTHON ?= $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/python,python3)
NPM ?= npm
HOST ?= 127.0.0.1
PORT ?= 8080
SANDBOX_PORT ?= 8099

.PHONY: install test lint typecheck check run sandbox scan report clean

install:
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/python -m pip install --upgrade pip
	$(VENV)/bin/python -m pip install -e ".[dev]"
	cd web && $(NPM) install --no-audit --no-fund
	cd web && $(NPM) run build

test:
	$(PYTHON) -m pytest -q
	@if [ -d web ]; then cd web && npx vitest run; fi

lint:
	$(PYTHON) -m ruff check .
	@if [ -d web ]; then cd web && npx tsc --noEmit; fi

typecheck:
	cd web && npx tsc --noEmit

check: lint test

run:
	$(PYTHON) -m uvicorn server.app:app --host $(HOST) --port $(PORT)

sandbox:
	$(PYTHON) cli.py sandbox --host $(HOST) --port $(SANDBOX_PORT)

scan:
	$(PYTHON) cli.py scan --url $(URL) --mode both

report:
	$(PYTHON) cli.py report --input $(FILE)

clean:
	rm -rf .pytest_cache .ruff_cache var build dist
	find . -name "__pycache__" -type d -prune -exec rm -rf {} +
