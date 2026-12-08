.PHONY: install dev test lint format check docker clean

install:
	python -m pip install -e ".[dev]"

dev:
	python -m app

test:
	pytest -q

lint:
	ruff check .

format:
	ruff format .

check: lint test

docker:
	docker build -t tracepoint:local .

clean:
	rm -rf .pytest_cache .ruff_cache **/__pycache__ *.db *.db-wal *.db-shm
