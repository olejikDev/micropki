.PHONY: help install test clean run

help:
	@echo "Available commands:"
	@echo "  make install  - Install dependencies"
	@echo "  make test     - Run tests"
	@echo "  make clean    - Clean build artifacts"
	@echo "  make run      - Show help for micropki"

install:
	pip install -r requirements.txt
	pip install -e .

test:
	pytest tests/ -v --cov=micropki --cov-report=term-missing

test-cov:
	pytest tests/ -v --cov=micropki --cov-report=html --cov-report=term

clean:
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info
	rm -rf __pycache__
	rm -rf .pytest_cache
	rm -rf .coverage
	rm -rf htmlcov/
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete

run:
	python -m micropki.cli --help

dev-install:
	pip install -e .[dev]