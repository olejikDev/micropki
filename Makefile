# Makefile

.PHONY: help install test test-all clean lint format

help:
	@echo "Available commands:"
	@echo "  make install    - Install dependencies and package"
	@echo "  make test       - Run unit tests"
	@echo "  make test-all   - Run all tests (unit + integration)"
	@echo "  make clean      - Remove build artifacts and cache"
	@echo "  make lint       - Run linter"
	@echo "  make format     - Format code with black"

install:
	pip install -e .
	pip install pytest pytest-cov black flake8

test:
	pytest tests/ -v --tb=short

test-all:
	pytest tests/ -v --tb=short --cov=micropki --cov-report=term --cov-report=html

clean:
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info/
	rm -rf .pytest_cache/
	rm -rf .coverage
	rm -rf htmlcov/
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete

lint:
	flake8 micropki/ --max-line-length=100 --ignore=E203,W503

format:
	black micropki/ tests/ --line-length=100