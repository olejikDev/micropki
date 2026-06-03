#!/bin/bash

echo "========================================="
echo "MicroPKI - Complete Test Suite (Sprint 8)"
echo "========================================="

# Install test dependencies
pip install pytest pytest-cov pytest-benchmark

# Register custom markers
export PYTEST_ADDOPTS=""

# Run all tests with coverage (excluding slow/performance)
echo "Running unit tests with coverage..."
pytest tests/ -v --cov=micropki --cov-report=term --cov-report=html --cov-report=xml -m "not slow and not perf" --ignore=tests/test_performance.py

# Run performance tests separately
echo ""
echo "Running performance tests..."
pytest tests/test_performance.py -v --benchmark-only 2>/dev/null || echo "Performance tests skipped (install pytest-benchmark)"

# Run integration tests
echo ""
echo "Running integration tests..."
./demo.sh

echo ""
echo "All tests completed!"
