.PHONY: help install test clean run-example

help:
	@echo "Available commands:"
	@echo "  make install     - Install MicroPKI in development mode"
	@echo "  make test        - Run all tests"
	@echo "  make clean       - Remove build artifacts and cache"
	@echo "  make run-example - Run a complete example (Root CA + Intermediate + Server cert)"

install:
	pip install -r requirements.txt
	pip install -e .

test:
	pytest tests/ -v --cov=micropki --cov-report=term-missing

clean:
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info
	rm -rf .pytest_cache/
	rm -rf .coverage
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete

run-example:
	@echo "Creating secrets directory..."
	mkdir -p secrets
	echo "rootPass123" > secrets/root.pass
	echo "intermediatePass456" > secrets/intermediate.pass
	
	@echo "\n=== Creating Root CA ==="
	micropki ca init \
		--subject "CN=Demo Root CA,O=MicroPKI" \
		--key-type rsa \
		--key-size 4096 \
		--passphrase-file secrets/root.pass \
		--out-dir ./pki_demo
	
	@echo "\n=== Creating Intermediate CA ==="
	micropki ca issue-intermediate \
		--root-cert ./pki_demo/certs/ca.cert.pem \
		--root-key ./pki_demo/private/ca.key.pem \
		--root-pass-file secrets/root.pass \
		--subject "CN=Demo Intermediate CA" \
		--key-type rsa \
		--key-size 4096 \
		--passphrase-file secrets/intermediate.pass \
		--out-dir ./pki_demo
	
	@echo "\n=== Issuing Server Certificate ==="
	micropki ca issue-cert \
		--ca-cert ./pki_demo/certs/intermediate.cert.pem \
		--ca-key ./pki_demo/private/intermediate.key.pem \
		--ca-pass-file secrets/intermediate.pass \
		--template server \
		--subject "CN=demo.example.com" \
		--san dns:demo.example.com \
		--out-dir ./pki_demo/certs
	
	@echo "\n=== Verification ==="
	micropki verify \
		--cert ./pki_demo/certs/demo.example.com.cert.pem \
		--chain ./pki_demo/certs/intermediate.cert.pem \
		--trust ./pki_demo/certs/ca.cert.pem
	
	@echo "\n=== Example completed! ==="
	@echo "Generated files are in ./pki_demo/"