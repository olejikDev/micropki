#!/bin/bash

echo "=== MicroPKI Sprint 2 Demo ==="
echo ""

# 1. Создаем Root CA (если еще нет)
echo "1. Creating Root CA..."
mkdir -p secrets
echo "root-passphrase" > secrets/root.pass

micropki ca init \
    --subject "/CN=MicroPKI Root CA" \
    --key-type rsa \
    --key-size 4096 \
    --passphrase-file ./secrets/root.pass \
    --out-dir ./pki \
    --validity-days 3650

echo ""
echo "2. Creating Intermediate CA..."
echo "intermediate-passphrase" > secrets/intermediate.pass

micropki ca issue-intermediate \
    --root-cert ./pki/certs/ca.cert.pem \
    --root-key ./pki/private/ca.key.pem \
    --root-pass-file ./secrets/root.pass \
    --subject "CN=MicroPKI Intermediate CA,O=MicroPKI" \
    --key-type rsa \
    --key-size 4096 \
    --passphrase-file ./secrets/intermediate.pass \
    --out-dir ./pki \
    --validity-days 1825 \
    --pathlen 0

echo ""
echo "3. Issuing Server Certificate..."
micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file ./secrets/intermediate.pass \
    --template server \
    --subject "CN=example.com,O=MicroPKI" \
    --san dns:example.com \
    --san dns:www.example.com \
    --san ip:192.168.1.100 \
    --out-dir ./pki/certs \
    --validity-days 365

echo ""
echo "4. Issuing Client Certificate..."
micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file ./secrets/intermediate.pass \
    --template client \
    --subject "CN=Alice Smith,EMAIL=alice@example.com" \
    --san email:alice@example.com \
    --san dns:alice-workstation \
    --out-dir ./pki/certs

echo ""
echo "5. Issuing Code Signing Certificate..."
micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file ./secrets/intermediate.pass \
    --template code_signing \
    --subject "CN=MicroPKI Code Signing" \
    --out-dir ./pki/certs

echo ""
echo "=== Verification ==="
echo ""
echo "Certificate Chain:"
echo "Root CA -> Intermediate CA -> Server Certificate"
echo ""

echo "Verifying chain with OpenSSL:"
cat ./pki/certs/example.com.cert.pem > ./pki/certs/chain.pem
cat ./pki/certs/intermediate.cert.pem >> ./pki/certs/chain.pem
openssl verify -CAfile ./pki/certs/ca.cert.pem -untrusted ./pki/certs/intermediate.cert.pem ./pki/certs/example.com.cert.pem

echo ""
echo "Server Certificate Details:"
openssl x509 -in ./pki/certs/example.com.cert.pem -text -noout | grep -A5 "X509v3 Extended Key Usage"

echo ""
echo "=== Sprint 2 Demo Complete ==="
