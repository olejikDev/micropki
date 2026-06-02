#!/bin/bash

echo "=== MicroPKI Sprint 5 Demo ==="
echo ""

# 1. Issue OCSP responder certificate
echo "1. Issuing OCSP responder certificate..."
micropki ca issue-ocsp-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file ./secrets/intermediate.pass \
    --subject "CN=OCSP Responder,O=MicroPKI" \
    --key-type rsa \
    --key-size 2048 \
    --san dns:localhost \
    --out-dir ./pki/certs \
    --validity-days 365

# 2. Verify OCSP certificate
echo ""
echo "2. Verifying OCSP certificate..."
openssl x509 -in ./pki/certs/ocsp.cert.pem -text -noout | grep -A5 "X509v3 Extended Key Usage"

# 3. Start OCSP responder in background
echo ""
echo "3. Starting OCSP responder..."
micropki ocsp serve \
    --host 127.0.0.1 \
    --port 8081 \
    --db-path ./pki/micropki.db \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --responder-cert ./pki/certs/ocsp.cert.pem \
    --responder-key ./pki/certs/ocsp.key.pem \
    --cache-ttl 60 &
OCSP_PID=$!

sleep 3

# 4. Query OCSP for a valid certificate
echo ""
echo "4. Querying OCSP for valid certificate..."
SERIAL=$(micropki ca list-certs --db-path ./pki/micropki.db --format json 2>/dev/null | python3 -c "import sys,json; data=json.load(sys.stdin); print(data[0]['serial'] if data else '')" 2>/dev/null)

openssl ocsp -issuer ./pki/certs/intermediate.cert.pem \
    -cert ./pki/certs/test.example.com.cert.pem \
    -url http://127.0.0.1:8081/ocsp \
    -resp_text 2>/dev/null | head -20

# 5. Stop OCSP responder
echo ""
echo "5. Stopping OCSP responder..."
kill $OCSP_PID 2>/dev/null

echo ""
echo "=== Sprint 5 Demo Complete ==="
