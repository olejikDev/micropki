#!/bin/bash

echo "=== MicroPKI Sprint 4 Demo ==="
echo ""

# 1. Initialize database
echo "1. Initializing database..."
micropki db init --db-path ./pki/micropki.db

# 2. Create certificate if not exists
echo ""
echo "2. Creating test certificate..."
if [ ! -f ./pki/certs/test.example.com.cert.pem ]; then
    micropki ca issue-cert \
        --ca-cert ./pki/certs/intermediate.cert.pem \
        --ca-key ./pki/private/intermediate.key.pem \
        --ca-pass-file ./secrets/intermediate.pass \
        --template server \
        --subject "CN=test.example.com" \
        --san dns:test.example.com \
        --out-dir ./pki/certs \
        --validity-days 365
fi

# 3. List certificates before revocation
echo ""
echo "3. Certificates before revocation:"
micropki ca list-certs --db-path ./pki/micropki.db --format table

# 4. Get serial of the certificate
SERIAL=$(micropki ca list-certs --db-path ./pki/micropki.db --format json 2>/dev/null | \
         python3 -c "import sys,json; data=json.load(sys.stdin); print(data[0]['serial'] if data else '')" 2>/dev/null)

if [ -n "$SERIAL" ]; then
    echo ""
    echo "4. Revoking certificate: $SERIAL"
    micropki ca revoke $SERIAL --reason keyCompromise --db-path ./pki/micropki.db
    
    # 5. Check status after revocation
    echo ""
    echo "5. Checking certificate status:"
    micropki ca check-revoked $SERIAL --db-path ./pki/micropki.db
fi

# 6. Generate CRL
echo ""
echo "6. Generating Intermediate CRL..."
micropki ca gen-crl --ca intermediate --next-update 7 \
    --out-dir ./pki \
    --intermediate-pass-file ./secrets/intermediate.pass \
    --db-path ./pki/micropki.db

echo ""
echo "7. Generating Root CRL..."
micropki ca gen-crl --ca root --next-update 14 \
    --out-dir ./pki \
    --root-pass-file ./secrets/root.pass \
    --db-path ./pki/micropki.db

# 7. Verify CRL with OpenSSL
echo ""
echo "8. Verifying CRL with OpenSSL:"
echo "   Intermediate CRL:"
openssl crl -in ./pki/crl/intermediate.crl.pem -inform PEM -text -noout | head -10
echo ""
echo "   Root CRL:"
openssl crl -in ./pki/crl/root.crl.pem -inform PEM -text -noout | head -10

# 8. Start server and test CRL endpoint
echo ""
echo "9. Starting repository server..."
micropki repo serve --host 127.0.0.1 --port 8080 --db-path ./pki/micropki.db --cert-dir ./pki/certs &
SERVER_PID=$!
sleep 3

echo ""
echo "10. Testing CRL endpoint:"
curl -s http://localhost:8080/crl -o /tmp/crl.pem
echo "   CRL downloaded, size: $(wc -l < /tmp/crl.pem) lines"

curl -s "http://localhost:8080/crl?ca=root" -o /tmp/root.crl.pem
echo "   Root CRL downloaded, size: $(wc -l < /tmp/root.crl.pem) lines"

# Stop server
kill $SERVER_PID 2>/dev/null

echo ""
echo "=== Sprint 4 Demo Complete ==="
