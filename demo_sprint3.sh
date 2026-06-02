#!/bin/bash

echo "=== MicroPKI Sprint 3 Demo ==="
echo ""

# 1. Initialize database
echo "1. Initializing database..."
micropki db init --db-path ./pki/micropki.db

# 2. Create Root CA (if not exists)
echo ""
echo "2. Creating Root CA..."
if [ ! -f ./pki/private/ca.key.pem ]; then
    echo "root-pass" > secrets/root.pass
    micropki ca init \
        --subject "/CN=MicroPKI Root CA" \
        --key-type rsa \
        --key-size 4096 \
        --passphrase-file ./secrets/root.pass \
        --out-dir ./pki \
        --validity-days 3650
fi

# 3. Create Intermediate CA
echo ""
echo "3. Creating Intermediate CA..."
echo "intermediate-pass" > secrets/intermediate.pass
micropki ca issue-intermediate \
    --root-cert ./pki/certs/ca.cert.pem \
    --root-key ./pki/private/ca.key.pem \
    --root-pass-file ./secrets/root.pass \
    --subject "CN=MicroPKI Intermediate CA" \
    --key-type rsa \
    --key-size 4096 \
    --passphrase-file ./secrets/intermediate.pass \
    --out-dir ./pki \
    --validity-days 1825 \
    --pathlen 0

# 4. Issue multiple certificates
echo ""
echo "4. Issuing certificates (auto-stored in DB)..."
for i in {1..5}; do
    micropki ca issue-cert \
        --ca-cert ./pki/certs/intermediate.cert.pem \
        --ca-key ./pki/private/intermediate.key.pem \
        --ca-pass-file ./secrets/intermediate.pass \
        --template server \
        --subject "CN=test$i.example.com" \
        --san "dns:test$i.example.com" \
        --out-dir ./pki/certs \
        --validity-days 365 2>/dev/null
    echo "   Issued certificate $i"
done

# 5. List certificates from database
echo ""
echo "5. Listing certificates from database:"
micropki ca list-certs --db-path ./pki/micropki.db --format table

# 6. Show specific certificate
echo ""
echo "6. Showing certificate details:"
FIRST_SERIAL=$(sqlite3 ./pki/micropki.db "SELECT serial_hex FROM certificates LIMIT 1")
micropki ca show-cert $FIRST_SERIAL --db-path ./pki/micropki.db

# 7. Start repository server in background
echo ""
echo "7. Starting repository server..."
micropki repo serve --host 127.0.0.1 --port 8080 --db-path ./pki/micropki.db --cert-dir ./pki/certs &
SERVER_PID=$!

sleep 3

# 8. Test API endpoints
echo ""
echo "8. Testing API endpoints:"
echo "   Health check:"
curl -s http://localhost:8080/health | python3 -m json.tool

echo ""
echo "   Root CA:"
curl -s http://localhost:8080/ca/root -o /tmp/root.pem
head -3 /tmp/root.pem

echo ""
echo "   Search certificates:"
curl -s "http://localhost:8080/search?status=valid" | python3 -m json.tool | head -20

# 9. Get statistics
echo ""
echo "9. Database statistics:"
curl -s http://localhost:8080/stats | python3 -m json.tool

# 10. Stop server
echo ""
echo "10. Stopping server..."
kill $SERVER_PID 2>/dev/null

echo ""
echo "=== Sprint 3 Demo Complete ==="