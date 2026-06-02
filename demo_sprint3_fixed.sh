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
    mkdir -p secrets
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
    --pathlen 0 2>/dev/null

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

# 6. Show specific certificate (using first serial from list)
echo ""
echo "6. Showing certificate details:"
FIRST_SERIAL=$(micropki ca list-certs --db-path ./pki/micropki.db --format json 2>/dev/null | python3 -c "import sys,json; data=json.load(sys.stdin); print(data[0]['serial'] if data else '')" 2>/dev/null)
if [ -n "$FIRST_SERIAL" ]; then
    micropki ca show-cert "$FIRST_SERIAL" --db-path ./pki/micropki.db
else
    echo "   No certificates found in database"
fi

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
curl -s http://localhost:8080/health | python3 -m json.tool 2>/dev/null

echo ""
echo "   Root CA:"
curl -s http://localhost:8080/ca/root -o /tmp/root.pem 2>/dev/null
if [ -f /tmp/root.pem ]; then
    head -3 /tmp/root.pem
else
    echo "   Failed to get Root CA"
fi

echo ""
echo "   Search certificates:"
curl -s "http://localhost:8080/search?status=valid" 2>/dev/null | python3 -c "import sys,json; data=json.load(sys.stdin); print(f'   Found {len(data)} certificates'); [print(f'     - {c[\"subject\"]} ({c[\"serial_hex\"]})') for c in data[:3]]" 2>/dev/null

# 9. Get statistics
echo ""
echo "9. Database statistics:"
curl -s http://localhost:8080/stats 2>/dev/null | python3 -m json.tool 2>/dev/null

# 10. Test certificate retrieval
if [ -n "$FIRST_SERIAL" ]; then
    echo ""
    echo "10. Retrieving certificate via API:"
    curl -s "http://localhost:8080/certificate/$FIRST_SERIAL" -o /tmp/retrieved.pem 2>/dev/null
    if [ -f /tmp/retrieved.pem ] && [ -s /tmp/retrieved.pem ]; then
        echo "   Certificate retrieved successfully"
        head -3 /tmp/retrieved.pem
    fi
fi

# 11. Stop server
echo ""
echo "11. Stopping server..."
kill $SERVER_PID 2>/dev/null

echo ""
echo "=== Sprint 3 Demo Complete ==="
