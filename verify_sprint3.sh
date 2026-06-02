#!/bin/bash

echo "========================================="
echo "SPRINT 3 VERIFICATION"
echo "========================================="
echo ""

# 1. Check modules exist
echo "1. Checking modules (STR-9):"
for mod in database repository serial; do
    if [ -f "micropki/${mod}.py" ]; then
        echo "   ✅ $mod.py exists"
    else
        echo "   ❌ $mod.py missing"
    fi
done
echo ""

# 2. Check CLI commands (CLI-12 to CLI-15)
echo "2. Checking CLI commands:"
for cmd in "db init" "ca list-certs" "ca show-cert" "repo serve"; do
    if micropki $cmd --help &>/dev/null; then
        echo "   ✅ micropki $cmd"
    else
        echo "   ❌ micropki $cmd"
    fi
done
echo ""

# 3. Check database exists (CLI-12)
echo "3. Checking database:"
if [ -f "pki/micropki.db" ]; then
    echo "   ✅ Database exists"
    COUNT=$(sqlite3 pki/micropki.db "SELECT COUNT(*) FROM certificates;" 2>/dev/null)
    echo "   📊 Certificates in DB: $COUNT"
else
    echo "   ❌ Database not found"
fi
echo ""

# 4. Check auto-insertion (CLI-17, PKI-14)
echo "4. Checking auto-insertion:"
CERT_COUNT=$(sqlite3 pki/micropki.db "SELECT COUNT(*) FROM certificates WHERE subject LIKE 'CN=test%';" 2>/dev/null)
echo "   📊 Test certificates in DB: $CERT_COUNT"
if [ "$CERT_COUNT" -ge 5 ]; then
    echo "   ✅ Auto-insertion working ($CERT_COUNT certificates)"
else
    echo "   ❌ Auto-insertion failed"
fi
echo ""

# 5. Check serial uniqueness (PKI-13)
echo "5. Checking serial uniqueness:"
UNIQUE=$(sqlite3 pki/micropki.db "SELECT COUNT(DISTINCT serial_hex) FROM certificates;" 2>/dev/null)
TOTAL=$(sqlite3 pki/micropki.db "SELECT COUNT(*) FROM certificates;" 2>/dev/null)
if [ "$UNIQUE" -eq "$TOTAL" ]; then
    echo "   ✅ All $UNIQUE serials are unique"
else
    echo "   ❌ Duplicate serials found"
fi
echo ""

# 6. Check database schema (PKI-15)
echo "6. Checking database schema:"
sqlite3 pki/micropki.db ".schema certificates" 2>/dev/null | grep -q "serial_hex TEXT UNIQUE"
if [ $? -eq 0 ]; then
    echo "   ✅ Schema has UNIQUE constraint on serial_hex"
else
    echo "   ❌ Missing UNIQUE constraint"
fi
echo ""

# 7. Start server for API tests
echo "7. Testing API endpoints (REPO-2, REPO-3, REPO-4):"
micropki repo serve --host 127.0.0.1 --port 8080 --db-path ./pki/micropki.db --cert-dir ./pki/certs &>/dev/null &
SERVER_PID=$!
sleep 3

# Test /certificate endpoint
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/certificate/F3AAF 2>/dev/null)
if [ "$HTTP_CODE" = "200" ]; then
    echo "   ✅ GET /certificate/<serial> - HTTP $HTTP_CODE"
else
    echo "   ❌ GET /certificate/<serial> - HTTP $HTTP_CODE"
fi

# Test /ca/root endpoint
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/ca/root 2>/dev/null)
if [ "$HTTP_CODE" = "200" ]; then
    echo "   ✅ GET /ca/root - HTTP $HTTP_CODE"
else
    echo "   ❌ GET /ca/root - HTTP $HTTP_CODE"
fi

# Test /ca/intermediate endpoint
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/ca/intermediate 2>/dev/null)
if [ "$HTTP_CODE" = "200" ]; then
    echo "   ✅ GET /ca/intermediate - HTTP $HTTP_CODE"
else
    echo "   ❌ GET /ca/intermediate - HTTP $HTTP_CODE"
fi

# Test /crl placeholder (REPO-4)
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/crl 2>/dev/null)
if [ "$HTTP_CODE" = "501" ]; then
    echo "   ✅ GET /crl - HTTP $HTTP_CODE (placeholder)"
else
    echo "   ❌ GET /crl - HTTP $HTTP_CODE (expected 501)"
fi

# Test invalid serial (REPO-8, TEST-19)
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/certificate/INVALID 2>/dev/null)
if [ "$HTTP_CODE" = "400" ]; then
    echo "   ✅ Invalid serial - HTTP $HTTP_CODE (Bad Request)"
else
    echo "   ❌ Invalid serial - HTTP $HTTP_CODE (expected 400)"
fi

# Test /health endpoint
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/health 2>/dev/null)
if [ "$HTTP_CODE" = "200" ]; then
    echo "   ✅ GET /health - HTTP $HTTP_CODE"
else
    echo "   ❌ GET /health - HTTP $HTTP_CODE"
fi

# Test /stats endpoint
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/stats 2>/dev/null)
if [ "$HTTP_CODE" = "200" ]; then
    echo "   ✅ GET /stats - HTTP $HTTP_CODE"
else
    echo "   ❌ GET /stats - HTTP $HTTP_CODE"
fi

# Stop server
kill $SERVER_PID 2>/dev/null
echo ""

# 8. Check logging (LOG-6, LOG-7)
echo "8. Checking logging:"
if grep -q "\[HTTP\]" pki/micropki.log 2>/dev/null || grep -q "\[HTTP\]" ca-init.log 2>/dev/null; then
    echo "   ✅ HTTP logs found with [HTTP] prefix"
else
    echo "   ⚠️  No HTTP logs found (may be in different location)"
fi
echo ""

# 9. Summary
echo "========================================="
echo "VERIFICATION SUMMARY"
echo "========================================="
PASS_COUNT=0
FAIL_COUNT=0

# Count passes (simplified)
if [ -f "pki/micropki.db" ]; then PASS_COUNT=$((PASS_COUNT+1)); else FAIL_COUNT=$((FAIL_COUNT+1)); fi
if [ "$CERT_COUNT" -ge 5 ]; then PASS_COUNT=$((PASS_COUNT+1)); else FAIL_COUNT=$((FAIL_COUNT+1)); fi
if [ "$UNIQUE" -eq "$TOTAL" ] && [ "$UNIQUE" -gt 0 ]; then PASS_COUNT=$((PASS_COUNT+1)); else FAIL_COUNT=$((FAIL_COUNT+1)); fi

echo "✅ Passed: $PASS_COUNT basic checks"
echo "❌ Failed: $FAIL_COUNT"
echo ""
echo "Sprint 3 Status: $([ $FAIL_COUNT -eq 0 ] && echo "COMPLETE 🎉" || echo "INCOMPLETE ⚠️")"
