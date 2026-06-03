#!/bin/bash
echo "=== TEST-60: Full Security Hardening Integration Test ==="

# 1. Запуск репозитория с rate limiting
micropki repo serve --host 127.0.0.1 --port 8080 --db-path ./pki/micropki.db --cert-dir ./pki/certs --rate-limit 2 --rate-burst 2 &
REPO_PID=$!
sleep 3

# 2. Попытка нарушений политик
echo "Testing policy violations..."
micropki ca issue-cert --ca-cert ./pki/certs/intermediate.cert.pem --ca-key ./pki/private/intermediate.key.pem --ca-pass-file ./secrets/intermediate.pass --template server --subject "CN=test.com" --validity-days 500 --db-path ./pki/micropki.db 2>&1 | grep -q "Policy violation" && echo "✅ Validity policy enforced"

# 3. Выпуск валидного сертификата
echo "Issuing valid certificate..."
micropki ca issue-cert --ca-cert ./pki/certs/intermediate.cert.pem --ca-key ./pki/private/intermediate.key.pem --ca-pass-file ./secrets/intermediate.pass --template server --subject "CN=valid.com" --san dns:valid.com --out-dir ./pki/certs --db-path ./pki/micropki.db

# 4. Проверка CT log
grep -q "valid.com" pki/audit/ct.log && echo "✅ CT log entry created"

# 5. Компрометация ключа
SERIAL=$(openssl x509 -in pki/certs/valid.com.cert.pem -noout -serial | cut -d= -f2)
micropki ca compromise --cert ./pki/certs/valid.com.cert.pem --reason keyCompromise --db-path ./pki/micropki.db --intermediate-pass-file ./secrets/intermediate.pass --force

# 6. Проверка статуса отзыва
micropki ca check-revoked $SERIAL --db-path ./pki/micropki.db | grep -q "revoked" && echo "✅ Certificate revoked"

# 7. Проверка audit лога
micropki audit verify --out-dir ./pki && echo "✅ Audit integrity OK"

# Остановка
kill $REPO_PID
echo "=== Integration test complete ==="
