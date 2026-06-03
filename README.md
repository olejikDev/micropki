
# MicroPKI - Минимальная инфраструктура открытых ключей

MicroPKI - это легковесная, образовательная реализация инфраструктуры открытых ключей (PKI) для создания самоподписанных корневых и промежуточных центров сертификации с безопасным хранением ключей, поддержкой шаблонов сертификатов, REST API, CRL, OCSP и аудитом.

## 🔧 Установка и требования

### Требования
- Python 3.9 или выше
- OpenSSL (для верификации)

### Установка
```bash
# Клонирование репозитория
git clone https://github.com/olejikDev/micropki.git
cd micropki

# Создание виртуального окружения
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# Установка зависимостей
pip install -r requirements.txt

# Установка MicroPKI
pip install -e .
```



## 📋 Спринт 1: Root CA (Корневой центр сертификации)

### Функциональность
- Создание самоподписанного корневого сертификата
- Поддержка RSA (4096 бит) и ECC (P-384)
- Зашифрованное хранение приватных ключей (PKCS#8, AES-256-CBC)
- X.509v3 расширения: BasicConstraints (CA=TRUE), KeyUsage, SKI/AKI

### Команды
```bash
# Инициализация Root CA
micropki ca init \
    --subject "/CN=MicroPKI Root CA" \
    --key-type rsa \
    --key-size 4096 \
    --passphrase-file ./secrets/root.pass \
    --out-dir ./pki \
    --validity-days 3650
```

## 📋 Спринт 2: Intermediate CA и шаблоны сертификатов

### Функциональность
- Создание Intermediate CA, подписанного Root CA
- Три шаблона сертификатов: server, client, code_signing
- Поддержка Subject Alternative Names (SAN): DNS, IP, email, URI
- Валидация SAN по шаблону

### Команды
```bash
# Создание Intermediate CA
micropki ca issue-intermediate \
    --root-cert ./pki/certs/ca.cert.pem \
    --root-key ./pki/private/ca.key.pem \
    --root-pass-file ./secrets/root.pass \
    --subject "CN=MicroPKI Intermediate CA" \
    --key-type rsa \
    --passphrase-file ./secrets/intermediate.pass \
    --out-dir ./pki \
    --pathlen 0

# Выпуск серверного сертификата
micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file ./secrets/intermediate.pass \
    --template server \
    --subject "CN=example.com" \
    --san dns:example.com \
    --san ip:192.168.1.10

# Выпуск клиентского сертификата
micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file ./secrets/intermediate.pass \
    --template client \
    --subject "CN=Alice Smith,EMAIL=alice@example.com" \
    --san email:alice@example.com

# Выпуск сертификата для подписи кода
micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file ./secrets/intermediate.pass \
    --template code_signing \
    --subject "CN=MicroPKI Code Signer"
```

## 📋 Спринт 3: База данных и REST API

### Функциональность
- SQLite база данных для хранения сертификатов
- Уникальные серийные номера (64-битные)
- Автоматическое сохранение сертификатов в БД
- REST API для доступа к сертификатам
- Статистика и поиск

### Команды
```bash
# Инициализация базы данных
micropki db init --db-path ./pki/micropki.db

# Список сертификатов
micropki ca list-certs --status valid --format table

# Просмотр сертификата по серийному номеру
micropki ca show-cert 2A7F... --format text

# Запуск HTTP сервера
micropki repo serve --host 127.0.0.1 --port 8080
```

### API Endpoints
| Endpoint | Описание |
|----------|----------|
| `GET /health` | Проверка здоровья сервера |
| `GET /stats` | Статистика базы данных |
| `GET /certificate/<serial>` | Получение сертификата по серийному номеру |
| `GET /ca/root` | Корневой сертификат |
| `GET /ca/intermediate` | Промежуточный сертификат |
| `GET /search?status=valid` | Поиск сертификатов |
| `GET /certificates?limit=10` | Список сертификатов |

### Примеры API запросов
```bash
# Получение сертификата
curl http://localhost:8080/certificate/2A7F

# Поиск сертификатов
curl "http://localhost:8080/search?status=valid"

# Статистика
curl http://localhost:8080/stats
```

---

## 📋 Спринт 4: CRL (Certificate Revocation List)

### Функциональность
- Отзыв сертификатов с указанием причины
- Генерация CRL для Root и Intermediate CA
- CRLv2 с расширениями (CRL Number, AKI, Reason Code)
- HTTP Distribution CRL
- 10 причин отзыва по RFC 5280

### Команды
```bash
# Отзыв сертификата
micropki ca revoke 2A7F... --reason keyCompromise

# Генерация CRL для Intermediate CA
micropki ca gen-crl --ca intermediate --next-update 7

# Генерация CRL для Root CA
micropki ca gen-crl --ca root --next-update 14

# Проверка статуса
micropki ca check-revoked 2A7F...
```

### API Endpoints
| Endpoint | Описание |
|----------|----------|
| `GET /crl` | Получение CRL (Intermediate по умолчанию) |
| `GET /crl?ca=root` | Получение Root CRL |

### Поддерживаемые причины отзыва
- `unspecified` (0) - Не указано
- `keyCompromise` (1) - Компрометация ключа
- `cACompromise` (2) - Компрометация CA
- `affiliationChanged` (3) - Смена принадлежности
- `superseded` (4) - Заменён
- `cessationOfOperation` (5) - Прекращение деятельности
- `certificateHold` (6) - Приостановлен
- `removeFromCRL` (8) - Удалить из CRL
- `privilegeWithdrawn` (9) - Привилегии отозваны
- `aACompromise` (10) - Компрометация атрибутного центра

---

## 📋 Спринт 5: OCSP Responder

### Функциональность
- OCSP сертификат с EKU: OCSPSigning
- Проверка статуса сертификатов (good/revoked/unknown)
- Поддержка JSON API
- Кэширование ответов с TTL

### Команды
```bash
# Выпуск OCSP сертификата
micropki ca issue-ocsp-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file ./secrets/intermediate.pass \
    --subject "CN=OCSP Responder" \
    --key-type rsa \
    --key-size 2048 \
    --san dns:localhost

# Запуск OCSP responder
micropki ocsp serve \
    --host 127.0.0.1 \
    --port 8081 \
    --db-path ./pki/micropki.db \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --responder-cert ./pki/certs/ocsp.cert.pem \
    --responder-key ./pki/certs/ocsp.key.pem
```

### API Endpoints
| Endpoint | Описание |
|----------|----------|
| `GET /ocsp/<serial>` | Получение статуса (JSON) |
| `POST /ocsp` | Получение статуса (JSON body) |
| `GET /health` | Проверка здоровья |

### Примеры
```bash
# Проверка статуса
curl http://localhost:8081/ocsp/2A7F

# POST запрос
curl -X POST http://localhost:8081/ocsp \
    -H "Content-Type: application/json" \
    -d '{"serial": "2A7F"}'
```

---

## 📋 Спринт 6: Валидация цепочки и клиентские инструменты

### Функциональность
- Генерация CSR (Certificate Signing Request)
- Запрос сертификатов через API
- Валидация цепочки сертификатов (RFC 5280)
- Проверка статуса отзыва (OCSP + CRL fallback)
- Построение цепочки от листа до корня

### Команды
```bash
# Генерация CSR
micropki client gen-csr \
    --subject "CN=app.example.com" \
    --key-type rsa \
    --key-size 2048 \
    --san dns:app.example.com \
    --out-key ./app.key.pem \
    --out-csr ./app.csr.pem

# Запрос сертификата
micropki client request-cert \
    --csr ./app.csr.pem \
    --template server \
    --ca-url http://localhost:8080 \
    --out-cert ./app.cert.pem

# Валидация цепочки
micropki client validate \
    --cert ./app.cert.pem \
    --untrusted ./pki/certs/intermediate.cert.pem \
    --trusted ./pki/certs/ca.cert.pem

# Проверка статуса (OCSP → CRL fallback)
micropki client check-status \
    --cert ./app.cert.pem \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --crl-url http://localhost:8080/crl?ca=intermediate
```

---

## 📋 Спринт 7: Аудит и безопасность

### Функциональность
- Аудит с хеш-цепочкой (NDJSON)
- Проверка целостности audit лога
- Обнаружение аномалий в audit логе
- Rate limiting для HTTP серверов
- Certificate Transparency (CT) симуляция
- Компрометация ключей и блокировка
- Конфигурационный файл (YAML/JSON)

### Команды
```bash
# Запрос audit логов
micropki audit query \
    --from 2024-01-01T00:00:00 \
    --operation issue \
    --format table \
    --verify

# Проверка целостности audit лога
micropki audit verify --out-dir ./pki

# Обнаружение аномалий
micropki audit detect-anomalies \
    --threshold 10 \
    --hours 1

# Компрометация ключа
micropki ca compromise \
    --cert ./pki/certs/example.com.cert.pem \
    --reason keyCompromise \
    --force

# Запуск сервера с rate limiting
micropki repo serve \
    --rate-limit 10 \
    --rate-burst 20 \
    --config ./micropki.yaml
```

### Пример конфигурационного файла `micropki.yaml`
```yaml
pki:
  out_dir: ./pki
  db_path: ./pki/micropki.db

policy:
  allow_wildcards: false
  max_validity_ee: 365
  min_rsa_ee: 2048
  min_ecc_ee: 256

rate_limiting:
  enabled: true
  rate: 10
  burst: 20

audit:
  enabled: true
  max_size_mb: 10
  backup_count: 5

server:
  host: 127.0.0.1
  port: 8080
```

### Audit лог (NDJSON)
```json
{
  "timestamp": "2026-06-03T12:00:00.123456+00:00",
  "level": "AUDIT",
  "operation": "issue_certificate",
  "status": "success",
  "message": "Certificate issued for CN=example.com",
  "metadata": {
    "serial": "2A7F8B3C",
    "subject": "CN=example.com",
    "template": "server"
  },
  "integrity": {
    "prev_hash": "abc123...",
    "hash": "def456..."
  }
}
```

---

