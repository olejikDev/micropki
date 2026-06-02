# MicroPKI - Minimal Public Key Infrastructure

**MicroPKI** - это легковесная, образовательная реализация инфраструктуры открытых ключей (PKI) для создания самоподписанных корневых и промежуточных центров сертификации с безопасным хранением ключей, поддержкой шаблонов сертификатов и аудитом.

## 📦 Требования

- Python 3.9 или выше
- cryptography >= 41.0.0
- pytest >= 7.0.0 (для тестирования)

## 🔧 Установка

### 1. Клонирование репозитория


git clone https://github.com/olejikDev/micropki.git
cd micropki

### 2. Создание виртуального окружения

# Windows
python -m venv .venv
.venv\Scripts\activate

# Linux/macOS
python3 -m venv .venv
source .venv/bin/activate

### 3. Установка зависимостей

pip install -r requirements.txt

### 4. Установка MicroPKI

# Режим разработки (рекомендуется)
pip install -e .

# Или обычная установка
pip install .

### Использование

Инициализация корневого центра сертификации

# Создание файла с парольной фразой
echo "mySecurePassword123" > secrets/root.pass

# Создание RSA Root CA
micropki ca init \
    --subject "CN=MicroPKI Root CA,O=MicroPKI,C=RU" \
    --key-type rsa \
    --key-size 4096 \
    --passphrase-file secrets/root.pass \
    --out-dir ./pki \
    --validity-days 3650 \
    --log-file ./logs/root-ca.log

# Создание ECC Root CA (P-384)
micropki ca init \
    --subject "CN=MicroPKI ECC Root CA" \
    --key-type ecc \
    --key-size 384 \
    --passphrase-file secrets/root.pass \
    --out-dir ./pki_ecc

Структура после инициализации Root CA

pki/
├── private/
│   └── ca.key.pem          # Зашифрованный закрытый ключ Root CA
├── certs/
│   └── ca.cert.pem         # Сертификат Root CA
└── policy.txt              # Политики и информация о CA

Sprint 2: Работа с Intermediate CA

1. Создание Intermediate CA

# Создание файла с парольной фразой для Intermediate CA
echo "intermediatePass456" > secrets/intermediate.pass

# Создание Intermediate CA, подписанного Root CA
micropki ca issue-intermediate \
    --root-cert ./pki/certs/ca.cert.pem \
    --root-key ./pki/private/ca.key.pem \
    --root-pass-file secrets/root.pass \
    --subject "CN=MicroPKI Intermediate CA,O=MicroPKI" \
    --key-type rsa \
    --key-size 4096 \
    --passphrase-file secrets/intermediate.pass \
    --out-dir ./pki \
    --validity-days 1825 \
    --pathlen 0

2. Выпуск сертификатов
Сертификат сервера (Server)

micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file secrets/intermediate.pass \
    --template server \
    --subject "CN=example.com,O=MicroPKI" \
    --san dns:example.com \
    --san dns:www.example.com \
    --san ip:192.168.1.10 \
    --out-dir ./pki/certs \
    --validity-days 365

Сертификат клиента (Client)

micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file secrets/intermediate.pass \
    --template client \
    --subject "CN=Alice Smith,EMAIL=alice@example.com" \
    --san email:alice@example.com \
    --san dns:alice-workstation \
    --out-dir ./pki/certs \
    --validity-days 365

Сертификат для подписи кода (Code Signing)

micropki ca issue-cert \
    --ca-cert ./pki/certs/intermediate.cert.pem \
    --ca-key ./pki/private/intermediate.key.pem \
    --ca-pass-file secrets/intermediate.pass \
    --template code_signing \
    --subject "CN=MicroPKI Code Signer,O=MicroPKI" \
    --out-dir ./pki/certs \
    --validity-days 730

3. Проверка цепочки сертификатов

# Проверка полной цепочки: сертификат → Intermediate → Root
micropki verify \
    --cert ./pki/certs/example.com.cert.pem \
    --chain ./pki/certs/intermediate.cert.pem \
    --trust ./pki/certs/ca.cert.pem
Структура после создания Intermediate CA
text
pki/
├── private/
│   ├── ca.key.pem               # Зашифрованный ключ Root CA
│   └── intermediate.key.pem     # Зашифрованный ключ Intermediate CA
├── certs/
│   ├── ca.cert.pem              # Сертификат Root CA
│   ├── intermediate.cert.pem    # Сертификат Intermediate CA
│   ├── example.com.cert.pem     # Сертификат сервера
│   ├── example.com.key.pem      # Незашифрованный ключ сервера
│   ├── alice@example.com.cert.pem # Сертификат клиента
│   └── alice@example.com.key.pem   # Ключ клиента
└── policy.txt                  # Обновлённая политика

### Запуск всех тестов

# Через Makefile
make test

# Или напрямую через pytest
pytest tests/ -v

# Только тесты Sprint 2
pytest tests/test_sprint2.py -v

Проверка с помощью OpenSSL

# Просмотр информации о сертификате
openssl x509 -in ./pki/certs/ca.cert.pem -text -noout

# Проверка цепочки через OpenSSL
openssl verify -CAfile ./pki/certs/ca.cert.pem \
    -untrusted ./pki/certs/intermediate.cert.pem \
    ./pki/certs/example.com.cert.pem

# Проверка соответствия ключа и сертификата
openssl x509 -in ./pki/certs/example.com.cert.pem -noout -modulus
openssl rsa -in ./pki/certs/example.com.key.pem -noout -modulus
# Сравните выводы (должны совпадать)

Логирование

# Логи в файл
micropki ca init ... --log-file ./logs/ca-init.log

# Логи в stderr (по умолчанию)
micropki ca init ... 




