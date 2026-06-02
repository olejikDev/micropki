"""X.509 certificate handling module"""

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Union, List
from .database import CertificateDatabase
from .serial import SerialNumberGenerator, get_serial_generator

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend



def parse_distinguished_name(subject_string: str) -> x509.Name:
    """
    Парсинг Distinguished Name из строки

    Поддерживает форматы:
    - "/CN=My CA/O=Demo/C=US"
    - "CN=My CA,O=Demo,C=US"

    Args:
        subject_string: Строка с DN

    Returns:
        x509.Name объект
    """
    name_attributes = []

    # Определяем формат и разделитель
    if subject_string.startswith('/'):
        # Формат с косой чертой: /CN=Value/O=Value
        parts = subject_string[1:].split('/')
        for part in parts:
            if '=' in part:
                key, value = part.split('=', 1)
                name_attributes.append((key, value.strip()))
    else:
        # Формат с запятыми: CN=Value,O=Value
        parts = subject_string.split(',')
        for part in parts:
            if '=' in part:
                key, value = part.split('=', 1)
                name_attributes.append((key, value.strip()))

    # Создаем список атрибутов имени
    name_components = []
    oid_map = {
        'CN': NameOID.COMMON_NAME,
        'O': NameOID.ORGANIZATION_NAME,
        'OU': NameOID.ORGANIZATIONAL_UNIT_NAME,
        'C': NameOID.COUNTRY_NAME,
        'ST': NameOID.STATE_OR_PROVINCE_NAME,
        'L': NameOID.LOCALITY_NAME,
        'email': NameOID.EMAIL_ADDRESS,
        'EMAIL': NameOID.EMAIL_ADDRESS,
        'E': NameOID.EMAIL_ADDRESS,
    }

    for key, value in name_attributes:
        if key in oid_map:
            name_components.append(x509.NameAttribute(oid_map[key], value))
        else:
            raise ValueError(f"Unknown DN component: {key}")

    return x509.Name(name_components)


def generate_serial_number() -> int:
    """
    Генерация серийного номера с использованием CSPRNG

    Returns:
        Положительное целое число
    """
    # Генерируем 20 байт (160 бит) случайных данных
    serial = int.from_bytes(os.urandom(20), byteorder='big')
    # Убеждаемся, что серийный номер положительный
    return serial & 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF


def create_self_signed_certificate(
        subject_dn: str,
        private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
        validity_days: int,
        key_type: str
) -> x509.Certificate:
    """
    Создание самоподписанного сертификата Root CA

    Args:
        subject_dn: Distinguished Name для сертификата
        private_key: Приватный ключ
        validity_days: Срок действия в днях
        key_type: Тип ключа ('rsa' или 'ecc')

    Returns:
        X.509 сертификат
    """
    # Парсим Subject DN
    subject = parse_distinguished_name(subject_dn)
    issuer = subject  # Самоподписанный

    # Генерируем серийный номер
    serial_number = generate_serial_number()

    # Вычисляем даты валидности (в UTC)
    now = datetime.now(timezone.utc)
    not_valid_before = now
    not_valid_after = now + timedelta(days=validity_days)

    # Выбираем хэш-алгоритм в зависимости от типа ключа
    if key_type == 'rsa':
        hash_algorithm = hashes.SHA256()
    else:  # ecc with P-384
        hash_algorithm = hashes.SHA384()

    # Строим сертификат
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(issuer)
    builder = builder.serial_number(serial_number)
    builder = builder.not_valid_before(not_valid_before)
    builder = builder.not_valid_after(not_valid_after)
    builder = builder.public_key(private_key.public_key())

    # Добавляем Basic Constraints (critical)
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=None),
        critical=True
    )

    # Добавляем Key Usage (critical)
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True
    )

    # Добавляем Subject Key Identifier
    ski = x509.SubjectKeyIdentifier.from_public_key(private_key.public_key())
    builder = builder.add_extension(ski, critical=False)

    # Добавляем Authority Key Identifier (self-signed = same as SKI)
    aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
    builder = builder.add_extension(aki, critical=False)

    # Подписываем сертификат
    certificate = builder.sign(
        private_key=private_key,
        algorithm=hash_algorithm,
        backend=default_backend()
    )

    return certificate


def save_certificate(certificate: x509.Certificate, output_path: Path):
    """
    Сохранение сертификата в PEM формате

    Args:
        certificate: Сертификат X.509
        output_path: Путь для сохранения
    """
    # Создаем директорию, если её нет
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Сохраняем в PEM формате
    pem_data = certificate.public_bytes(serialization.Encoding.PEM)
    output_path.write_bytes(pem_data)


def load_certificate(cert_path: Path) -> x509.Certificate:
    """
    Загрузка сертификата из PEM файла

    Args:
        cert_path: Путь к файлу сертификата

    Returns:
        X.509 сертификат
    """
    pem_data = cert_path.read_bytes()
    return x509.load_pem_x509_certificate(pem_data, default_backend())


def sign_csr(
        csr: x509.CertificateSigningRequest,
        ca_cert: x509.Certificate,
        ca_private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
        validity_days: int,
        key_type: str,
        is_ca: bool = False,
        path_length: Optional[int] = None,
        template: Optional[str] = None,
        san_list: Optional[List[str]] = None,
        db: Optional['CertificateDatabase'] = None,
        serial_generator: Optional['SerialNumberGenerator'] = None
) -> x509.Certificate:
    """
    Подпись CSR и создание сертификата

    Args:
        csr: CSR для подписи
        ca_cert: Сертификат CA
        ca_private_key: Приватный ключ CA
        validity_days: Срок действия в днях
        key_type: Тип ключа CA
        is_ca: Является ли сертификат CA
        path_length: Ограничение длины пути
        template: Шаблон для end-entity сертификата
        san_list: Список SAN
        db: Опциональное подключение к БД для сохранения сертификата
        serial_generator: Опциональный генератор серийных номеров

    Returns:
        Подписанный сертификат
    """
    from cryptography.x509 import SubjectKeyIdentifier, AuthorityKeyIdentifier
    from .serial import get_serial_generator

    now = datetime.now(timezone.utc)
    not_valid_after = now + timedelta(days=validity_days)

    # Generate unique serial number
    if serial_generator:
        serial_number = serial_generator.generate()
    else:
        gen = get_serial_generator(db)
        serial_number = gen.generate()

    # Создаем builder
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(csr.subject)
    builder = builder.issuer_name(ca_cert.subject)
    builder = builder.public_key(csr.public_key())
    builder = builder.serial_number(serial_number)
    builder = builder.not_valid_before(now)
    builder = builder.not_valid_after(not_valid_after)

    # Добавляем SKI и AKI (должны быть всегда)
    ski = SubjectKeyIdentifier.from_public_key(csr.public_key())
    builder = builder.add_extension(ski, critical=False)

    ca_ski = ca_cert.extensions.get_extension_for_class(SubjectKeyIdentifier).value
    aki = AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
    builder = builder.add_extension(aki, critical=False)

    # Добавляем расширения в зависимости от типа сертификата
    if is_ca:
        # Basic Constraints для Intermediate CA
        basic_constraints = x509.BasicConstraints(ca=True, path_length=path_length)
        builder = builder.add_extension(basic_constraints, critical=True)

        key_usage = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False
        )
        builder = builder.add_extension(key_usage, critical=True)
    else:
        # Используем шаблон для end-entity (без SKI/AKI, они уже добавлены)
        from .templates import get_template
        from .san_parser import build_san_extension

        template_obj = get_template(template)

        # Создаем SAN расширение если есть
        san_extension = None
        if san_list:
            san_extension = build_san_extension(san_list, template)

        # Получаем расширения из шаблона (исключая SKI/AKI)
        extensions = template_obj.get_extensions(
            csr.public_key(),
            ca_cert,
            san_extension
        )

        # Добавляем расширения из шаблона
        for ext_name, (ext_value, is_critical) in extensions.items():
            # Пропускаем SKI и AKI, так как они уже добавлены
            if ext_name not in ['subject_key_identifier', 'authority_key_identifier']:
                builder = builder.add_extension(ext_value, is_critical)

    # Выбираем алгоритм подписи
    if key_type == 'rsa':
        hash_algorithm = hashes.SHA256()
    else:
        hash_algorithm = hashes.SHA384()

    # Подписываем сертификат
    certificate = builder.sign(
        private_key=ca_private_key,
        algorithm=hash_algorithm,
        backend=default_backend()
    )

    # Если предоставлена БД, сохраняем сертификат
    if db:
        from .serial import get_serial_generator
        gen = serial_generator or get_serial_generator(db)

        # Получаем PEM представление сертификата
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode('utf-8')

        # Подготавливаем данные для вставки
        cert_data = {
            'serial_hex': gen.to_hex(serial_number),
            'subject': csr.subject.rfc4514_string(),
            'issuer': ca_cert.subject.rfc4514_string(),
            'not_before': now.isoformat(),
            'not_after': not_valid_after.isoformat(),
            'cert_pem': cert_pem,
            'status': 'valid',
            'created_at': now.isoformat()
        }

        # Вставляем в базу данных
        try:
            db.insert_certificate(cert_data)
        except Exception as e:
            # Если вставка в БД не удалась, выбрасываем ошибку
            raise Exception(f"Failed to insert certificate into database: {e}")

    return certificate