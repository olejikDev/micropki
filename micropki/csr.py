"""Certificate Signing Request (CSR) handling module"""

from datetime import datetime, timezone
from typing import Optional, Union
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import NameOID
from cryptography.hazmat.backends import default_backend

from .certificates import parse_distinguished_name
from .crypto_utils import generate_rsa_key, generate_ecc_key


def generate_csr(
    subject_dn: str,
    private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
    key_type: str,
    ca: bool = False,
    path_length: Optional[int] = None
) -> x509.CertificateSigningRequest:
    """
    Генерация PKCS#10 Certificate Signing Request

    Args:
        subject_dn: Distinguished Name для CSR
        private_key: Приватный ключ
        key_type: Тип ключа ('rsa' или 'ecc')
        ca: Является ли запрос для CA сертификата
        path_length: Ограничение длины пути (для CA)

    Returns:
        CSR объект
    """
    subject = parse_distinguished_name(subject_dn)

    # Создаем builder для CSR
    builder = x509.CertificateSigningRequestBuilder()
    builder = builder.subject_name(subject)

    # Добавляем Basic Constraints для CA если нужно
    if ca:
        basic_constraints = x509.BasicConstraints(ca=True, path_length=path_length)
        builder = builder.add_extension(basic_constraints, critical=True)

    # Выбираем алгоритм подписи
    if key_type == 'rsa':
        hash_algorithm = hashes.SHA256()
    else:
        hash_algorithm = hashes.SHA384()

    # Подписываем CSR
    csr = builder.sign(
        private_key,
        hash_algorithm,
        default_backend()
    )

    return csr


def save_csr(csr: x509.CertificateSigningRequest, output_path: Path):
    """
    Сохранение CSR в PEM формате

    Args:
        csr: CSR объект
        output_path: Путь для сохранения
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pem_data = csr.public_bytes(serialization.Encoding.PEM)
    output_path.write_bytes(pem_data)


def load_csr(csr_path: Path) -> x509.CertificateSigningRequest:
    """
    Загрузка CSR из файла

    Args:
        csr_path: Путь к CSR файлу

    Returns:
        CSR объект
    """
    pem_data = csr_path.read_bytes()
    return x509.load_pem_x509_csr(pem_data, default_backend())


def load_private_key_for_signing(
    key_path: Path,
    passphrase: Optional[bytes] = None
) -> Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]:
    """
    Загрузка приватного ключа для подписи

    Args:
        key_path: Путь к ключу
        passphrase: Парольная фраза (если ключ зашифрован)

    Returns:
        Приватный ключ
    """
    pem_data = key_path.read_bytes()

    if passphrase:
        private_key = serialization.load_pem_private_key(
            pem_data,
            password=passphrase,
            backend=default_backend()
        )
    else:
        private_key = serialization.load_pem_private_key(
            pem_data,
            password=None,
            backend=default_backend()
        )

    return private_key