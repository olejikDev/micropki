import os
from pathlib import Path
from typing import Union, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend


def generate_rsa_key(key_size: int = 4096) -> rsa.RSAPrivateKey:
    """
    Генерация RSA ключа
    
    Args:
        key_size: Размер ключа в битах (должен быть 4096)
    
    Returns:
        RSA приватный ключ
    """
    if key_size != 4096:
        raise ValueError(f"RSA key size must be 4096 bits, got {key_size}")
    
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )


def generate_ecc_key(curve_size: int = 384) -> ec.EllipticCurvePrivateKey:
    """
    Генерация ECC ключа на кривой P-384
    
    Args:
        curve_size: Размер кривой (должен быть 384 для P-384)
    
    Returns:
        ECC приватный ключ
    """
    if curve_size != 384:
        raise ValueError(f"ECC curve must be P-384 (384 bits), got {curve_size}")
    
    return ec.generate_private_key(
        ec.SECP384R1(),
        backend=default_backend()
    )


def encrypt_private_key(
    private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
    passphrase: bytes,
    key_type: str
) -> bytes:
    """
    Шифрование приватного ключа с использованием passphrase
    
    Args:
        private_key: Приватный ключ
        passphrase: Парольная фраза
        key_type: Тип ключа ('rsa' или 'ecc')
    
    Returns:
        Зашифрованный ключ в формате PEM
    """
    encryption_algorithm = serialization.BestAvailableEncryption(passphrase)
    
    # Выбираем формат сериализации в зависимости от типа ключа
    if key_type == 'rsa':
        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        )
    else:  # ecc
        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        )


def save_encrypted_key(key_data: bytes, output_path: Path):
    """
    Сохранение зашифрованного ключа с правильными правами доступа
    
    Args:
        key_data: Данные ключа в формате PEM
        output_path: Путь для сохранения
    """
    # Создаем директорию, если её нет
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    # Сохраняем ключ
    output_path.write_bytes(key_data)
    
    # Устанавливаем права доступа 0o600 (только владелец может читать/писать)
    try:
        os.chmod(output_path, 0o600)
    except OSError:
        # На Windows это может не работать, просто предупреждаем
        import warnings
        warnings.warn(f"Cannot set permissions on {output_path} (non-Unix system)")


def load_passphrase_from_file(passphrase_file: Path) -> bytes:
    """
    Загрузка passphrase из файла
    
    Args:
        passphrase_file: Путь к файлу с passphrase
    
    Returns:
        Passphrase в виде байтов (обрезка символов новой строки)
    """
    if not passphrase_file.exists():
        raise FileNotFoundError(f"Passphrase file not found: {passphrase_file}")
    
    if not os.access(passphrase_file, os.R_OK):
        raise PermissionError(f"Cannot read passphrase file: {passphrase_file}")
    
    # Читаем и обрезаем символы новой строки
    passphrase = passphrase_file.read_bytes().strip()
    
    if not passphrase:
        raise ValueError("Passphrase file is empty")
    
    return passphrase