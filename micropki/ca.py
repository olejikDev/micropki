import sys
from pathlib import Path
from datetime import datetime, timezone
from typing import Tuple, Optional

from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography import x509

from .crypto_utils import (
    generate_rsa_key,
    generate_ecc_key,
    encrypt_private_key,
    save_encrypted_key,
    load_passphrase_from_file
)
from .certificates import (
    create_self_signed_certificate,
    save_certificate
)
from .logger import setup_logger


class RootCA:
    """Класс для управления Root Certificate Authority"""

    def __init__(self, logger=None):
        self.logger = logger
        self.private_key = None
        self.certificate = None
        self.key_type = None

    def init_ca(
        self,
        subject: str,
        key_type: str,
        key_size: int,
        passphrase_file: Path,
        out_dir: Path,
        validity_days: int
    ) -> Tuple[Path, Path]:
        """
        Инициализация Root CA

        Args:
            subject: Distinguished Name
            key_type: Тип ключа ('rsa' или 'ecc')
            key_size: Размер ключа
            passphrase_file: Путь к файлу с passphrase
            out_dir: Выходная директория
            validity_days: Срок действия в днях

        Returns:
            Кортеж (путь к приватному ключу, путь к сертификату)
        """
        self.key_type = key_type
        out_dir = Path(out_dir)

        # Создаем структуру директорий
        private_dir = out_dir / 'private'
        certs_dir = out_dir / 'certs'
        private_dir.mkdir(parents=True, exist_ok=True)
        certs_dir.mkdir(parents=True, exist_ok=True)

        # Загружаем passphrase
        if self.logger:
            self.logger.info(f"Loading passphrase from {passphrase_file}")
        passphrase = load_passphrase_from_file(passphrase_file)

        # Генерируем ключевую пару
        if self.logger:
            self.logger.info(f"Generating {key_type.upper()} key pair (size: {key_size} bits)")

        if key_type == 'rsa':
            self.private_key = generate_rsa_key(key_size)
        else:  # ecc
            self.private_key = generate_ecc_key(key_size)

        if self.logger:
            self.logger.info(f"{key_type.upper()} key pair generated successfully")

        # Шифруем и сохраняем приватный ключ
        if self.logger:
            self.logger.info(f"Encrypting private key with passphrase")

        encrypted_key = encrypt_private_key(self.private_key, passphrase, key_type)
        key_path = private_dir / 'ca.key.pem'
        save_encrypted_key(encrypted_key, key_path)

        if self.logger:
            self.logger.info(f"Encrypted private key saved to {key_path}")

        # Создаем самоподписанный сертификат
        if self.logger:
            self.logger.info(f"Creating self-signed certificate (valid for {validity_days} days)")

        self.certificate = create_self_signed_certificate(
            subject, self.private_key, validity_days, key_type
        )

        # Сохраняем сертификат
        cert_path = certs_dir / 'ca.cert.pem'
        save_certificate(self.certificate, cert_path)

        if self.logger:
            self.logger.info(f"Certificate saved to {cert_path}")

        # Создаем policy.txt
        self._create_policy_file(out_dir, subject, validity_days)

        return key_path, cert_path

    def _create_policy_file(self, out_dir: Path, subject: str, validity_days: int):
        """
        Создание файла policy.txt с информацией о сертификате
        """
        policy_path = out_dir / 'policy.txt'

        # Получаем информацию из сертификата
        serial_hex = format(self.certificate.serial_number, 'x').upper()
        not_before = self.certificate.not_valid_before_utc
        not_after = self.certificate.not_valid_after_utc

        # Определяем алгоритм ключа
        if self.key_type == 'rsa':
            key_algorithm = f"RSA-{self.private_key.key_size}"
        else:
            key_algorithm = "ECC-P384"

        # Содержимое policy.txt
        policy_content = f"""Certificate Policy Document for MicroPKI Root CA
{'=' * 60}

CA Name (Subject): {subject}
Certificate Serial Number (hex): {serial_hex}

Validity Period:
  Not Before: {not_before.isoformat()}
  Not After:  {not_after.isoformat()}
  (Total: {validity_days} days)

Key Algorithm: {key_algorithm}

Certificate Purpose:
  This Root CA certificate is intended for demonstration and educational purposes
  as part of the MicroPKI project. It establishes a trust anchor for issuing
  intermediate and end-entity certificates.

Policy Version: 1.0
Creation Date: {datetime.now(timezone.utc).isoformat()}

Security Notes:
  - The private key is encrypted and stored with restricted permissions
  - This CA should be used only in controlled environments
  - All CA operations are logged for audit purposes
{'=' * 60}
"""

        policy_path.write_text(policy_content, encoding='utf-8')

        if self.logger:
            self.logger.info(f"Policy document saved to {policy_path}")