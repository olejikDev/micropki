import pytest
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization

from micropki.crypto_utils import (
    generate_rsa_key,
    generate_ecc_key,
    encrypt_private_key,
    save_encrypted_key,
    load_passphrase_from_file
)


class TestCryptoUtils:
    def test_generate_rsa_key(self):
        """Тест генерации RSA ключа"""
        key = generate_rsa_key(4096)
        assert key.key_size == 4096

        # Проверяем что ключ можно использовать для подписи
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        message = b"test message"
        signature = key.sign(
            message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        assert len(signature) > 0

    def test_generate_rsa_key_invalid_size(self):
        """Тест генерации RSA ключа с неправильным размером"""
        with pytest.raises(ValueError):
            generate_rsa_key(2048)

    def test_generate_ecc_key(self):
        """Тест генерации ECC ключа"""
        key = generate_ecc_key(384)
        from cryptography.hazmat.primitives.asymmetric import ec
        assert isinstance(key.curve, ec.SECP384R1)

    def test_generate_ecc_key_invalid_size(self):
        """Тест генерации ECC ключа с неправильным размером"""
        with pytest.raises(ValueError):
            generate_ecc_key(256)

    def test_encrypt_private_key_rsa(self):
        """Тест шифрования RSA приватного ключа"""
        key = generate_rsa_key(4096)
        passphrase = b"secure-passphrase-123"

        encrypted = encrypt_private_key(key, passphrase, 'rsa')

        # Проверяем что ключ зашифрован
        assert b"ENCRYPTED PRIVATE KEY" in encrypted
        assert b"BEGIN ENCRYPTED PRIVATE KEY" in encrypted

    def test_encrypt_private_key_ecc(self):
        """Тест шифрования ECC приватного ключа"""
        key = generate_ecc_key(384)
        passphrase = b"secure-passphrase-456"

        encrypted = encrypt_private_key(key, passphrase, 'ecc')
        assert b"ENCRYPTED PRIVATE KEY" in encrypted

    def test_save_encrypted_key(self):
        """Тест сохранения зашифрованного ключа"""
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / 'private' / 'test.key'
            test_data = b"BEGIN TEST KEY\ntest data\nEND TEST KEY"

            save_encrypted_key(test_data, key_path)
            assert key_path.exists()
            assert key_path.read_bytes() == test_data

    def test_load_passphrase_from_file(self):
        """Тест загрузки passphrase из файла"""
        with tempfile.NamedTemporaryFile(mode='wb', delete=False) as f:
            f.write(b"my_secret_passphrase\n")
            f.flush()

            passphrase = load_passphrase_from_file(Path(f.name))
            assert passphrase == b"my_secret_passphrase"

    def test_load_passphrase_from_empty_file(self):
        """Тест загрузки из пустого файла"""
        with tempfile.NamedTemporaryFile(mode='wb', delete=False) as f:
            f.write(b"")
            f.flush()

            with pytest.raises(ValueError):
                load_passphrase_from_file(Path(f.name))

    def test_load_passphrase_from_nonexistent_file(self):
        """Тест загрузки из несуществующего файла"""
        with pytest.raises(FileNotFoundError):
            load_passphrase_from_file(Path("/nonexistent/passphrase.file"))