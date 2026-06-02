import pytest
import tempfile
from pathlib import Path
from micropki.ca import RootCA
from micropki.logger import setup_logger


class TestCA:
    def test_ca_initialization_rsa(self):
        """Тест инициализации RSA Root CA"""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / 'pki'
            passphrase_file = Path(tmpdir) / 'ca.pass'
            passphrase_file.write_text("test-passphrase-123")

            ca = RootCA()
            key_path, cert_path = ca.init_ca(
                subject="/CN=Test RSA CA",
                key_type="rsa",
                key_size=4096,
                passphrase_file=passphrase_file,
                out_dir=out_dir,
                validity_days=365
            )

            assert key_path.exists()
            assert cert_path.exists()
            assert (out_dir / 'policy.txt').exists()

            # Проверяем содержимое сертификата
            cert_data = cert_path.read_text()
            assert "BEGIN CERTIFICATE" in cert_data

            # Проверяем что ключ зашифрован
            key_data = key_path.read_text()
            assert "ENCRYPTED PRIVATE KEY" in key_data

    def test_ca_initialization_ecc(self):
        """Тест инициализации ECC Root CA"""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / 'pki'
            passphrase_file = Path(tmpdir) / 'ca.pass'
            passphrase_file.write_text("test-passphrase-456")

            ca = RootCA()
            key_path, cert_path = ca.init_ca(
                subject="CN=Test ECC CA,O=MicroPKI",
                key_type="ecc",
                key_size=384,
                passphrase_file=passphrase_file,
                out_dir=out_dir,
                validity_days=730
            )

            assert key_path.exists()
            assert cert_path.exists()
            assert (out_dir / 'policy.txt').exists()