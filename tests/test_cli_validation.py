import pytest
import subprocess
import tempfile
from pathlib import Path


class TestCLI:
    def test_missing_subject(self):
        """Тест: отсутствует --subject"""
        result = subprocess.run(
            ['micropki', 'ca', 'init', '--passphrase-file', '/tmp/test.pass'],
            capture_output=True,
            text=True
        )
        assert result.returncode != 0

    def test_invalid_key_size_rsa(self):
        """Тест: неправильный размер RSA ключа"""
        with tempfile.NamedTemporaryFile(mode='w') as f:
            f.write("test")
            f.flush()

            result = subprocess.run([
                'micropki', 'ca', 'init',
                '--subject', '/CN=Test',
                '--key-type', 'rsa',
                '--key-size', '2048',
                '--passphrase-file', f.name,
                '--out-dir', '/tmp/test-pki'
            ], capture_output=True, text=True)

            assert result.returncode != 0

    def test_invalid_key_size_ecc(self):
        """Тест: неправильный размер ECC ключа"""
        with tempfile.NamedTemporaryFile(mode='w') as f:
            f.write("test")
            f.flush()

            result = subprocess.run([
                'micropki', 'ca', 'init',
                '--subject', '/CN=Test',
                '--key-type', 'ecc',
                '--key-size', '256',
                '--passphrase-file', f.name,
                '--out-dir', '/tmp/test-pki'
            ], capture_output=True, text=True)

            assert result.returncode != 0

    def test_nonexistent_passphrase_file(self):
        """Тест: несуществующий файл passphrase"""
        result = subprocess.run([
            'micropki', 'ca', 'init',
            '--subject', '/CN=Test',
            '--passphrase-file', '/nonexistent/file.pass',
            '--out-dir', '/tmp/test-pki'
        ], capture_output=True, text=True)

        assert result.returncode != 0
        assert "not found" in result.stderr.lower() or "error" in result.stderr.lower()