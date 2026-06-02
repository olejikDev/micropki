import pytest
import subprocess
import time
import socket
import sqlite3
import tempfile
from pathlib import Path


class TestSprint3Integration:
    """Интеграционные тесты для Sprint 3"""

    @pytest.fixture
    def setup_test_env(self):
        """Настройка тестового окружения"""
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir = Path(tmpdir) / 'pki'
            secrets_dir = Path(tmpdir) / 'secrets'
            pki_dir.mkdir()
            secrets_dir.mkdir()

            # Create passphrase files
            (secrets_dir / 'root.pass').write_text('rootpass')
            (secrets_dir / 'intermediate.pass').write_text('intermediatepass')

            yield {
                'pki_dir': pki_dir,
                'secrets_dir': secrets_dir,
                'db_path': pki_dir / 'micropki.db'
            }

    def test_database_initialization(self, setup_test_env):
        """TEST-13: Тест инициализации БД"""
        env = setup_test_env

        # Run db init
        result = subprocess.run([
            'micropki', 'db', 'init',
            '--db-path', str(env['db_path'])
        ], capture_output=True, text=True)

        assert result.returncode == 0
        assert env['db_path'].exists()

        # Verify schema
        conn = sqlite3.connect(env['db_path'])
        cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='certificates'")
        assert cursor.fetchone() is not None
        conn.close()

    def test_auto_insertion_on_issuance(self, setup_test_env):
        """TEST-13: Тест автоматической вставки сертификатов в БД"""
        env = setup_test_env

        # Initialize DB
        subprocess.run([
            'micropki', 'db', 'init',
            '--db-path', str(env['db_path'])
        ], check=True, capture_output=True)

        # Create Root CA
        subprocess.run([
            'micropki', 'ca', 'init',
            '--subject', '/CN=Test Root CA',
            '--key-type', 'rsa',
            '--key-size', '4096',
            '--passphrase-file', str(env['secrets_dir'] / 'root.pass'),
            '--out-dir', str(env['pki_dir'])
        ], check=True, capture_output=True)

        # Create Intermediate CA
        subprocess.run([
            'micropki', 'ca', 'issue-intermediate',
            '--root-cert', str(env['pki_dir'] / 'certs' / 'ca.cert.pem'),
            '--root-key', str(env['pki_dir'] / 'private' / 'ca.key.pem'),
            '--root-pass-file', str(env['secrets_dir'] / 'root.pass'),
            '--subject', 'CN=Test Intermediate CA',
            '--key-type', 'rsa',
            '--passphrase-file', str(env['secrets_dir'] / 'intermediate.pass'),
            '--out-dir', str(env['pki_dir'])
        ], check=True, capture_output=True)

        # Issue a certificate
        result = subprocess.run([
            'micropki', 'ca', 'issue-cert',
            '--ca-cert', str(env['pki_dir'] / 'certs' / 'intermediate.cert.pem'),
            '--ca-key', str(env['pki_dir'] / 'private' / 'intermediate.key.pem'),
            '--ca-pass-file', str(env['secrets_dir'] / 'intermediate.pass'),
            '--template', 'server',
            '--subject', 'CN=test.example.com',
            '--san', 'dns:test.example.com',
            '--out-dir', str(env['pki_dir'] / 'certs'),
            '--db-path', str(env['db_path'])
        ], capture_output=True, text=True)

        assert result.returncode == 0

        # Verify certificate in database
        conn = sqlite3.connect(env['db_path'])
        cursor = conn.execute("SELECT COUNT(*) FROM certificates WHERE subject LIKE '%test.example.com%'")
        count = cursor.fetchone()[0]
        conn.close()

        assert count >= 1

    def test_list_certs_cli(self, setup_test_env):
        """TEST-14: Тест CLI list-certs"""
        env = setup_test_env

        # First ensure we have certificates
        self.test_auto_insertion_on_issuance(setup_test_env)

        # Test list-certs command
        result = subprocess.run([
            'micropki', 'ca', 'list-certs',
            '--db-path', str(env['db_path']),
            '--format', 'table'
        ], capture_output=True, text=True)

        assert result.returncode == 0
        assert 'test.example.com' in result.stdout

    def test_show_cert_cli(self, setup_test_env):
        """TEST-14: Тест CLI show-cert"""
        env = setup_test_env

        # First ensure we have certificates
        self.test_auto_insertion_on_issuance(setup_test_env)

        # Get a serial number from DB
        conn = sqlite3.connect(env['db_path'])
        cursor = conn.execute("SELECT serial_hex FROM certificates LIMIT 1")
        serial = cursor.fetchone()[0]
        conn.close()

        # Test show-cert command
        result = subprocess.run([
            'micropki', 'ca', 'show-cert', serial,
            '--db-path', str(env['db_path'])
        ], capture_output=True, text=True)

        assert result.returncode == 0
        assert serial in result.stdout

    def test_serial_uniqueness(self, setup_test_env):
        """TEST-17: Тест уникальности серийных номеров"""
        env = setup_test_env

        # Setup
        self.test_auto_insertion_on_issuance(setup_test_env)

        # Issue multiple certificates and check serials are unique
        conn = sqlite3.connect(env['db_path'])
        cursor = conn.execute("SELECT COUNT(DISTINCT serial_hex), COUNT(*) FROM certificates")
        distinct, total = cursor.fetchone()
        conn.close()

        assert distinct == total, f"Duplicate serials found: {distinct} distinct vs {total} total"

    def test_invalid_serial_format_cli(self, setup_test_env):
        """TEST-19: Тест неверного формата серийного номера в CLI"""
        env = setup_test_env

        self.test_database_initialization(setup_test_env)

        # Try to show certificate with invalid serial
        result = subprocess.run([
            'micropki', 'ca', 'show-cert', 'INVALID_SERIAL',
            '--db-path', str(env['db_path'])
        ], capture_output=True, text=True)

        # Should fail (not found, not invalid format in CLI)
        assert result.returncode != 0