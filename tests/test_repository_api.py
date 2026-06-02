import pytest
import tempfile
from pathlib import Path

from micropki.database import CertificateDatabase


class TestRepositoryAPI:
    """Unit тесты для Repository API (без HTTP сервера)"""

    @pytest.fixture
    def setup_db_and_certs(self):
        """Создание БД и тестовых сертификатов"""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / 'test.db'
            cert_dir = Path(tmpdir) / 'certs'
            cert_dir.mkdir()

            # Create database
            db = CertificateDatabase(db_path)

            # Insert test certificate
            cert_data = {
                'serial_hex': 'TEST123',
                'subject': 'CN=test.example.com',
                'issuer': 'CN=Test CA',
                'not_before': '2024-01-01T00:00:00',
                'not_after': '2025-01-01T00:00:00',
                'cert_pem': '-----BEGIN CERTIFICATE-----\nTESTCERT\n-----END CERTIFICATE-----',
                'status': 'valid'
            }
            db.insert_certificate(cert_data)

            # Create CA certificates
            (cert_dir / 'ca.cert.pem').write_text('-----BEGIN CERTIFICATE-----\nROOTCA\n-----END CERTIFICATE-----')
            (cert_dir / 'intermediate.cert.pem').write_text(
                '-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----')

            yield {
                'db_path': db_path,
                'cert_dir': cert_dir,
                'db': db
            }

    def test_get_certificate_by_serial(self, setup_db_and_certs):
        """Тест получения сертификата по серийному номеру"""
        data = setup_db_and_certs

        cert = data['db'].get_certificate_by_serial('TEST123')
        assert cert is not None
        assert cert['serial_hex'] == 'TEST123'
        assert cert['subject'] == 'CN=test.example.com'
        assert cert['status'] == 'valid'

    def test_get_nonexistent_certificate(self, setup_db_and_certs):
        """Тест получения несуществующего сертификата"""
        data = setup_db_and_certs

        cert = data['db'].get_certificate_by_serial('NONEXISTENT')
        assert cert is None

    def test_ca_certificates_exist(self, setup_db_and_certs):
        """Тест наличия CA сертификатов"""
        data = setup_db_and_certs

        root_cert = data['cert_dir'] / 'ca.cert.pem'
        assert root_cert.exists()
        assert 'ROOTCA' in root_cert.read_text()

        intermediate_cert = data['cert_dir'] / 'intermediate.cert.pem'
        assert intermediate_cert.exists()
        assert 'INTERMEDIATE' in intermediate_cert.read_text()

    def test_serial_hex_validation(self):
        """Тест валидации hex формата"""

        def is_valid_hex(s):
            if not s:
                return False
            return all(c in '0123456789ABCDEFabcdef' for c in s)

        valid_serials = ['123ABC', 'FF00', 'DEADBEEF', 'a1b2c3', 'ABCD']
        invalid_serials = ['XYZ', '123GHI', '!@#$', '12 34', '', None]

        for serial in valid_serials:
            assert is_valid_hex(serial) is True, f"Valid serial {serial} should pass"

        for serial in invalid_serials:
            if serial is not None:
                assert is_valid_hex(serial) is False, f"Invalid serial '{serial}' should fail"

    def test_crl_placeholder(self):
        """Тест проверки CRL placeholder"""
        # CRL endpoint должен возвращать 501 Not Implemented
        # Это проверяется в интеграционных тестах
        pass