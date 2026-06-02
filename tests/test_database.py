import pytest
import tempfile
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

from micropki.database import CertificateDatabase


class TestDatabase:

    @pytest.fixture
    def db(self):
        """Создание временной БД для тестов"""
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
            db_path = Path(f.name)

        db = CertificateDatabase(db_path)
        yield db

        # Cleanup
        db_path.unlink()

    def test_db_initialization(self, db):
        """Тест инициализации БД"""
        with db._get_connection() as conn:
            cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='certificates'")
            assert cursor.fetchone() is not None

    def test_insert_certificate(self, db):
        """Тест вставки сертификата"""
        cert_data = {
            'serial_hex': '123ABC',
            'subject': 'CN=test.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': '-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----',
            'status': 'valid'
        }

        row_id = db.insert_certificate(cert_data)
        assert row_id > 0

        # Verify insertion
        cert = db.get_certificate_by_serial('123ABC')
        assert cert is not None
        assert cert['subject'] == 'CN=test.example.com'
        assert cert['status'] == 'valid'

    def test_get_certificate_by_serial(self, db):
        """Тест получения сертификата по серийному номеру"""
        cert_data = {
            'serial_hex': '456DEF',
            'subject': 'CN=test2.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': '-----BEGIN CERTIFICATE-----\ntest2\n-----END CERTIFICATE-----',
            'status': 'valid'
        }

        db.insert_certificate(cert_data)

        cert = db.get_certificate_by_serial('456DEF')
        assert cert is not None
        assert cert['serial_hex'] == '456DEF'

        # Non-existent serial
        cert = db.get_certificate_by_serial('NONEXISTENT')
        assert cert is None

    def test_list_certificates(self, db):
        """Тест списка сертификатов"""
        # Insert multiple certificates
        for i in range(5):
            cert_data = {
                'serial_hex': f'SERIAL{i:03X}',
                'subject': f'CN=test{i}.example.com',
                'issuer': 'CN=Test CA',
                'not_before': '2024-01-01T00:00:00',
                'not_after': '2025-01-01T00:00:00',
                'cert_pem': f'-----BEGIN CERTIFICATE-----\ntest{i}\n-----END CERTIFICATE-----',
                'status': 'valid'
            }
            db.insert_certificate(cert_data)

        certs = db.list_certificates(limit=10)
        assert len(certs) == 5

    def test_list_certificates_with_status_filter(self, db):
        """Тест фильтрации по статусу"""
        # Insert valid certificate
        db.insert_certificate({
            'serial_hex': 'VALID01',
            'subject': 'CN=valid.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': '-----BEGIN CERTIFICATE-----\nvalid\n-----END CERTIFICATE-----',
            'status': 'valid'
        })

        # Insert revoked certificate
        db.insert_certificate({
            'serial_hex': 'REVOKED01',
            'subject': 'CN=revoked.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': '-----BEGIN CERTIFICATE-----\nrevoked\n-----END CERTIFICATE-----',
            'status': 'revoked'
        })

        valid_certs = db.list_certificates(status='valid')
        assert len(valid_certs) == 1
        assert valid_certs[0]['serial_hex'] == 'VALID01'

        revoked_certs = db.list_certificates(status='revoked')
        assert len(revoked_certs) == 1
        assert revoked_certs[0]['serial_hex'] == 'REVOKED01'

    def test_update_status(self, db):
        """Тест обновления статуса"""
        db.insert_certificate({
            'serial_hex': 'UPDATETEST',
            'subject': 'CN=update.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': '-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----',
            'status': 'valid'
        })

        result = db.update_status('UPDATETEST', 'revoked', 'Key compromised')
        assert result is True

        cert = db.get_certificate_by_serial('UPDATETEST')
        assert cert['status'] == 'revoked'
        assert cert['revocation_reason'] == 'Key compromised'

    def test_get_revoked_certificates(self, db):
        """Тест получения отозванных сертификатов"""
        # Insert valid
        db.insert_certificate({
            'serial_hex': 'VALID02',
            'subject': 'CN=valid2.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': '-----BEGIN CERTIFICATE-----\nvalid2\n-----END CERTIFICATE-----',
            'status': 'valid'
        })

        # Insert revoked
        db.insert_certificate({
            'serial_hex': 'REVOKED02',
            'subject': 'CN=revoked2.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': '-----BEGIN CERTIFICATE-----\nrevoked2\n-----END CERTIFICATE-----',
            'status': 'revoked'
        })

        revoked = db.get_revoked_certificates()
        assert len(revoked) == 1
        assert revoked[0]['serial_hex'] == 'REVOKED02'

    def test_get_statistics(self, db):
        """Тест статистики"""
        db.insert_certificate({
            'serial_hex': 'STAT1',
            'subject': 'CN=stat1.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': 'pem1',
            'status': 'valid'
        })

        db.insert_certificate({
            'serial_hex': 'STAT2',
            'subject': 'CN=stat2.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': 'pem2',
            'status': 'revoked'
        })

        stats = db.get_statistics()
        assert stats['total'] == 2
        assert stats['valid'] == 1
        assert stats['revoked'] == 1