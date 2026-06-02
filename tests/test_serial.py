import pytest
import tempfile
from pathlib import Path

from micropki.serial import SerialNumberGenerator
from micropki.database import CertificateDatabase


class TestSerialNumber:

    def test_serial_generation_without_db(self):
        """Тест генерации серийных номеров без БД"""
        gen = SerialNumberGenerator()

        serial1 = gen.generate()
        serial2 = gen.generate()

        assert serial1 > 0
        assert serial2 > 0
        assert serial1 != serial2

    def test_serial_generation_with_db(self):
        """Тест генерации серийных номеров с БД"""
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
            db_path = Path(f.name)

        db = CertificateDatabase(db_path)
        gen = SerialNumberGenerator(db)

        serial1 = gen.generate()
        serial2 = gen.generate()
        serial3 = gen.generate()

        assert serial1 > 0
        assert serial2 > 0
        assert serial3 > 0
        assert serial1 != serial2
        assert serial2 != serial3
        assert serial1 != serial3

        # Cleanup
        db_path.unlink()

    def test_serial_to_hex(self):
        """Тест конвертации серийного номера в hex"""
        gen = SerialNumberGenerator()

        # Test various numbers
        test_cases = [
            (12345, '3039'),
            (0, '0'),
            (255, 'FF'),
            (65535, 'FFFF'),
            (16777215, 'FFFFFF'),
        ]

        for serial, expected_hex in test_cases:
            hex_str = gen.to_hex(serial)
            assert hex_str == expected_hex, f"Expected {expected_hex}, got {hex_str}"
            # Test round trip
            assert gen.from_hex(hex_str) == serial

    def test_serial_from_hex(self):
        """Тест конвертации hex в серийный номер"""
        gen = SerialNumberGenerator()

        hex_str = "ABCD1234"
        serial = gen.from_hex(hex_str)
        assert gen.to_hex(serial) == hex_str.upper()

    def test_serial_uniqueness_stress(self):
        """Стресс-тест уникальности серийных номеров"""
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as f:
            db_path = Path(f.name)

        db = CertificateDatabase(db_path)
        gen = SerialNumberGenerator(db)

        serials = set()
        for _ in range(50):  # 50 is enough for stress test
            serial = gen.generate()
            assert serial not in serials, f"Duplicate serial: {serial}"
            serials.add(serial)

        assert len(serials) == 50

        # Cleanup
        db_path.unlink()