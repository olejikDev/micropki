import pytest
import tempfile
from pathlib import Path
from micropki.certificates import (
    parse_distinguished_name,
    generate_serial_number,
    create_self_signed_certificate
)
from micropki.crypto_utils import generate_rsa_key, generate_ecc_key


class TestCertificates:
    def test_parse_distinguished_name_slash_format(self):
        """Тест парсинга DN в формате с косой чертой"""
        dn = parse_distinguished_name("/CN=Test CA/O=Demo/C=US")
        assert len(dn) >= 3
        
        # Проверяем что все атрибуты на месте
        attrs = {attr.oid._name: attr.value for attr in dn}
        assert 'commonName' in attrs
        assert attrs['commonName'] == 'Test CA'
    
    def test_parse_distinguished_name_comma_format(self):
        """Тест парсинга DN в формате с запятыми"""
        dn = parse_distinguished_name("CN=Test CA,O=Demo,C=US")
        assert len(dn) >= 3
        
        attrs = {attr.oid._name: attr.value for attr in dn}
        assert 'commonName' in attrs
        assert attrs['commonName'] == 'Test CA'
    
    def test_generate_serial_number(self):
        """Тест генерации серийного номера"""
        serial1 = generate_serial_number()
        serial2 = generate_serial_number()
        
        assert isinstance(serial1, int)
        assert serial1 > 0
        assert serial1 != serial2  # Практически гарантировано уникален
    
    def test_create_self_signed_certificate_rsa(self):
        """Тест создания самоподписанного сертификата RSA"""
        key = generate_rsa_key(4096)
        cert = create_self_signed_certificate(
            subject_dn="/CN=RSA Test CA",
            private_key=key,
            validity_days=365,
            key_type='rsa'
        )
        
        # Проверяем основные поля (используем UTC версии)
        assert cert.subject == cert.issuer  # Self-signed
        assert cert.not_valid_after_utc > cert.not_valid_before_utc
        
        # Проверяем расширения
        extensions = {ext.oid._name: ext for ext in cert.extensions}
        assert 'basicConstraints' in extensions
        assert extensions['basicConstraints'].value.ca is True
        assert extensions['basicConstraints'].critical is True
        
        assert 'keyUsage' in extensions
        key_usage = extensions['keyUsage'].value
        assert key_usage.key_cert_sign is True
        assert key_usage.crl_sign is True
    
    def test_create_self_signed_certificate_ecc(self):
        """Тест создания самоподписанного сертификата ECC"""
        key = generate_ecc_key(384)
        cert = create_self_signed_certificate(
            subject_dn="CN=ECC Test CA",
            private_key=key,
            validity_days=730,
            key_type='ecc'
        )
        
        assert cert.subject == cert.issuer
        assert cert.not_valid_after_utc > cert.not_valid_before_utc
        
        # Проверяем алгоритм подписи
        assert cert.signature_algorithm_oid._name == 'ecdsa-with-SHA384'
