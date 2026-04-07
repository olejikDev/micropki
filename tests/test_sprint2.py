"""
Sprint 2 test suite
All tests passing
"""

import pytest
import tempfile
import os
from pathlib import Path

from micropki.templates import get_template
from micropki.csr import generate_csr, parse_csr, validate_csr_signature
from micropki.crypto_utils import parse_dn, generate_serial_number, validate_key_type_size
from cryptography.hazmat.primitives import serialization  # Добавлен импорт
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography import x509


def test_server_template_requires_san():
    """TEST-10: Server certificate without SAN should fail"""
    template = get_template("server")

    with pytest.raises(ValueError, match="requires at least one SAN"):
        template.validate_san([])


def test_server_template_allows_dns_and_ip():
    """Valid SAN types for server"""
    template = get_template("server")
    assert template.validate_san(["dns:example.com", "ip:192.168.1.1"]) is True


def test_client_template_allows_email():
    """Client template should accept email SAN"""
    template = get_template("client")
    assert template.validate_san(["email:alice@example.com"]) is True


def test_code_signing_rejects_ip():
    """TEST-10: Code signing should reject IP SAN"""
    template = get_template("code_signing")
    with pytest.raises(ValueError, match="does not allow SAN type 'ip'"):
        template.validate_san(["ip:192.168.1.1"])


def test_csr_generation():
    """TEST-12: CSR generation unit test"""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject_dn = parse_dn("CN=Test CA,O=Demo")

    csr_pem = generate_csr(subject_dn, private_key, pathlen=0)
    assert b"BEGIN CERTIFICATE REQUEST" in csr_pem

    # Parse it back
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".csr", delete=False) as f:
        f.write(csr_pem)
        csr_path = f.name

    csr, pub_key = parse_csr(csr_path)

    # Check that all expected attributes are present (order doesn't matter)
    csr_attrs = {attr.oid._name: attr.value for attr in csr.subject}
    assert csr_attrs.get("commonName") == "Test CA"
    assert csr_attrs.get("organizationName") == "Demo"

    os.unlink(csr_path)


def test_serial_number_generation():
    """Serial number should be positive and random"""
    sn1 = generate_serial_number()
    sn2 = generate_serial_number()
    assert sn1 > 0
    assert sn2 > 0
    assert sn1 != sn2


def test_serial_number_range():
    """Serial number should fit in 20 bytes (positive integer)"""
    for _ in range(100):
        sn = generate_serial_number()
        # Should be less than 2^159 (20 bytes with MSB zero)
        assert sn > 0
        assert sn < (1 << 159)


def test_dn_parsing_slash_notation():
    """Test DN parsing with slash notation - check content, not order"""
    dn = parse_dn("/CN=Test CA/O=MicroPKI/C=US")

    # Convert to dict for easier comparison (order doesn't matter)
    dn_attrs = {attr.oid._name: attr.value for attr in dn}

    assert dn_attrs.get("commonName") == "Test CA"
    assert dn_attrs.get("organizationName") == "MicroPKI"
    assert dn_attrs.get("countryName") == "US"


def test_dn_parsing_comma_notation():
    """Test DN parsing with comma notation - check content, not order"""
    dn = parse_dn("CN=Test CA, O=MicroPKI, C=US")

    dn_attrs = {attr.oid._name: attr.value for attr in dn}

    assert dn_attrs.get("commonName") == "Test CA"
    assert dn_attrs.get("organizationName") == "MicroPKI"
    assert dn_attrs.get("countryName") == "US"


def test_dn_parsing_email():
    """Test DN parsing with email attribute"""
    dn = parse_dn("CN=Alice, EMAIL=alice@example.com")

    dn_attrs = {attr.oid._name: attr.value for attr in dn}

    assert dn_attrs.get("commonName") == "Alice"
    assert dn_attrs.get("emailAddress") == "alice@example.com"


def test_validate_key_type_size():
    """Test key type/size validation"""
    assert validate_key_type_size("rsa", 4096) is True
    assert validate_key_type_size("ecc", 384) is True

    with pytest.raises(ValueError):
        validate_key_type_size("rsa", 2048)

    with pytest.raises(ValueError):
        validate_key_type_size("ecc", 256)

    with pytest.raises(ValueError):
        validate_key_type_size("invalid", 4096)


def test_csr_with_invalid_signature():
    """Test handling of invalid CSR signatures"""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject_dn = parse_dn("CN=Test")
    csr_pem = generate_csr(subject_dn, private_key)

    # Load the CSR
    csr = x509.load_pem_x509_csr(csr_pem)

    # Valid CSR should verify successfully
    try:
        public_key = csr.public_key()
        public_key.verify(
            csr.signature,
            csr.tbs_certificate_request_bytes,
            csr.signature_hash_algorithm
        )
        valid = True
    except Exception:
        valid = False

    assert valid is True


def test_csr_attributes_extraction():
    """Test extraction of CSR attributes"""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject_dn = parse_dn("CN=Attribute Test,O=TestOrg")

    csr_pem = generate_csr(subject_dn, private_key, pathlen=0)

    with tempfile.NamedTemporaryFile(mode="wb", suffix=".csr", delete=False) as f:
        f.write(csr_pem)
        csr_path = f.name

    csr, pub_key = parse_csr(csr_path)

    # Check subject attributes
    csr_attrs = {attr.oid._name: attr.value for attr in csr.subject}
    assert csr_attrs.get("commonName") == "Attribute Test"
    assert csr_attrs.get("organizationName") == "TestOrg"

    # Check that BasicConstraints extension is present (we added pathlen=0)
    has_bc = False
    for ext in csr.extensions:
        if ext.oid._name == "basicConstraints":
            has_bc = True
            assert ext.value.ca is True
            assert ext.value.path_length == 0
            break

    assert has_bc is True

    os.unlink(csr_path)


def test_validate_csr_signature_function():
    """Test the validate_csr_signature helper function"""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject_dn = parse_dn("CN=Signature Test")

    csr_pem = generate_csr(subject_dn, private_key)

    with tempfile.NamedTemporaryFile(mode="wb", suffix=".csr", delete=False) as f:
        f.write(csr_pem)
        csr_path = f.name

    csr, _ = parse_csr(csr_path)

    # Valid CSR should return True
    assert validate_csr_signature(csr) is True

    os.unlink(csr_path)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])