"""Tests for crypto utilities."""

import pytest
import tempfile
from pathlib import Path

from micropki.crypto_utils import (
    generate_rsa_key,
    generate_ecc_key,
    parse_dn,
    save_encrypted_key,
    load_encrypted_key
)


def test_generate_rsa_key():
    """Test RSA key generation."""
    key = generate_rsa_key(4096)
    assert key is not None
    assert key.key_size == 4096

    # Test invalid key size
    with pytest.raises(ValueError):
        generate_rsa_key(2048)


def test_generate_ecc_key():
    """Test ECC key generation."""
    key = generate_ecc_key(384)
    assert key is not None
    # Check curve type
    assert key.curve.name == 'secp384r1'

    # Test invalid curve size
    with pytest.raises(ValueError):
        generate_ecc_key(256)


def test_parse_dn_slash_notation():
    """Test DN parsing with slash notation."""
    dn = parse_dn("/CN=Test CA/O=MicroPKI/C=US")
    assert dn['CN'] == 'Test CA'
    assert dn['O'] == 'MicroPKI'
    assert dn['C'] == 'US'


def test_parse_dn_comma_notation():
    """Test DN parsing with comma notation."""
    dn = parse_dn("CN=Test CA,O=MicroPKI,C=US")
    assert dn['CN'] == 'Test CA'
    assert dn['O'] == 'MicroPKI'
    assert dn['C'] == 'US'


def test_parse_dn_simple():
    """Test DN parsing with simple format."""
    dn = parse_dn("CN=Test CA")
    assert dn['CN'] == 'Test CA'


def test_encrypt_decrypt_key():
    """Test key encryption and decryption."""
    # Generate a key
    private_key = generate_rsa_key(4096)
    passphrase = b'test-passphrase-123'

    # Save encrypted key
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        key_path = Path(tmp.name)

    try:
        save_encrypted_key(private_key, key_path, passphrase, 'rsa')

        # Load and decrypt
        loaded_key = load_encrypted_key(key_path, passphrase)

        # Verify keys match (compare public keys)
        assert loaded_key.public_key().public_numbers() == private_key.public_key().public_numbers()

    finally:
        key_path.unlink(missing_ok=True)