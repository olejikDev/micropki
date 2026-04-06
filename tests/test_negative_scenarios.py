# tests/test_negative_scenarios.py

"""Negative test scenarios for MicroPKI."""

import pytest
import tempfile
import os
from pathlib import Path
from unittest.mock import patch

from micropki.cli import validate_args
from micropki.crypto_utils import parse_dn, generate_rsa_key, generate_ecc_key


class TestNegativeScenarios:
    """Test negative/edge cases."""

    def test_missing_subject(self):
        """Test that missing subject raises error."""
        with pytest.raises(ValueError, match="--subject must be provided"):
            args = type('Args', (), {
                'subject': '',
                'key_type': 'rsa',
                'key_size': 4096,
                'passphrase_file': 'dummy',
                'out_dir': './pki',
                'validity_days': 3650
            })()
            validate_args(args)

    def test_invalid_key_type(self):
        """Test that invalid key type raises error."""
        with pytest.raises(ValueError, match="--key-type must be 'rsa' or 'ecc'"):
            args = type('Args', (), {
                'subject': 'CN=Test',
                'key_type': 'invalid',
                'key_size': 4096,
                'passphrase_file': 'dummy',
                'out_dir': './pki',
                'validity_days': 3650
            })()
            validate_args(args)

    def test_rsa_wrong_key_size(self):
        """Test that RSA with wrong key size raises error."""
        with pytest.raises(ValueError, match="RSA key size must be 4096 bits"):
            args = type('Args', (), {
                'subject': 'CN=Test',
                'key_type': 'rsa',
                'key_size': 2048,
                'passphrase_file': 'dummy',
                'out_dir': './pki',
                'validity_days': 3650
            })()
            validate_args(args)

    def test_ecc_wrong_key_size(self):
        """Test that ECC with wrong key size raises error."""
        with pytest.raises(ValueError, match="ECC key size must be 384 bits"):
            args = type('Args', (), {
                'subject': 'CN=Test',
                'key_type': 'ecc',
                'key_size': 256,
                'passphrase_file': 'dummy',
                'out_dir': './pki',
                'validity_days': 3650
            })()
            validate_args(args)

    def test_nonexistent_passphrase_file(self):
        """Test that missing passphrase file raises error."""
        with pytest.raises(ValueError, match="Passphrase file not found"):
            args = type('Args', (), {
                'subject': 'CN=Test',
                'key_type': 'rsa',
                'key_size': 4096,
                'passphrase_file': '/nonexistent/passphrase.txt',
                'out_dir': './pki',
                'validity_days': 3650
            })()
            validate_args(args)

    def test_unwritable_out_dir(self):
        """Test that unwritable output directory raises error."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a read-only directory
            ro_dir = Path(tmpdir) / 'readonly'
            ro_dir.mkdir()
            ro_dir.chmod(0o444)  # Read-only

            try:
                args = type('Args', (), {
                    'subject': 'CN=Test',
                    'key_type': 'rsa',
                    'key_size': 4096,
                    'passphrase_file': 'dummy',
                    'out_dir': str(ro_dir),
                    'validity_days': 3650
                })()
                with pytest.raises(ValueError, match="not writable"):
                    validate_args(args)
            finally:
                # Restore permissions for cleanup
                ro_dir.chmod(0o755)

    def test_invalid_dn_syntax(self):
        """Test DN parsing with malformed input."""
        # Empty DN
        dn = parse_dn("")
        assert dn == {}

        # Malformed with no equals
        dn = parse_dn("Invalid DN")
        assert dn == {'CN': 'Invalid DN'}  # Falls back to CN

        # Malformed with empty value
        dn = parse_dn("CN=")
        assert dn.get('CN') == ''

    def test_negative_validity_days(self):
        """Test that negative validity days raises error."""
        with pytest.raises(ValueError, match="--validity-days must be positive"):
            args = type('Args', (), {
                'subject': 'CN=Test',
                'key_type': 'rsa',
                'key_size': 4096,
                'passphrase_file': 'dummy',
                'out_dir': './pki',
                'validity_days': -1
            })()
            validate_args(args)

    def test_zero_validity_days(self):
        """Test that zero validity days raises error."""
        with pytest.raises(ValueError, match="--validity-days must be positive"):
            args = type('Args', (), {
                'subject': 'CN=Test',
                'key_type': 'rsa',
                'key_size': 4096,
                'passphrase_file': 'dummy',
                'out_dir': './pki',
                'validity_days': 0
            })()
            validate_args(args)

    def test_rsa_generation_invalid_size(self):
        """Test RSA generation with invalid key size."""
        with pytest.raises(ValueError, match="RSA key size must be 4096 bits"):
            generate_rsa_key(2048)

    def test_ecc_generation_invalid_size(self):
        """Test ECC generation with invalid curve size."""
        with pytest.raises(ValueError, match="ECC curve must be P-384"):
            generate_ecc_key(256)