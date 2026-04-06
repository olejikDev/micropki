# tests/test_key_cert_match.py

"""Test that private key matches certificate."""

import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec

from micropki.crypto_utils import generate_rsa_key, generate_ecc_key, save_encrypted_key, load_encrypted_key
from micropki.certificates import create_self_signed_certificate, save_certificate, load_certificate, verify_self_signed


class TestKeyCertificateMatch:
    """Test that private key corresponds to certificate's public key."""

    def test_rsa_key_certificate_match(self):
        """Test RSA private key matches certificate public key."""
        # Generate key
        private_key = generate_rsa_key(4096)
        public_key = private_key.public_key()

        # Create certificate
        subject_dn = {'CN': 'Test RSA CA', 'O': 'MicroPKI'}
        certificate = create_self_signed_certificate(
            subject_dn=subject_dn,
            private_key=private_key,
            key_type='rsa',
            validity_days=365,
            ca_flag=True
        )

        # Get public key from certificate
        cert_public_key = certificate.public_key()

        # Compare public key numbers
        assert isinstance(private_key, rsa.RSAPrivateKey)
        assert isinstance(cert_public_key, rsa.RSAPublicKey)
        assert private_key.public_key().public_numbers() == cert_public_key.public_numbers()

        # Test signing with private key and verifying with certificate
        test_data = b"Test data for signature"
        from cryptography.hazmat.primitives import hashes

        signature = private_key.sign(test_data, hashes.SHA256())
        cert_public_key.verify(signature, test_data, hashes.SHA256())

    def test_ecc_key_certificate_match(self):
        """Test ECC private key matches certificate public key."""
        # Generate key
        private_key = generate_ecc_key(384)
        public_key = private_key.public_key()

        # Create certificate
        subject_dn = {'CN': 'Test ECC CA', 'O': 'MicroPKI'}
        certificate = create_self_signed_certificate(
            subject_dn=subject_dn,
            private_key=private_key,
            key_type='ecc',
            validity_days=365,
            ca_flag=True
        )

        # Get public key from certificate
        cert_public_key = certificate.public_key()

        # Compare public keys
        assert isinstance(private_key, ec.EllipticCurvePrivateKey)
        assert isinstance(cert_public_key, ec.EllipticCurvePublicKey)
        assert private_key.public_key().public_numbers() == cert_public_key.public_numbers()

        # Test signing with private key and verifying with certificate
        test_data = b"Test data for ECDSA signature"
        from cryptography.hazmat.primitives import hashes

        signature = private_key.sign(test_data, hashes.SHA384())
        cert_public_key.verify(signature, test_data, hashes.SHA384())

    def test_encrypted_key_certificate_match(self):
        """Test that encrypted key can be loaded and matches certificate."""
        # Generate key
        private_key = generate_rsa_key(4096)
        passphrase = b"test-passphrase-456"

        # Create certificate
        subject_dn = {'CN': 'Test Encrypted CA', 'O': 'MicroPKI'}
        certificate = create_self_signed_certificate(
            subject_dn=subject_dn,
            private_key=private_key,
            key_type='rsa',
            validity_days=365,
            ca_flag=True
        )

        # Save encrypted key
        with tempfile.NamedTemporaryFile(delete=False, suffix='.pem') as tmp:
            key_path = Path(tmp.name)

        try:
            save_encrypted_key(private_key, key_path, passphrase, 'rsa')

            # Load encrypted key
            loaded_key = load_encrypted_key(key_path, passphrase)

            # Compare with certificate
            cert_public_key = certificate.public_key()
            assert loaded_key.public_key().public_numbers() == cert_public_key.public_numbers()

        finally:
            key_path.unlink(missing_ok=True)

    def test_self_signed_verification(self):
        """Test that self-signed certificate verifies correctly."""
        # Generate key and certificate
        private_key = generate_rsa_key(4096)
        subject_dn = {'CN': 'Test Verification CA', 'O': 'MicroPKI'}
        certificate = create_self_signed_certificate(
            subject_dn=subject_dn,
            private_key=private_key,
            key_type='rsa',
            validity_days=365,
            ca_flag=True
        )

        # Verify
        is_valid, message = verify_self_signed(certificate)
        assert is_valid, f"Verification failed: {message}"
        assert "valid and self-signed" in message