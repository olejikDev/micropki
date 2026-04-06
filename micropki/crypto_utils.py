"""Cryptographic utilities for key generation, loading, and serialization."""

import os
import stat
from pathlib import Path
from typing import Tuple, Optional, Union

from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
    Encoding,
    PrivateFormat,
    PublicFormat,
    BestAvailableEncryption,
    NoEncryption
)
from cryptography.hazmat.backends import default_backend


def generate_rsa_key(key_size: int = 4096) -> rsa.RSAPrivateKey:
    """
    Generate an RSA private key.

    Args:
        key_size: Key size in bits (must be 4096)

    Returns:
        RSA private key object
    """
    if key_size != 4096:
        raise ValueError(f"RSA key size must be 4096 bits, got {key_size}")

    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )


def generate_ecc_key(curve_size: int = 384) -> ec.EllipticCurvePrivateKey:
    """
    Generate an ECC private key on NIST P-384 curve.

    Args:
        curve_size: Curve size (must be 384 for P-384)

    Returns:
        ECC private key object
    """
    if curve_size != 384:
        raise ValueError(f"ECC curve must be P-384 (384 bits), got {curve_size}")

    return ec.generate_private_key(
        curve=ec.SECP384R1(),
        backend=default_backend()
    )


def encrypt_private_key(
        private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
        passphrase: bytes,
        key_type: str
) -> bytes:
    """
    Encrypt a private key with a passphrase (PKCS#8 format).

    Args:
        private_key: Private key object
        passphrase: Passphrase bytes for encryption
        key_type: 'rsa' or 'ecc'

    Returns:
        PEM-encoded encrypted private key
    """
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=BestAvailableEncryption(passphrase)
    )


def save_encrypted_key(
        private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
        output_path: Path,
        passphrase: bytes,
        key_type: str
):
    """
    Save encrypted private key to file with secure permissions.

    Args:
        private_key: Private key object
        output_path: Path to save the key
        passphrase: Passphrase for encryption
        key_type: 'rsa' or 'ecc'
    """
    # Ensure parent directory exists
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Encrypt and write key
    encrypted_key = encrypt_private_key(private_key, passphrase, key_type)
    output_path.write_bytes(encrypted_key)

    # Set secure permissions (Unix only)
    try:
        output_path.chmod(stat.S_IREAD | stat.S_IWRITE)  # 0o600
    except OSError:
        # Windows doesn't support chmod the same way
        pass


def load_encrypted_key(
        key_path: Path,
        passphrase: bytes
) -> Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]:
    """
    Load and decrypt an encrypted private key.

    Args:
        key_path: Path to encrypted key file
        passphrase: Passphrase for decryption

    Returns:
        Decrypted private key object
    """
    key_data = key_path.read_bytes()
    return load_pem_private_key(
        key_data,
        password=passphrase,
        backend=default_backend()
    )


def parse_dn(dn_string: str) -> dict:
    """
    Parse Distinguished Name string to dictionary.

    Supports both slash notation (/CN=.../O=...) and comma notation (CN=...,O=...)

    Args:
        dn_string: DN string in either format

    Returns:
        Dictionary of DN components
    """
    dn_parts = {}

    # Remove leading/trailing whitespace
    dn_string = dn_string.strip()

    # Handle slash notation (e.g., /CN=My CA/O=Demo)
    if dn_string.startswith('/'):
        # Remove leading slash and split by remaining slashes
        parts = dn_string[1:].split('/')
        for part in parts:
            if '=' in part:
                key, value = part.split('=', 1)
                dn_parts[key] = value

    # Handle comma notation (e.g., CN=My CA,O=Demo)
    elif ',' in dn_string:
        parts = dn_string.split(',')
        for part in parts:
            if '=' in part:
                key, value = part.split('=', 1)
                dn_parts[key.strip()] = value.strip()

    else:
        # Single component without delimiters
        if '=' in dn_string:
            key, value = dn_string.split('=', 1)
            dn_parts[key] = value
        else:
            # Assume it's just a CN
            dn_parts['CN'] = dn_string

    return dn_parts


def dn_to_x509_name(dn_parts: dict):
    """
    Convert DN dictionary to x509.Name object.

    Args:
        dn_parts: Dictionary of DN components

    Returns:
        x509.Name object with ordered components
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    # Standard ordering for DN components
    name_attributes = []

    # Map of common DN keys to OIDs
    oid_map = {
        'CN': NameOID.COMMON_NAME,
        'C': NameOID.COUNTRY_NAME,
        'ST': NameOID.STATE_OR_PROVINCE_NAME,
        'L': NameOID.LOCALITY_NAME,
        'O': NameOID.ORGANIZATION_NAME,
        'OU': NameOID.ORGANIZATIONAL_UNIT_NAME,
        'EMAIL': NameOID.EMAIL_ADDRESS,
        'DC': NameOID.DOMAIN_COMPONENT,
    }

    for key, value in dn_parts.items():
        if key in oid_map:
            name_attributes.append(x509.NameAttribute(oid_map[key], value))
        else:
            # For custom OIDs, use the key as is (not ideal but works for demo)
            from cryptography.x509.oid import ObjectIdentifier
            # This is a fallback - in production, you'd want proper OIDs
            pass

    return x509.Name(name_attributes)