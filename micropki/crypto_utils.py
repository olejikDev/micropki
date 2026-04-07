"""
Cryptographic utilities for MicroPKI
Sprint 1 & 2: Key loading, certificate handling, DN parsing, serial numbers
"""

import os
import re
from pathlib import Path
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import NameOID
import logging

logger = logging.getLogger(__name__)


def generate_serial_number():
    """
    Generate a random serial number for X.509 certificates.
    Uses CSPRNG with at least 20 bits of entropy (20 bytes = 160 bits).

    Returns:
        int: Positive random integer suitable for certificate serial number
    """
    # 20 bytes = 160 bits, well above the required 20 bits minimum
    serial = int.from_bytes(os.urandom(20), byteorder="big")
    # Ensure positive integer (most significant bit is 0)
    # X.509 serial numbers must be positive
    return serial & 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF


def parse_dn(dn_string):
    """
    Parse Distinguished Name string to x509.Name object.
    Supports both slash notation (/CN=.../O=...) and comma notation (CN=...,O=...)

    Args:
        dn_string: DN string like "CN=My CA,O=Demo,C=US" or "/CN=My CA/O=Demo/C=US"

    Returns:
        x509.Name object
    """
    # Remove leading/trailing whitespace
    dn_string = dn_string.strip()

    # Handle slash notation: /CN=value/O=value
    if dn_string.startswith('/'):
        # Remove leading slash and split by '/'
        dn_string = dn_string[1:]
        parts = dn_string.split('/')
    else:
        # Comma notation: CN=value,O=value
        # Split by comma but respect escaped commas
        parts = re.split(r'(?<!\\),', dn_string)
        parts = [p.strip() for p in parts]

    # Map OID short names to their OIDs
    oid_map = {
        'CN': NameOID.COMMON_NAME,
        'C': NameOID.COUNTRY_NAME,
        'ST': NameOID.STATE_OR_PROVINCE_NAME,
        'L': NameOID.LOCALITY_NAME,
        'O': NameOID.ORGANIZATION_NAME,
        'OU': NameOID.ORGANIZATIONAL_UNIT_NAME,
        'EMAIL': NameOID.EMAIL_ADDRESS,
        'emailAddress': NameOID.EMAIL_ADDRESS,
        'DC': NameOID.DOMAIN_COMPONENT,
        'UID': NameOID.USER_ID,
    }

    name_attributes = []

    for part in parts:
        if not part:
            continue

        # Split at first '='
        if '=' not in part:
            raise ValueError(f"Invalid DN component: {part}. Expected format 'KEY=value'")

        key, value = part.split('=', 1)
        key = key.strip().upper()
        value = value.strip()

        # Unescape commas in value
        value = value.replace('\\,', ',')

        if key not in oid_map:
            raise ValueError(f"Unknown DN attribute: {key}. Supported: {list(oid_map.keys())}")

        name_attributes.append(x509.NameAttribute(oid_map[key], value))

    if not name_attributes:
        raise ValueError("DN string must contain at least one attribute")

    return x509.Name(name_attributes)


def compute_ski(public_key):
    """
    Compute Subject Key Identifier (SKI) from a public key.
    Method: SHA-1 hash of the DER-encoded subjectPublicKey (RFC 5280 method)

    Args:
        public_key: RSA or EC public key

    Returns:
        bytes: SKI value (20 bytes for SHA-1)
    """
    # Get DER encoded public key
    public_key_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Compute SHA-1 hash (as specified in RFC 5280)
    digest = hashes.Hash(hashes.SHA1())
    digest.update(public_key_der)
    ski = digest.finalize()

    return ski


def load_private_key(key_path, passphrase_file=None):
    """
    Load an encrypted or unencrypted private key from a PEM file.

    Args:
        key_path: Path to private key file
        passphrase_file: Optional path to file containing passphrase

    Returns:
        Private key object (RSA or EC)
    """
    with open(key_path, "rb") as f:
        key_data = f.read()

    passphrase = None
    if passphrase_file:
        with open(passphrase_file, "rb") as pf:
            passphrase = pf.read().strip()

    try:
        # Try loading as encrypted or unencrypted
        private_key = serialization.load_pem_private_key(
            key_data,
            password=passphrase,
        )
        return private_key
    except Exception as e:
        raise ValueError(f"Failed to load private key from {key_path}: {e}")


def load_certificate(cert_path):
    """
    Load an X.509 certificate from a PEM file.

    Args:
        cert_path: Path to certificate file

    Returns:
        x509.Certificate object
    """
    with open(cert_path, "rb") as f:
        cert_data = f.read()

    try:
        cert = x509.load_pem_x509_certificate(cert_data)
        return cert
    except Exception as e:
        raise ValueError(f"Failed to load certificate from {cert_path}: {e}")


def write_pem_to_file(file_path, pem_data):
    """
    Write PEM data to a file, creating directories if needed.

    Args:
        file_path: Path to output file
        pem_data: PEM-encoded bytes
    """
    file_path = Path(file_path)
    file_path.parent.mkdir(parents=True, exist_ok=True)

    with open(file_path, "wb") as f:
        f.write(pem_data)

    logger.debug(f"Written PEM file: {file_path}")


def ensure_directory(directory_path, mode=0o755):
    """
    Ensure a directory exists, creating it with specified permissions if needed.

    Args:
        directory_path: Path to directory
        mode: Permission mode (Unix only, ignored on Windows)
    """
    directory_path = Path(directory_path)
    if not directory_path.exists():
        directory_path.mkdir(parents=True, exist_ok=True)
        # Set permissions on Unix-like systems
        if os.name == 'posix':
            os.chmod(directory_path, mode)
        else:
            logger.warning(f"Permission setting not supported on Windows for {directory_path}")


def validate_key_type_size(key_type, key_size):
    """
    Validate that key type and size combination is supported.

    Args:
        key_type: 'rsa' or 'ecc'
        key_size: Size in bits

    Returns:
        bool: True if valid

    Raises:
        ValueError: If combination is invalid
    """
    if key_type == "rsa":
        if key_size != 4096:
            raise ValueError(f"RSA key size must be 4096 bits, got {key_size}")
    elif key_type == "ecc":
        if key_size != 384:
            raise ValueError(f"ECC key size must be 384 bits (P-384), got {key_size}")
    else:
        raise ValueError(f"Invalid key type: {key_type}. Must be 'rsa' or 'ecc'")

    return True


def get_public_key_info(public_key):
    """
    Get human-readable information about a public key.

    Args:
        public_key: RSA or EC public key

    Returns:
        str: Description like "RSA-4096" or "EC-P384"
    """
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA-{public_key.key_size}"
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        curve_name = public_key.curve.name
        if curve_name == "secp384r1":
            return "ECC-P384"
        elif curve_name == "secp256r1":
            return "ECC-P256"
        else:
            return f"ECC-{curve_name}"
    else:
        return "Unknown"


def format_timestamp(dt):
    """
    Format datetime for logging and policy file.

    Args:
        dt: datetime object

    Returns:
        str: ISO 8601 formatted string
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def dn_to_string(dn):
    """
    Convert x509.Name to readable string.

    Args:
        dn: x509.Name object

    Returns:
        str: DN in RFC 4514 format
    """
    return dn.rfc4514_string()