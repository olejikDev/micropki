"""X.509 certificate handling for MicroPKI."""

import os
from datetime import datetime, timedelta, timezone
from typing import Union, Optional, Tuple

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.backends import default_backend


def generate_serial_number() -> int:
    """
    Generate a random serial number using CSPRNG.
    
    Uses 39 bits maximum to ensure compatibility with all PKI systems.
    Some systems (like older OpenSSL) have issues with serial numbers > 159 bits.
    39 bits is safe and provides sufficient uniqueness.

    Returns:
        Positive integer serial number (39 bits maximum)
    """
    # Generate 5 random bytes (40 bits) - safe and compatible
    random_bytes = os.urandom(5)
    serial = int.from_bytes(random_bytes, byteorder='big')

    # Mask to 39 bits (max 2^39 - 1) to ensure compatibility
    max_39bit = (1 << 39) - 1
    serial = serial & max_39bit

    # Ensure it's not zero (zero is invalid for X.509 serial numbers)
    if serial == 0:
        serial = 1

    return serial


def compute_ski(public_key: Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]) -> bytes:
    """
    Compute Subject Key Identifier (SKI) as per RFC 5280.

    Uses SHA-1 hash of the subjectPublicKey bit string as recommended by RFC 5280.
    This method is widely used and compatible with most PKI implementations.

    Args:
        public_key: Public key object

    Returns:
        SKI bytes (20 bytes for SHA-1)
    """
    # Get public key DER encoding
    public_key_der = public_key.public_bytes(
        encoding=Encoding.DER,
        format=PublicFormat.SubjectPublicKeyInfo
    )

    # Compute SHA-1 hash (as per RFC 5280 recommendation)
    digest = hashes.Hash(hashes.SHA1(), backend=default_backend())
    digest.update(public_key_der)
    return digest.finalize()


def create_self_signed_certificate(
    subject_dn: dict,
    private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
    key_type: str,
    validity_days: int,
    ca_flag: bool = True
) -> x509.Certificate:
    """
    Create a self-signed X.509 v3 certificate.

    This certificate can be used as a Root CA certificate with proper
    extensions for certificate signing and CRL management.

    Args:
        subject_dn: Distinguished Name components as dictionary
                    Example: {'CN': 'My CA', 'O': 'MicroPKI', 'C': 'RU'}
        private_key: Private key for signing
        key_type: 'rsa' or 'ecc' (determines signature algorithm)
        validity_days: Number of days certificate is valid
        ca_flag: Whether this is a CA certificate (True for Root CA)

    Returns:
        X.509 certificate object ready for signing

    Raises:
        ValueError: If required DN components are missing or invalid
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    # Validate subject DN
    if not subject_dn:
        raise ValueError("Subject DN cannot be empty")
    
    if 'CN' not in subject_dn:
        raise ValueError("Subject DN must contain Common Name (CN)")

    # Build subject name with proper ordering
    name_attributes = []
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

    # Order DN components in standard order: C, ST, L, O, OU, CN
    ordered_keys = ['C', 'ST', 'L', 'O', 'OU', 'CN', 'EMAIL', 'DC']
    for key in ordered_keys:
        if key in subject_dn:
            name_attributes.append(x509.NameAttribute(oid_map[key], subject_dn[key]))
    
    # Add any remaining keys not in ordered list
    for key, value in subject_dn.items():
        if key not in ordered_keys and key in oid_map:
            name_attributes.append(x509.NameAttribute(oid_map[key], value))

    subject = issuer = x509.Name(name_attributes)

    # Current time in UTC
    now = datetime.now(timezone.utc)

    # Build certificate
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(issuer)
    builder = builder.not_valid_before(now)
    builder = builder.not_valid_after(now + timedelta(days=validity_days))
    builder = builder.serial_number(generate_serial_number())
    builder = builder.public_key(private_key.public_key())

    # Add Basic Constraints (critical for CA certificates)
    # CA=TRUE means this certificate can sign other certificates
    builder = builder.add_extension(
        x509.BasicConstraints(ca=ca_flag, path_length=None),
        critical=True
    )

    # Add Key Usage (critical)
    # For a CA certificate, we need:
    # - keyCertSign: ability to sign certificates
    # - cRLSign: ability to sign CRLs
    # - digitalSignature: optional but recommended
    key_usage = x509.KeyUsage(
        digital_signature=ca_flag,      # True for CA
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca_flag,          # True for CA - can sign certs
        crl_sign=ca_flag,               # True for CA - can sign CRLs
        encipher_only=False,
        decipher_only=False
    )
    builder = builder.add_extension(key_usage, critical=True)

    # Compute and add Subject Key Identifier (SKI)
    # SKI uniquely identifies the subject's public key
    ski = compute_ski(private_key.public_key())
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier(digest=ski),
        critical=False
    )

    # For self-signed certificates, Authority Key Identifier = Subject Key Identifier
    # This links the certificate to its issuer (itself)
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier(
            key_identifier=ski,
            authority_cert_issuer=None,
            authority_cert_serial_number=None
        ),
        critical=False
    )

    # Add Certificate Policies extension (optional but recommended)
    # This indicates the policy under which the certificate is issued
    policy_identifier = x509.ObjectIdentifier("2.5.29.32.0")  # anyPolicy
    builder = builder.add_extension(
        x509.CertificatePolicies([
            x509.PolicyInformation(policy_identifier, None)
        ]),
        critical=False
    )

    # Choose signature hash algorithm based on key type
    # RSA uses SHA-256 (secure and widely supported)
    # ECC P-384 uses SHA-384 (matches curve strength)
    if key_type == 'rsa':
        hash_alg = hashes.SHA256()
    else:  # ecc with P-384
        hash_alg = hashes.SHA384()

    # Sign the certificate with the private key
    certificate = builder.sign(
        private_key=private_key,
        algorithm=hash_alg,
        backend=default_backend()
    )

    return certificate


def save_certificate(certificate: x509.Certificate, output_path):
    """
    Save certificate to file in PEM format.

    PEM format is the standard text-based format for X.509 certificates.
    The file will have the header "-----BEGIN CERTIFICATE-----".

    Args:
        certificate: X.509 certificate object
        output_path: Path to save the certificate (can be string or Path object)

    Raises:
        OSError: If directory cannot be created or file cannot be written
    """
    # Ensure parent directory exists
    output_path = Path(output_path) if not hasattr(output_path, 'parent') else output_path
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Serialize to PEM format
    pem_data = certificate.public_bytes(Encoding.PEM)

    # Write to file
    output_path.write_bytes(pem_data)


def load_certificate(cert_path) -> x509.Certificate:
    """
    Load certificate from PEM file.

    Args:
        cert_path: Path to certificate file (can be string or Path object)

    Returns:
        X.509 certificate object

    Raises:
        FileNotFoundError: If certificate file doesn't exist
        ValueError: If file contains invalid PEM data
    """
    from pathlib import Path
    cert_path = Path(cert_path)
    
    if not cert_path.exists():
        raise FileNotFoundError(f"Certificate file not found: {cert_path}")
    
    cert_data = cert_path.read_bytes()
    
    try:
        return x509.load_pem_x509_certificate(cert_data, backend=default_backend())
    except ValueError as e:
        raise ValueError(f"Failed to load certificate from {cert_path}: {str(e)}")


def verify_self_signed(certificate: x509.Certificate) -> Tuple[bool, str]:
    """
    Verify that a certificate is self-signed and cryptographically valid.

    Performs the following checks:
    1. Issuer matches Subject (self-signed condition)
    2. Cryptographic signature verification
    3. Basic Constraints (must be a CA)
    4. Key Usage (must have keyCertSign and cRLSign)

    Args:
        certificate: X.509 certificate object

    Returns:
        Tuple of (is_valid, message)
        - is_valid: True if certificate passes all checks
        - message: Description of result or error
    """
    # Check 1: Issuer must equal Subject for self-signed certificates
    if certificate.issuer != certificate.subject:
        return False, f"Certificate is not self-signed (issuer != subject)\n  Issuer: {certificate.issuer}\n  Subject: {certificate.subject}"
    
    # Get public key from certificate
    public_key = certificate.public_key()
    
    # Check 2: Verify the cryptographic signature
    try:
        # The signature is over the TBSCertificate (To Be Signed Certificate) bytes
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                certificate.signature_hash_algorithm
            )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                certificate.signature_hash_algorithm
            )
        else:
            return False, f"Unsupported key type: {type(public_key).__name__}"
    except Exception as e:
        return False, f"Signature verification failed: {str(e)}"
    
    # Check 3: Basic Constraints - must be a CA
    try:
        basic_constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        )
        if not basic_constraints.value.ca:
            return False, "Certificate is not marked as a Certificate Authority (CA=TRUE)"
    except x509.ExtensionNotFound:
        return False, "Basic Constraints extension not found (required for CA certificates)"
    
    # Check 4: Key Usage - must have certificate signing and CRL signing capabilities
    try:
        key_usage = certificate.extensions.get_extension_for_class(
            x509.KeyUsage
        )
        if not (key_usage.value.key_cert_sign and key_usage.value.crl_sign):
            missing = []
            if not key_usage.value.key_cert_sign:
                missing.append("keyCertSign")
            if not key_usage.value.crl_sign:
                missing.append("cRLSign")
            return False, f"Key Usage missing required capabilities: {', '.join(missing)}"
    except x509.ExtensionNotFound:
        return False, "Key Usage extension not found (required for CA certificates)"
    
    # All checks passed
    return True, "Certificate is valid and self-signed (all checks passed)"


def get_certificate_details(certificate: x509.Certificate) -> dict:
    """
    Extract human-readable details from a certificate.

    Args:
        certificate: X.509 certificate object

    Returns:
        Dictionary with certificate details
    """
    details = {
        'subject': str(certificate.subject),
        'issuer': str(certificate.issuer),
        'serial_number': f"{certificate.serial_number:x}",
        'not_valid_before': certificate.not_valid_before_utc.isoformat(),
        'not_valid_after': certificate.not_valid_after_utc.isoformat(),
        'signature_algorithm': certificate.signature_algorithm_oid._name,
        'version': certificate.version.value,
    }
    
    # Add extensions info
    extensions = {}
    try:
        bc = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        extensions['basic_constraints'] = {
            'ca': bc.value.ca,
            'path_length': bc.value.path_length
        }
    except x509.ExtensionNotFound:
        pass
    
    try:
        ku = certificate.extensions.get_extension_for_class(x509.KeyUsage)
        extensions['key_usage'] = {
            'digital_signature': ku.value.digital_signature,
            'key_cert_sign': ku.value.key_cert_sign,
            'crl_sign': ku.value.crl_sign,
        }
    except x509.ExtensionNotFound:
        pass
    
    try:
        ski = certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        extensions['subject_key_identifier'] = ski.value.digest.hex()
    except x509.ExtensionNotFound:
        pass
    
    details['extensions'] = extensions
    
    return details


def compare_key_and_certificate(
    private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey],
    certificate: x509.Certificate
) -> bool:
    """
    Verify that a private key matches a certificate's public key.

    This is useful for testing that the correct key pair is being used.

    Args:
        private_key: Private key object
        certificate: X.509 certificate object

    Returns:
        True if keys match, False otherwise
    """
    cert_public_key = certificate.public_key()
    priv_public_key = private_key.public_key()
    
    # Compare based on key type
    if isinstance(private_key, rsa.RSAPrivateKey):
        if not isinstance(cert_public_key, rsa.RSAPublicKey):
            return False
        return (priv_public_key.public_numbers() == 
                cert_public_key.public_numbers())
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        if not isinstance(cert_public_key, ec.EllipticCurvePublicKey):
            return False
        return (priv_public_key.public_numbers() == 
                cert_public_key.public_numbers())
    else:
        return False


# Import Path for type hints
from pathlib import Path