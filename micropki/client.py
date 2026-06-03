"""Client tools for CSR generation, certificate requests, and validation"""

import os
import json
from pathlib import Path
from typing import Optional, List
from datetime import datetime
import requests

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID

from .certificates import parse_distinguished_name, save_certificate, load_certificate
from .csr import load_private_key_for_signing
from .san_parser import build_san_extension, parse_san_string, validate_san_requirements
from .validation import PathValidator, ValidationResult
from .revocation_check import RevocationChecker


def generate_csr(
    subject_dn: str,
    key_type: str = 'rsa',
    key_size: int = 2048,  # <-- добавить этот параметр
    san_list: Optional[List[str]] = None,
    out_key: Path = None,
    out_csr: Path = None,
    logger=None
) -> tuple:
    """
    Generate private key and CSR

    Args:
        subject_dn: Distinguished Name
        key_type: 'rsa' or 'ecc'
        key_size: Key size (RSA: 2048/4096, ECC: 256/384)
        san_list: List of SAN entries
        out_key: Output path for private key
        out_csr: Output path for CSR
        logger: Logger instance

    Returns:
        Tuple of (private_key, csr)
    """
    # Generate private key
    if key_type == 'rsa':
        if key_size not in [2048, 4096]:
            raise ValueError(f"RSA key size must be 2048 or 4096, got {key_size}")
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
    elif key_type == 'ecc':
        if key_size == 256:
            curve = ec.SECP256R1()
        elif key_size == 384:
            curve = ec.SECP384R1()
        else:
            raise ValueError(f"ECC key size must be 256 or 384, got {key_size}")
        private_key = ec.generate_private_key(curve, backend=default_backend())
    else:
        raise ValueError(f"Unsupported key type: {key_type}")

    # Save private key
    if out_key:
        key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        out_key.write_bytes(key_pem)
        try:
            os.chmod(out_key, 0o600)
        except OSError:
            pass
        if logger:
            logger.warning(f"Private key saved unencrypted to {out_key}")

    # Build CSR
    subject = parse_distinguished_name(subject_dn)
    builder = x509.CertificateSigningRequestBuilder()
    builder = builder.subject_name(subject)

    # Add SAN extension if provided
    if san_list:
        validate_san_requirements(san_list, 'server')
        san_extension = build_san_extension(san_list, 'server')
        builder = builder.add_extension(san_extension, critical=False)

    # Sign CSR
    csr = builder.sign(private_key, hashes.SHA256(), default_backend())

    # Save CSR
    if out_csr:
        csr_pem = csr.public_bytes(serialization.Encoding.PEM)
        out_csr.write_bytes(csr_pem)
        if logger:
            logger.info(f"CSR saved to {out_csr}")

    return private_key, csr


def request_certificate(
    csr_path: Path,
    template: str,
    ca_url: str,
    out_cert: Path,
    api_key: Optional[str] = None,
    logger=None
) -> x509.Certificate:
    """
    Request certificate from CA

    Args:
        csr_path: Path to CSR file
        template: Certificate template ('server', 'client', 'code_signing')
        ca_url: Base URL of the repository
        out_cert: Output path for certificate
        api_key: Optional API key for authentication
        logger: Logger instance

    Returns:
        Issued certificate
    """
    # Load CSR
    csr_data = csr_path.read_bytes()

    # Prepare request
    headers = {'Content-Type': 'application/x-pem-file'}
    if api_key:
        headers['X-API-Key'] = api_key

    # Send request
    url = f"{ca_url.rstrip('/')}/request-cert?template={template}"

    if logger:
        logger.info(f"Requesting certificate from {url}")

    response = requests.post(
        url,
        data=csr_data,
        headers=headers,
        timeout=30
    )

    if response.status_code != 201:
        raise Exception(f"Certificate request failed: {response.status_code} - {response.text}")

    # Save certificate
    out_cert.write_bytes(response.content)
    if logger:
        logger.info(f"Certificate saved to {out_cert}")

    return load_certificate(out_cert)


def validate_certificate(
    cert_path: Path,
    untrusted_paths: List[Path],
    trusted_paths: List[Path],
    validation_time: Optional[datetime] = None,
    check_revocation: bool = True,
    ocsp_url: Optional[str] = None,
    crl_url: Optional[str] = None,
    logger=None
) -> ValidationResult:
    """
    Validate certificate chain

    Args:
        cert_path: Path to leaf certificate
        untrusted_paths: Paths to intermediate certificates
        trusted_paths: Paths to trusted root certificates
        validation_time: Optional validation time (default: now)
        check_revocation: Whether to check revocation status
        ocsp_url: Optional OCSP responder URL
        crl_url: Optional CRL URL
        logger: Logger instance

    Returns:
        ValidationResult object
    """
    # Load certificates
    leaf_cert = load_certificate(cert_path)

    untrusted_certs = []
    for path in untrusted_paths:
        if path.exists():
            untrusted_certs.append(load_certificate(path))

    trusted_certs = []
    for path in trusted_paths:
        if path.exists():
            trusted_certs.append(load_certificate(path))

    # Validate chain
    validator = PathValidator(validation_time)
    result = validator.validate(leaf_cert, untrusted_certs, trusted_certs)

    # Check revocation if requested
    if check_revocation and result.passed:
        # Find issuer
        issuer = None
        for cert in untrusted_certs:
            if cert.subject == leaf_cert.issuer:
                issuer = cert
                break
        if not issuer and trusted_certs:
            for cert in trusted_certs:
                if cert.subject == leaf_cert.issuer:
                    issuer = cert
                    break

        if issuer:
            rev_checker = RevocationChecker(logger)
            status, rev_date, rev_reason, method = rev_checker.check_status(
                leaf_cert, issuer, ocsp_url, crl_url, prefer_ocsp=True
            )

            if status == 'revoked':
                result.passed = False
                result.add_error(0, 'revocation', f'Certificate revoked ({rev_reason}) on {rev_date}')
            elif status == 'unknown':
                result.add_warning(0, 'revocation', 'Revocation status could not be determined')
            else:
                result.add_step(0, 'revocation', True, f'Status: {status} (via {method})')

    return result


def check_revocation_status(
    cert_path: Path,
    issuer_cert_path: Path,
    ocsp_url: Optional[str] = None,
    crl_url: Optional[str] = None,
    logger=None
) -> dict:
    """
    Check revocation status of a certificate

    Args:
        cert_path: Path to certificate
        issuer_cert_path: Path to issuer certificate
        ocsp_url: Optional OCSP responder URL override
        crl_url: Optional CRL URL override
        logger: Logger instance

    Returns:
        Dictionary with status information
    """
    cert = load_certificate(cert_path)
    issuer = load_certificate(issuer_cert_path)

    checker = RevocationChecker(logger)
    status, rev_date, rev_reason, method = checker.check_status(
        cert, issuer, ocsp_url, crl_url, prefer_ocsp=True
    )

    return {
        'serial': format(cert.serial_number, 'X'),
        'subject': cert.subject.rfc4514_string(),
        'status': status,
        'revocation_date': rev_date,
        'revocation_reason': rev_reason,
        'method_used': method
    }