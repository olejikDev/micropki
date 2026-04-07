"""
Core CA operations for Sprint 1 and Sprint 2
"""

import os
from pathlib import Path
from datetime import datetime, timezone, timedelta
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from .crypto_utils import (
    load_private_key,
    load_certificate,
    parse_dn,
    generate_serial_number,
    compute_ski,
    write_pem_to_file,
    ensure_directory,
)
from .csr import generate_csr, parse_csr, validate_csr_signature
from .templates import get_template
from .logger import setup_logger


def init_root_ca(subject, key_type, key_size, passphrase_file, out_dir, validity_days, logger):
    """Sprint 1 implementation (already exists)"""
    # ... existing code ...
    pass


def issue_intermediate_ca(
    root_cert_path, root_key_path, root_pass_file,
    subject, key_type, key_size, passphrase_file,
    out_dir, validity_days, pathlen, logger
):
    """
    Sprint 2: Create an Intermediate CA signed by the Root CA
    """
    logger.info(f"Starting Intermediate CA issuance for subject: {subject}")

    # 1. Load Root CA certificate and key
    root_cert = load_certificate(root_cert_path)
    root_key = load_private_key(root_key_path, root_pass_file)

    # 2. Generate Intermediate CA key pair
    logger.info(f"Generating {key_type.upper()}-{key_size} key for Intermediate CA")
    if key_type == "rsa" and key_size == 4096:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    elif key_type == "ecc" and key_size == 384:
        private_key = ec.generate_private_key(ec.SECP384R1)
    else:
        raise ValueError(f"Unsupported key type/size: {key_type}/{key_size}")

    # 3. Generate CSR for Intermediate CA
    subject_dn = parse_dn(subject)
    logger.info("Generating CSR for Intermediate CA")
    csr_pem = generate_csr(subject_dn, private_key, pathlen=pathlen)

    # 4. Sign CSR with Root CA to create Intermediate certificate
    logger.info(f"Signing Intermediate CA certificate with Root CA (validity: {validity_days} days)")

    ski_intermediate = compute_ski(private_key.public_key())
    ski_root = compute_ski(root_cert.public_key())

    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject_dn)
    builder = builder.issuer_name(root_cert.subject)
    builder = builder.public_key(private_key.public_key())
    builder = builder.serial_number(generate_serial_number())
    builder = builder.not_valid_before(datetime.now(timezone.utc))
    builder = builder.not_valid_after(datetime.now(timezone.utc) + timedelta(days=validity_days))

    # Basic Constraints: CA=TRUE with pathlen constraint
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=pathlen),
        critical=True
    )

    # Key Usage: keyCertSign and cRLSign
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True
    )

    # SKI and AKI
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier(ski_intermediate),
        critical=False
    )
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski_root),
        critical=False
    )

    # Sign with Root CA's private key
    signature_hash = hashes.SHA256() if isinstance(root_key, rsa.RSAPrivateKey) else hashes.SHA384()
    intermediate_cert = builder.sign(private_key=root_key, algorithm=signature_hash)

    # 5. Save Intermediate CA encrypted private key
    out_path = Path(out_dir)
    private_dir = out_path / "private"
    certs_dir = out_path / "certs"
    ensure_directory(private_dir, mode=0o700)
    ensure_directory(certs_dir)

    key_path = private_dir / "intermediate.key.pem"
    passphrase = open(passphrase_file, "rb").read().strip()
    encrypted_key = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    write_pem_to_file(key_path, encrypted_key)
    os.chmod(key_path, 0o600)  # Secure permissions
    logger.info(f"Saved encrypted Intermediate CA key: {key_path}")

    # 6. Save Intermediate CA certificate
    cert_path = certs_dir / "intermediate.cert.pem"
    write_pem_to_file(cert_path, intermediate_cert.public_bytes(serialization.Encoding.PEM))
    logger.info(f"Saved Intermediate CA certificate: {cert_path}")

    # 7. Update policy.txt
    update_policy_with_intermediate(out_path, subject, intermediate_cert, key_type, key_size, pathlen, logger)

    logger.info("Intermediate CA issuance completed successfully")
    return intermediate_cert, private_key


def issue_end_entity_certificate(
    ca_cert_path, ca_key_path, ca_pass_file,
    template_name, subject, san_entries,
    out_dir, validity_days, csr_path, logger
):
    """
    Sprint 2: Issue an end-entity certificate using a template
    """
    logger.info(f"Issuing {template_name} certificate for subject: {subject}")

    # 1. Load Intermediate CA
    ca_cert = load_certificate(ca_cert_path)
    ca_key = load_private_key(ca_key_path, ca_pass_file)

    # 2. Get template and validate SAN
    template = get_template(template_name)
    template.validate_san(san_entries)

    # 3. Generate key pair (or use external CSR)
    if csr_path:
        logger.info(f"Using external CSR: {csr_path}")
        csr, public_key = parse_csr(csr_path)
        if not validate_csr_signature(csr):
            raise ValueError("CSR signature is invalid")
        # Extract subject from CSR if not overridden
        if subject:
            subject_dn = parse_dn(subject)
        else:
            subject_dn = csr.subject
        private_key = None  # No private key storage for external CSR
    else:
        logger.info("Generating new key pair for end-entity")
        # RSA-2048 minimum or ECC P-256 per spec
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        subject_dn = parse_dn(subject)

    # 4. Build certificate
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject_dn)
    builder = builder.issuer_name(ca_cert.subject)
    builder = builder.public_key(public_key)
    builder = builder.serial_number(generate_serial_number())
    builder = builder.not_valid_before(datetime.now(timezone.utc))
    builder = builder.not_valid_after(datetime.now(timezone.utc) + timedelta(days=validity_days))

    # Apply template extensions (including SAN)
    builder = template.apply_extensions(builder, san_entries if san_entries else None)

    # Add SKI and AKI
    ski = compute_ski(public_key)
    ca_ski = compute_ski(ca_cert.public_key())
    builder = builder.add_extension(x509.SubjectKeyIdentifier(ski), critical=False)
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
        critical=False
    )

    # Sign with Intermediate CA
    signature_hash = hashes.SHA256() if isinstance(ca_key, rsa.RSAPrivateKey) else hashes.SHA384()
    certificate = builder.sign(private_key=ca_key, algorithm=signature_hash)

    # 5. Generate output filename from common name or SAN
    cn = extract_common_name(subject_dn)
    if not cn and san_entries:
        # Use first DNS name as filename
        for san in san_entries:
            if san.startswith("dns:"):
                cn = san[4:]
                break
    if not cn:
        cn = f"cert_{certificate.serial_number:x}"

    out_path = Path(out_dir)
    ensure_directory(out_path)

    # Save certificate
    cert_filename = f"{cn}.cert.pem"
    cert_path = out_path / cert_filename
    write_pem_to_file(cert_path, certificate.public_bytes(serialization.Encoding.PEM))
    logger.info(f"Saved certificate: {cert_path}")

    # Save private key (if generated internally)
    if private_key:
        key_path = out_path / f"{cn}.key.pem"
        unencrypted_key = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        write_pem_to_file(key_path, unencrypted_key)
        os.chmod(key_path, 0o600)
        logger.warning(f"Saved UNENCRYPTED private key: {key_path} (permissions 600)")

    # Log issuance
    logger.info(f"Issued {template_name} certificate: SN={certificate.serial_number:x}, subject={subject}, SANs={san_entries}")

    return certificate, private_key


def extract_common_name(subject_dn):
    """Extract CN from x509.Name"""
    for attr in subject_dn:
        if attr.oid == NameOID.COMMON_NAME:
            return attr.value
    return None


def update_policy_with_intermediate(out_dir, subject, cert, key_type, key_size, pathlen, logger):
    """Append Intermediate CA information to policy.txt (POL-2)"""
    policy_path = out_dir / "policy.txt"

    policy_entry = f"""
=== INTERMEDIATE CA ===
Subject DN: {subject}
Serial Number: {cert.serial_number:x}
Validity: {cert.not_valid_before_utc} to {cert.not_valid_after_utc}
Key Algorithm: {key_type.upper()}-{key_size}
Path Length Constraint: {pathlen}
Issuer: {cert.issuer.rfc4514_string()}
Created: {datetime.now(timezone.utc).isoformat()}
"""

    with open(policy_path, "a") as f:
        f.write(policy_entry)

    logger.info(f"Updated policy file: {policy_path}")