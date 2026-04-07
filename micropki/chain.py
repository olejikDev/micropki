"""
Certificate chain validation for Sprint 2 (TEST-7)
"""

from cryptography import x509
from cryptography.hazmat.primitives import hashes
import logging

logger = logging.getLogger(__name__)


def verify_chain(leaf_path, intermediates_paths, root_path, logger):
    """
    Validate a certificate chain: leaf -> intermediate(s) -> root

    Returns:
        bool: True if chain is valid

    Raises:
        Exception: with detailed error on failure
    """
    from .crypto_utils import load_certificate

    # Load all certificates
    leaf = load_certificate(leaf_path)
    intermediates = [load_certificate(p) for p in intermediates_paths]
    root = load_certificate(root_path)

    logger.info(f"Verifying chain: {leaf.subject.rfc4514_string()}")

    # 1. Verify each signature in the chain
    current_cert = leaf
    current_issuer = None

    # Find issuer for leaf (should be first intermediate or root)
    for i, issuer_cert in enumerate(intermediates + [root]):
        if current_cert.issuer == issuer_cert.subject:
            current_issuer = issuer_cert
            break

    if not current_issuer:
        raise ValueError(f"Cannot find issuer for certificate: {current_cert.issuer.rfc4514_string()}")

    # Verify signature
    try:
        public_key = current_issuer.public_key()
        public_key.verify(
            current_cert.signature,
            current_cert.tbs_certificate_bytes,
            current_cert.signature_hash_algorithm,
        )
        logger.info(
            f"✓ Signature valid: {current_cert.subject.rfc4514_string()} ← {current_issuer.subject.rfc4514_string()}")
    except Exception as e:
        raise ValueError(f"Signature verification failed: {e}")

    # 2. Verify Basic Constraints for intermediates
    for cert in intermediates + [root]:
        try:
            bc = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS)
            if not bc.value.ca:
                raise ValueError(f"Certificate {cert.subject.rfc4514_string()} is marked as non-CA but used as issuer")
            logger.info(f"✓ BasicConstraints CA=True: {cert.subject.rfc4514_string()}")
        except x509.extensions.ExtensionNotFound:
            if cert is not root:  # Root might not have BC, but should
                logger.warning(f"Certificate {cert.subject.rfc4514_string()} missing BasicConstraints")

    # 3. Verify validity periods
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)

    for cert in [leaf] + intermediates + [root]:
        if cert.not_valid_before_utc > now:
            raise ValueError(f"Certificate {cert.subject.rfc4514_string()} not yet valid")
        if cert.not_valid_after_utc < now:
            raise ValueError(f"Certificate {cert.subject.rfc4514_string()} has expired")
        logger.info(f"✓ Validity OK: {cert.subject.rfc4514_string()}")

    # 4. Recursively verify the rest of the chain
    if current_issuer != root:
        # Verify intermediate -> root
        remaining_intermediates = [c for c in intermediates if c != current_issuer]
        verify_chain(current_issuer_path, remaining_intermediates, root_path, logger)

    logger.info("✓ Full chain verification successful")
    return True