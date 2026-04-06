"""Root CA initialization and management."""

from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Tuple, Union

from cryptography.hazmat.primitives.asymmetric import rsa, ec

from .crypto_utils import (
    generate_rsa_key,
    generate_ecc_key,
    save_encrypted_key,
    parse_dn,
)
from .certificates import create_self_signed_certificate, save_certificate
from .logger import MicroPKILogger


class RootCA:
    """Root Certificate Authority manager."""

    def __init__(
            self,
            subject: str,
            key_type: str,
            key_size: int,
            passphrase_file: str,
            out_dir: str,
            validity_days: int,
            log_file: Optional[str] = None
    ):
        """
        Initialize Root CA with given parameters.

        Args:
            subject: Distinguished Name string
            key_type: 'rsa' or 'ecc'
            key_size: Key size in bits (4096 for RSA, 384 for ECC)
            passphrase_file: Path to file containing passphrase
            out_dir: Output directory for PKI artifacts
            validity_days: Certificate validity period in days
            log_file: Optional path to log file
        """
        self.subject = subject
        self.key_type = key_type
        self.key_size = key_size
        self.passphrase_file = Path(passphrase_file)
        self.out_dir = Path(out_dir)
        self.validity_days = validity_days

        # Initialize logger
        self.logger = MicroPKILogger(log_file)

        # Directory structure
        self.private_dir = self.out_dir / 'private'
        self.certs_dir = self.out_dir / 'certs'

        # Output file paths
        self.key_path = self.private_dir / 'ca.key.pem'
        self.cert_path = self.certs_dir / 'ca.cert.pem'
        self.policy_path = self.out_dir / 'policy.txt'

        # Will be set during initialization
        self.passphrase = None
        self.private_key = None
        self.certificate = None

    def _read_passphrase(self) -> bytes:
        """
        Read passphrase from file.

        Returns:
            Passphrase as bytes (trailing newline stripped)

        Raises:
            FileNotFoundError: If passphrase file doesn't exist
            ValueError: If passphrase file is empty
        """
        self.logger.info(f"Reading passphrase from {self.passphrase_file}")

        if not self.passphrase_file.exists():
            raise FileNotFoundError(f"Passphrase file not found: {self.passphrase_file}")

        passphrase = self.passphrase_file.read_bytes().strip()

        if not passphrase:
            raise ValueError("Passphrase file is empty")

        self.logger.info("Passphrase successfully loaded")
        return passphrase

    def _generate_key(self):
        """Generate private key based on key type."""
        self.logger.info(f"Generating {self.key_type.upper()} key (size: {self.key_size} bits)")

        if self.key_type == 'rsa':
            self.private_key = generate_rsa_key(self.key_size)
        else:  # ecc
            self.private_key = generate_ecc_key(self.key_size)

        self.logger.info("Key generation completed successfully")

    def _create_certificate(self):
        """Create self-signed X.509 certificate."""
        self.logger.info("Creating self-signed X.509 certificate")

        # Parse DN
        dn_parts = parse_dn(self.subject)
        self.logger.info(f"Subject DN: {dn_parts}")

        # Create certificate
        self.certificate = create_self_signed_certificate(
            subject_dn=dn_parts,
            private_key=self.private_key,
            key_type=self.key_type,
            validity_days=self.validity_days,
            ca_flag=True
        )

        self.logger.info("Certificate creation completed successfully")

        # Log certificate details
        self.logger.info(f"Certificate serial: {self.certificate.serial_number:x}")
        self.logger.info(f"Valid from: {self.certificate.not_valid_before_utc}")
        self.logger.info(f"Valid until: {self.certificate.not_valid_after_utc}")

    def _save_artifacts(self):
        """Save private key and certificate to files."""
        self.logger.info(f"Saving encrypted private key to {self.key_path}")
        save_encrypted_key(
            self.private_key,
            self.key_path,
            self.passphrase,
            self.key_type
        )
        self.logger.info(f"Private key saved successfully")

        self.logger.info(f"Saving certificate to {self.cert_path}")
        save_certificate(self.certificate, self.cert_path)
        self.logger.info(f"Certificate saved successfully")

        # Set directory permissions (Unix only)
        try:
            self.private_dir.chmod(0o700)
        except OSError:
            self.logger.warning("Could not set directory permissions (not on Unix)")

    def _create_policy(self):
        """Create policy.txt file with CA information."""
        self.logger.info(f"Creating policy file at {self.policy_path}")

        # Parse DN for policy
        dn_parts = parse_dn(self.subject)
        cn = dn_parts.get('CN', 'MicroPKI Root CA')

        policy_content = f"""Certificate Policy Document
{'=' * 60}

CA Name: {cn}
Certificate Serial Number: {self.certificate.serial_number:x}
Validity Period:
  - Not Before: {self.certificate.not_valid_before_utc.isoformat()}
  - Not After: {self.certificate.not_valid_after_utc.isoformat()}
Key Algorithm: {self.key_type.upper()} with {self.key_size} bits
Key Usage: Digital Signature, Certificate Signing, CRL Signing
Basic Constraints: CA=TRUE

Policy Statement:
This Root CA is part of the MicroPKI demonstration project. 
It is intended for educational and testing purposes only.
This CA should NOT be used in production environments.

Policy Version: 1.0
Creation Date: {datetime.now(timezone.utc).isoformat()}
"""

        # Ensure parent directory exists
        self.policy_path.parent.mkdir(parents=True, exist_ok=True)

        # Write policy file
        self.policy_path.write_text(policy_content, encoding='utf-8')
        self.logger.info("Policy file created successfully")

    def initialize(self):
        """Initialize the Root CA."""
        try:
            self.logger.info("Starting Root CA initialization")

            # Read passphrase
            self.passphrase = self._read_passphrase()

            # Generate key pair
            self._generate_key()

            # Create certificate
            self._create_certificate()

            # Save artifacts
            self._save_artifacts()

            # Create policy document
            self._create_policy()

            self.logger.info("Root CA initialization completed successfully")

            return True

        except Exception as e:
            self.logger.error(f"CA initialization failed: {str(e)}")
            raise