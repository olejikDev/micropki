"""Certificate Revocation List (CRL) generation and management"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID, AuthorityInformationAccessOID, CRLEntryExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend

from .database import CertificateDatabase
from .certificates import load_certificate
from .csr import load_private_key_for_signing  # Исправлено: импорт из csr.py


class CRLGenerator:
    """CRL generator for Certificate Authorities"""

    # Mapping of reason strings to RFC 5280 reason codes
    REASON_CODES = {
        'unspecified': 0,
        'keyCompromise': 1,
        'cACompromise': 2,
        'affiliationChanged': 3,
        'superseded': 4,
        'cessationOfOperation': 5,
        'certificateHold': 6,
        'removeFromCRL': 8,
        'privilegeWithdrawn': 9,
        'aACompromise': 10
    }

    def __init__(self, db: CertificateDatabase, out_dir: Path, logger=None):
        """
        Initialize CRL generator

        Args:
            db: Database instance for certificate queries
            out_dir: Output directory for CRL files
            logger: Logger instance
        """
        self.db = db
        self.out_dir = Path(out_dir)
        self.crl_dir = self.out_dir / 'crl'
        self.crl_dir.mkdir(parents=True, exist_ok=True)
        self.logger = logger

        # Initialize CRL metadata table if needed
        self._init_metadata_table()

    def _init_metadata_table(self):
        """Initialize CRL metadata table in database"""
        try:
            with self.db._get_connection() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS crl_metadata (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ca_subject TEXT NOT NULL,
                        crl_number INTEGER NOT NULL,
                        last_generated TEXT NOT NULL,
                        next_update TEXT NOT NULL,
                        crl_path TEXT NOT NULL,
                        UNIQUE(ca_subject)
                    )
                """)
                conn.commit()
        except Exception as e:
            if self.logger:
                self.logger.error(f"Failed to create crl_metadata table: {e}")

    def get_crl_number(self, ca_subject: str) -> int:
        """
        Get current CRL number for a CA

        Args:
            ca_subject: Subject DN of the CA

        Returns:
            Current CRL number (increments with each generation)
        """
        try:
            with self.db._get_connection() as conn:
                cursor = conn.execute(
                    "SELECT crl_number FROM crl_metadata WHERE ca_subject = ?",
                    (ca_subject,)
                )
                row = cursor.fetchone()
                if row:
                    return row[0]
                else:
                    return 0
        except Exception:
            return 0

    def update_crl_metadata(self, ca_subject: str, crl_number: int,
                            last_generated: datetime, next_update: datetime,
                            crl_path: str):
        """
        Update CRL metadata in database

        Args:
            ca_subject: Subject DN of the CA
            crl_number: New CRL number
            last_generated: Generation timestamp
            next_update: Next update timestamp
            crl_path: Path to CRL file
        """
        try:
            with self.db._get_connection() as conn:
                conn.execute("""
                    INSERT OR REPLACE INTO crl_metadata 
                    (ca_subject, crl_number, last_generated, next_update, crl_path)
                    VALUES (?, ?, ?, ?, ?)
                """, (ca_subject, crl_number, last_generated.isoformat(),
                      next_update.isoformat(), crl_path))
                conn.commit()
        except Exception as e:
            if self.logger:
                self.logger.error(f"Failed to update CRL metadata: {e}")

    def get_revoked_certificates(self, issuer_subject: str) -> List[Dict[str, Any]]:
        """
        Get all revoked certificates for a specific issuer

        Args:
            issuer_subject: Subject DN of the issuing CA

        Returns:
            List of revoked certificate records
        """
        with self.db._get_connection() as conn:
            cursor = conn.execute("""
                SELECT serial_hex, revocation_date, revocation_reason
                FROM certificates
                WHERE issuer = ? AND status = 'revoked'
                ORDER BY revocation_date DESC
            """, (issuer_subject,))
            return [dict(row) for row in cursor.fetchall()]

    def generate_crl(
            self,
            ca_cert_path: Path,
            ca_key_path: Path,
            ca_passphrase: bytes,
            ca_type: str,
            next_update_days: int = 7,
            out_file: Optional[Path] = None
    ) -> Path:
        """
        Generate CRL for a Certificate Authority

        Args:
            ca_cert_path: Path to CA certificate file
            ca_key_path: Path to CA private key file
            ca_passphrase: Passphrase for CA private key
            ca_type: Type of CA ('root' or 'intermediate')
            next_update_days: Days until next CRL update
            out_file: Optional custom output path

        Returns:
            Path to generated CRL file
        """
        # Load CA certificate
        ca_cert = load_certificate(ca_cert_path)
        ca_subject = ca_cert.subject.rfc4514_string()

        # Load CA private key
        ca_key = load_private_key_for_signing(ca_key_path, ca_passphrase)

        # Get revoked certificates
        revoked_certs = self.get_revoked_certificates(ca_subject)

        if self.logger:
            self.logger.info(f"Generating CRL for {ca_type} CA: {ca_subject}")
            self.logger.info(f"Found {len(revoked_certs)} revoked certificates")

        # Get current CRL number
        crl_number = self.get_crl_number(ca_subject) + 1

        # Set timestamps
        now = datetime.now(timezone.utc)
        next_update = now + timedelta(days=next_update_days)

        # Create CRL builder
        builder = x509.CertificateRevocationListBuilder()
        builder = builder.issuer_name(ca_cert.subject)
        builder = builder.last_update(now)
        builder = builder.next_update(next_update)

        # Add CRL number extension
        builder = builder.add_extension(
            x509.CRLNumber(crl_number),
            critical=False
        )

        # Add Authority Key Identifier
        from cryptography.x509 import AuthorityKeyIdentifier
        ca_ski = ca_cert.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value
        aki = AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
        builder = builder.add_extension(aki, critical=False)

        # Add revoked certificates
        for cert in revoked_certs:
            # Parse serial number from hex
            serial_int = int(cert['serial_hex'], 16)
            revocation_date = datetime.fromisoformat(cert['revocation_date'])

            revoked_builder = x509.RevokedCertificateBuilder()
            revoked_builder = revoked_builder.serial_number(serial_int)
            revoked_builder = revoked_builder.revocation_date(revocation_date)

            # Add reason code if provided - FIXED: use proper ReasonFlags
            reason = cert.get('revocation_reason')
            if reason and reason in self.REASON_CODES:
                reason_code = self.REASON_CODES[reason]
                # Convert reason code to ReasonFlags
                from cryptography.x509 import ReasonFlags
                reason_flags = {
                    0: ReasonFlags.unspecified,
                    1: ReasonFlags.key_compromise,
                    2: ReasonFlags.ca_compromise,
                    3: ReasonFlags.affiliation_changed,
                    4: ReasonFlags.superseded,
                    5: ReasonFlags.cessation_of_operation,
                    6: ReasonFlags.certificate_hold,
                    8: ReasonFlags.remove_from_crl,
                    9: ReasonFlags.privilege_withdrawn,
                    10: ReasonFlags.aa_compromise
                }.get(reason_code)

                if reason_flags:
                    revoked_builder = revoked_builder.add_extension(
                        x509.CRLReason(reason_flags),
                        critical=False
                    )

            builder = builder.add_revoked_certificate(revoked_builder.build())

        # Determine signature algorithm
        if isinstance(ca_key, rsa.RSAPrivateKey):
            signature_algorithm = hashes.SHA256()
        else:
            signature_algorithm = hashes.SHA384()

        # Sign CRL
        crl = builder.sign(
            private_key=ca_key,
            algorithm=signature_algorithm,
            backend=default_backend()
        )

        # Determine output path
        if out_file:
            crl_path = Path(out_file)
        else:
            crl_path = self.crl_dir / f"{ca_type}.crl.pem"

        # Save CRL
        crl_pem = crl.public_bytes(serialization.Encoding.PEM)
        crl_path.write_bytes(crl_pem)

        # Update metadata
        self.update_crl_metadata(ca_subject, crl_number, now, next_update, str(crl_path))

        if self.logger:
            self.logger.info(f"CRL generated successfully: {crl_path}")
            self.logger.info(f"  CRL Number: {crl_number}")
            self.logger.info(f"  Revoked certificates: {len(revoked_certs)}")
            self.logger.info(f"  Next update: {next_update.isoformat()}")

        return crl_path

    @classmethod
    def validate_reason(cls, reason: str) -> str:
        """
        Validate revocation reason string

        Args:
            reason: Reason string from CLI

        Returns:
            Validated reason string

        Raises:
            ValueError: If reason is not supported
        """
        if reason not in cls.REASON_CODES:
            supported = ', '.join(cls.REASON_CODES.keys())
            raise ValueError(f"Invalid revocation reason: {reason}. "
                           f"Supported reasons: {supported}")
        return reason