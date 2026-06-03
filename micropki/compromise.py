"""Private key compromise detection and blocking"""

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, Any, List
import threading
import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography import x509


class CompromiseManager:
    """Manages compromised private keys"""

    def __init__(self, db, logger=None):
        self.db = db
        self.logger = logger
        self._init_table()

    def _init_table(self):
        """Initialize compromised_keys table if not exists"""
        try:
            with self.db._get_connection() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS compromised_keys (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        public_key_hash TEXT UNIQUE NOT NULL,
                        certificate_serial TEXT NOT NULL,
                        compromise_date TEXT NOT NULL,
                        compromise_reason TEXT NOT NULL,
                        FOREIGN KEY (certificate_serial) REFERENCES certificates(serial_hex)
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_public_key_hash ON compromised_keys(public_key_hash)")
                conn.commit()
        except Exception as e:
            if self.logger:
                self.logger.error(f"Failed to create compromised_keys table: {e}")

    def _get_public_key_hash(self, public_key) -> str:
        """Compute SHA-256 hash of the public key (DER SPKI)"""
        try:
            if isinstance(public_key, rsa.RSAPublicKey):
                der = public_key.public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                der = public_key.public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
            else:
                # Try to serialize anyway
                der = public_key.public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
            return hashlib.sha256(der).hexdigest()
        except Exception as e:
            if self.logger:
                self.logger.warning(f"Failed to hash public key: {e}")
            # Fallback: use string representation
            return hashlib.sha256(str(public_key).encode()).hexdigest()

    def get_public_key_hash_from_cert(self, cert_pem: str) -> str:
        """Extract public key hash from certificate PEM"""
        try:
            cert = x509.load_pem_x509_certificate(cert_pem.encode())
            return self._get_public_key_hash(cert.public_key())
        except Exception as e:
            if self.logger:
                self.logger.warning(f"Failed to extract public key from cert: {e}")
            # Fallback: hash the whole certificate
            return hashlib.sha256(cert_pem.encode()).hexdigest()

    def mark_compromised(self, certificate_serial: str, reason: str = "keyCompromise") -> bool:
        """Mark a certificate's public key as compromised"""
        # Get certificate from database
        cert = self.db.get_certificate_by_serial(certificate_serial)
        if not cert:
            raise ValueError(f"Certificate not found: {certificate_serial}")

        # Extract public key hash
        public_key_hash = self.get_public_key_hash_from_cert(cert['cert_pem'])

        # Check if already compromised
        if self.is_compromised(public_key_hash):
            if self.logger:
                self.logger.warning(f"Public key already compromised: {public_key_hash[:16]}...")
            return False

        # Insert into database
        with self.db._get_connection() as conn:
            conn.execute("""
                INSERT INTO compromised_keys (public_key_hash, certificate_serial, compromise_date, compromise_reason)
                VALUES (?, ?, ?, ?)
            """, (public_key_hash, certificate_serial, datetime.now(timezone.utc).isoformat(), reason))
            conn.commit()

        if self.logger:
            self.logger.info(f"Marked public key as compromised: {public_key_hash[:16]}...")

        return True

    def is_compromised(self, public_key_hash: str) -> bool:
        """Check if a public key hash is in the compromised list"""
        try:
            with self.db._get_connection() as conn:
                cursor = conn.execute(
                    "SELECT 1 FROM compromised_keys WHERE public_key_hash = ?",
                    (public_key_hash,)
                )
                return cursor.fetchone() is not None
        except Exception:
            return False

    def is_certificate_compromised(self, certificate_serial: str) -> bool:
        """Check if a certificate's public key is compromised"""
        cert = self.db.get_certificate_by_serial(certificate_serial)
        if not cert:
            return False

        public_key_hash = self.get_public_key_hash_from_cert(cert['cert_pem'])
        return self.is_compromised(public_key_hash)

    def check_csr(self, csr) -> bool:
        """Check if CSR's public key is compromised"""
        try:
            public_key_hash = self._get_public_key_hash(csr.public_key())
            return self.is_compromised(public_key_hash)
        except Exception:
            return False

    def get_compromised_keys(self) -> List[Dict[str, Any]]:
        """Get all compromised keys"""
        try:
            with self.db._get_connection() as conn:
                cursor = conn.execute("""
                    SELECT ck.public_key_hash, ck.certificate_serial, ck.compromise_date, ck.compromise_reason,
                           c.subject, c.status
                    FROM compromised_keys ck
                    JOIN certificates c ON c.serial_hex = ck.certificate_serial
                    ORDER BY ck.compromise_date DESC
                """)
                return [dict(row) for row in cursor.fetchall()]
        except Exception:
            return []

    def revoke_compromised_certificate(self, certificate_serial: str, reason: str = "keyCompromise", db=None) -> bool:
        """
        Revoke a compromised certificate and mark key as compromised

        Args:
            certificate_serial: Serial number of the certificate
            reason: Revocation reason
            db: CertificateDatabase instance (optional)

        Returns:
            True if revoked successfully
        """
        # Revoke the certificate
        if db:
            try:
                revoked = db.revoke_certificate(certificate_serial, reason)
                if not revoked:
                    if self.logger:
                        self.logger.warning(f"Certificate {certificate_serial} already revoked")
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Failed to revoke certificate: {e}")
                return False

        # Mark key as compromised
        try:
            self.mark_compromised(certificate_serial, reason)
            return True
        except Exception as e:
            if self.logger:
                self.logger.error(f"Failed to mark key as compromised: {e}")
            return False

    def get_compromised_statistics(self) -> Dict[str, Any]:
        """Get statistics about compromised keys"""
        try:
            with self.db._get_connection() as conn:
                cursor = conn.execute("SELECT COUNT(*) FROM compromised_keys")
                total = cursor.fetchone()[0]

                cursor = conn.execute("""
                    SELECT compromise_reason, COUNT(*) as count
                    FROM compromised_keys
                    GROUP BY compromise_reason
                """)
                reasons = {row[0]: row[1] for row in cursor.fetchall()}

                return {
                    'total_compromised': total,
                    'by_reason': reasons
                }
        except Exception:
            return {'total_compromised': 0, 'by_reason': {}}