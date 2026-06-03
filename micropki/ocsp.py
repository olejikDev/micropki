"""OCSP (Online Certificate Status Protocol) responder implementation - Simplified"""

from datetime import datetime, timezone, timedelta
from typing import Optional, Tuple
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

from .database import CertificateDatabase


class OCSPResponder:
    """OCSP responder for certificate status queries"""

    def __init__(
        self,
        db: CertificateDatabase,
        ca_cert: x509.Certificate,
        responder_cert: x509.Certificate,
        responder_key,
        cache_ttl: int = 60,
        logger=None
    ):
        self.db = db
        self.ca_cert = ca_cert
        self.responder_cert = responder_cert
        self.responder_key = responder_key
        self.cache_ttl = cache_ttl
        self.logger = logger

    def get_certificate_status(self, serial_hex: str) -> Tuple[str, Optional[str], Optional[str]]:
        """Get certificate status from database"""
        cert = self.db.get_certificate_by_serial(serial_hex.upper())

        if not cert:
            return 'unknown', None, None

        if cert['status'] == 'revoked':
            return 'revoked', cert.get('revocation_date'), cert.get('revocation_reason')

        return 'good', None, None

    def _generate_nonce(self) -> str:
        """Generate a random nonce (16 bytes as hex)"""
        return os.urandom(16).hex()

    def handle_json_request(self, serial_hex: str, client_ip: str = 'unknown') -> dict:
        """Handle JSON request and return status"""
        import time
        start_time = time.time()

        status, revocation_date, revocation_reason = self.get_certificate_status(serial_hex)

        elapsed_ms = (time.time() - start_time) * 1000
        nonce = self._generate_nonce()

        if self.logger:
            self.logger.info(
                f"[OCSP] {client_ip} | Serial: {serial_hex} | "
                f"Status: {status} | Nonce: {nonce[:8]}... | Time: {elapsed_ms:.2f}ms"
            )

        return {
            'serial': serial_hex,
            'status': status,
            'revocation_date': revocation_date,
            'revocation_reason': revocation_reason,
            'nonce': nonce,
            'processed_at': datetime.now(timezone.utc).isoformat()
        }