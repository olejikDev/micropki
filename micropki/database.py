"""SQLite database handling for certificate storage"""

import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any
from contextlib import contextmanager


class CertificateDatabase:
    """SQLite database for certificate management"""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_schema()

    def _get_connection(self) -> sqlite3.Connection:
        """Get database connection with row factory"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self):
        """Initialize database schema if not exists"""
        with self._get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS certificates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    serial_hex TEXT UNIQUE NOT NULL,
                    subject TEXT NOT NULL,
                    issuer TEXT NOT NULL,
                    not_before TEXT NOT NULL,
                    not_after TEXT NOT NULL,
                    cert_pem TEXT NOT NULL,
                    status TEXT NOT NULL,
                    revocation_reason TEXT,
                    revocation_date TEXT,
                    created_at TEXT NOT NULL
                )
            """)

            # Create indexes for performance
            conn.execute("CREATE INDEX IF NOT EXISTS idx_serial_hex ON certificates(serial_hex)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_status ON certificates(status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_not_after ON certificates(not_after)")

            conn.commit()

    def insert_certificate(self, cert_data: Dict[str, Any]) -> int:
        """
        Insert a certificate into the database

        Args:
            cert_data: Dictionary with certificate fields

        Returns:
            Row ID of inserted record
        """
        with self._get_connection() as conn:
            cursor = conn.execute("""
                INSERT INTO certificates (
                    serial_hex, subject, issuer, not_before, not_after,
                    cert_pem, status, revocation_reason, revocation_date, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                cert_data['serial_hex'],
                cert_data['subject'],
                cert_data['issuer'],
                cert_data['not_before'],
                cert_data['not_after'],
                cert_data['cert_pem'],
                cert_data.get('status', 'valid'),
                cert_data.get('revocation_reason'),
                cert_data.get('revocation_date'),
                cert_data.get('created_at', datetime.now(timezone.utc).isoformat())
            ))
            conn.commit()
            return cursor.lastrowid

    def get_certificate_by_serial(self, serial_hex: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve certificate by serial number (hex)

        Args:
            serial_hex: Serial number in hexadecimal

        Returns:
            Certificate record as dict or None
        """
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM certificates WHERE serial_hex = ?",
                (serial_hex.upper(),)
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def list_certificates(
        self,
        status: Optional[str] = None,
        issuer: Optional[str] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Dict[str, Any]]:
        """
        List certificates with optional filters

        Args:
            status: Filter by status ('valid', 'revoked', 'expired')
            issuer: Filter by issuer DN
            limit: Maximum number of records
            offset: Offset for pagination

        Returns:
            List of certificate records
        """
        query = "SELECT * FROM certificates WHERE 1=1"
        params = []

        if status:
            query += " AND status = ?"
            params.append(status)

        if issuer:
            query += " AND issuer = ?"
            params.append(issuer)

        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._get_connection() as conn:
            cursor = conn.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

    def update_status(
        self,
        serial_hex: str,
        status: str,
        revocation_reason: Optional[str] = None
    ) -> bool:
        """
        Update certificate status (for revocation)

        Args:
            serial_hex: Serial number in hexadecimal
            status: New status ('valid', 'revoked', 'expired')
            revocation_reason: Reason for revocation

        Returns:
            True if updated, False if not found
        """
        with self._get_connection() as conn:
            cursor = conn.execute("""
                UPDATE certificates
                SET status = ?, revocation_reason = ?, revocation_date = ?
                WHERE serial_hex = ?
            """, (
                status,
                revocation_reason,
                datetime.now(timezone.utc).isoformat() if status == 'revoked' else None,
                serial_hex.upper()
            ))
            conn.commit()
            return cursor.rowcount > 0

    def get_revoked_certificates(self) -> List[Dict[str, Any]]:
        """
        Get all revoked certificates (for CRL generation)

        Returns:
            List of revoked certificate records
        """
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM certificates WHERE status = 'revoked'"
            )
            return [dict(row) for row in cursor.fetchall()]

    def update_expired_status(self) -> int:
        """
        Update status of expired certificates

        Returns:
            Number of certificates updated
        """
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.execute("""
                UPDATE certificates
                SET status = 'expired'
                WHERE status = 'valid' AND not_after < ?
            """, (now,))
            conn.commit()
            return cursor.rowcount

    def get_statistics(self) -> Dict[str, int]:
        """
        Get database statistics

        Returns:
            Dictionary with counts by status
        """
        with self._get_connection() as conn:
            cursor = conn.execute("""
                SELECT status, COUNT(*) as count
                FROM certificates
                GROUP BY status
            """)
            stats = {row['status']: row['count'] for row in cursor.fetchall()}

            # Add total
            stats['total'] = sum(stats.values())
            return stats