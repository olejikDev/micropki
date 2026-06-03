"""Certificate Transparency (CT) simulation log"""

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any
import threading


class CTLog:
    """Simulated Certificate Transparency log (append-only text file)"""

    def __init__(self, audit_dir: Path, logger=None):
        self.audit_dir = Path(audit_dir)
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self.ct_log_file = self.audit_dir / 'ct.log'
        self.lock = threading.Lock()
        self.logger = logger

    def add_entry(
            self,
            serial: str,
            subject: str,
            cert_pem: str,
            issuer: Optional[str] = None
    ) -> bool:
        """
        Add a certificate entry to the CT log

        Args:
            serial: Certificate serial number (hex)
            subject: Subject DN
            cert_pem: PEM-encoded certificate
            issuer: Issuer DN (optional)

        Returns:
            True if added successfully
        """
        # Calculate SHA-256 fingerprint
        fingerprint = hashlib.sha256(cert_pem.encode()).hexdigest()

        # Create log entry
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "serial": serial,
            "subject": subject,
            "fingerprint": fingerprint,
            "issuer": issuer or "unknown"
        }

        # Format as tab-separated for easy grepping
        line = f"{entry['timestamp']}\t{entry['serial']}\t{entry['subject']}\t{entry['fingerprint']}\t{entry['issuer']}\n"

        with self.lock:
            with open(self.ct_log_file, 'a') as f:
                f.write(line)

        if self.logger:
            self.logger.info(f"[CT] Added entry for certificate {serial}")

        return True

    def contains(self, serial: str) -> bool:
        """Check if certificate with given serial is in the log"""
        if not self.ct_log_file.exists():
            return False

        with self.lock:
            with open(self.ct_log_file, 'r') as f:
                for line in f:
                    parts = line.strip().split('\t')
                    if len(parts) >= 2 and parts[1] == serial:
                        return True
        return False

    def get_entry(self, serial: str) -> Optional[Dict[str, str]]:
        """Get log entry for a certificate by serial"""
        if not self.ct_log_file.exists():
            return None

        with self.lock:
            with open(self.ct_log_file, 'r') as f:
                for line in f:
                    parts = line.strip().split('\t')
                    if len(parts) >= 5 and parts[1] == serial:
                        return {
                            'timestamp': parts[0],
                            'serial': parts[1],
                            'subject': parts[2],
                            'fingerprint': parts[3],
                            'issuer': parts[4]
                        }
        return None

    def get_all_entries(self) -> List[Dict[str, str]]:
        """Get all entries in the CT log"""
        entries = []

        if not self.ct_log_file.exists():
            return entries

        with self.lock:
            with open(self.ct_log_file, 'r') as f:
                for line in f:
                    parts = line.strip().split('\t')
                    if len(parts) >= 5:
                        entries.append({
                            'timestamp': parts[0],
                            'serial': parts[1],
                            'subject': parts[2],
                            'fingerprint': parts[3],
                            'issuer': parts[4]
                        })
        return entries

    def verify(self, serial: str, cert_pem: str) -> bool:
        """
        Verify that a certificate is correctly logged

        Args:
            serial: Certificate serial number
            cert_pem: PEM-encoded certificate

        Returns:
            True if certificate is in log with matching fingerprint
        """
        entry = self.get_entry(serial)
        if not entry:
            return False

        # Verify fingerprint
        fingerprint = hashlib.sha256(cert_pem.encode()).hexdigest()
        return entry['fingerprint'] == fingerprint

    def get_statistics(self) -> Dict[str, Any]:
        """Get CT log statistics"""
        entries = self.get_all_entries()

        return {
            'total_entries': len(entries),
            'log_file': str(self.ct_log_file),
            'first_entry': entries[0]['timestamp'] if entries else None,
            'last_entry': entries[-1]['timestamp'] if entries else None
        }