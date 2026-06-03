"""Audit logging with hash chain integrity"""

import json
import hashlib
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional, Dict, Any, List
import threading


class AuditLogger:
    """Audit logger with SHA-256 hash chain integrity"""

    def __init__(self, audit_dir: Path, logger=None):
        self.audit_dir = Path(audit_dir)
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.audit_dir / 'audit.log'
        self.chain_file = self.audit_dir / 'chain.dat'
        self.lock = threading.Lock()
        self.logger = logger

        # Initialize if files don't exist
        self._init_log()

    def _init_log(self):
        """Initialize audit log if it doesn't exist"""
        if not self.log_file.exists():
            # Create first entry with prev_hash = all zeros
            first_entry = self._create_entry(
                level="AUDIT",
                operation="audit_init",
                status="success",
                message="Audit log initialized",
                metadata={}
            )
            with self.lock:
                with open(self.log_file, 'w') as f:
                    f.write(json.dumps(first_entry) + '\n')
                with open(self.chain_file, 'w') as f:
                    f.write(first_entry['integrity']['hash'])

    def _get_prev_hash(self) -> str:
        """Get the hash of the last log entry"""
        if not self.chain_file.exists():
            return '0' * 64
        with open(self.chain_file, 'r') as f:
            content = f.read().strip()
            if content:
                return content
            return '0' * 64

    def _update_chain(self, new_hash: str):
        """Update the chain file with the new hash"""
        with open(self.chain_file, 'w') as f:
            f.write(new_hash)

    def _create_entry(
        self,
        level: str,
        operation: str,
        status: str,
        message: str,
        metadata: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Create a new audit log entry with hash chain"""
        prev_hash = self._get_prev_hash()

        # Create entry without hash
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec='microseconds'),
            "level": level,
            "operation": operation,
            "status": status,
            "message": message,
            "metadata": metadata,
            "integrity": {
                "prev_hash": prev_hash
            }
        }

        # Calculate hash of the entry (excluding integrity.hash itself)
        entry_copy = entry.copy()
        if 'hash' in entry_copy['integrity']:
            del entry_copy['integrity']['hash']
        canonical_json = json.dumps(entry_copy, sort_keys=True, separators=(',', ':'))
        entry_hash = hashlib.sha256(canonical_json.encode()).hexdigest()

        entry['integrity']['hash'] = entry_hash

        return entry

    def log(self, level: str, operation: str, status: str, message: str, metadata: Dict[str, Any] = None):
        """Write an audit log entry"""
        if metadata is None:
            metadata = {}

        entry = self._create_entry(level, operation, status, message, metadata)

        with self.lock:
            with open(self.log_file, 'a') as f:
                f.write(json.dumps(entry) + '\n')
            self._update_chain(entry['integrity']['hash'])

        if self.logger:
            self.logger.info(f"[AUDIT] {operation} - {status} - {message}")

    def audit(self, operation: str, status: str, message: str, metadata: Dict[str, Any] = None):
        """Log an AUDIT level event"""
        self.log("AUDIT", operation, status, message, metadata)

    def query(
        self,
        from_time: Optional[str] = None,
        to_time: Optional[str] = None,
        level: Optional[str] = None,
        operation: Optional[str] = None,
        serial: Optional[str] = None,
        limit: int = 1000
    ) -> List[Dict[str, Any]]:
        """Query audit logs with filters"""
        entries = []

        if not self.log_file.exists():
            return entries

        with open(self.log_file, 'r') as f:
            for line in f:
                if len(entries) >= limit:
                    break
                try:
                    entry = json.loads(line.strip())

                    # Apply filters
                    if from_time and entry['timestamp'] < from_time:
                        continue
                    if to_time and entry['timestamp'] > to_time:
                        continue
                    if level and entry['level'] != level:
                        continue
                    if operation and entry['operation'] != operation:
                        continue
                    if serial:
                        meta_serial = entry.get('metadata', {}).get('serial')
                        if meta_serial != serial:
                            continue

                    entries.append(entry)
                except json.JSONDecodeError:
                    continue

        return entries

    def verify(self) -> tuple:
        """Verify the integrity of the entire audit log"""
        if not self.log_file.exists():
            return True, None

        prev_hash = '0' * 64
        index = 0

        with open(self.log_file, 'r') as f:
            for line_num, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue

                try:
                    entry = json.loads(line)

                    # Get stored hash and prev_hash
                    stored_prev_hash = entry.get('integrity', {}).get('prev_hash', '')
                    stored_hash = entry.get('integrity', {}).get('hash', '')

                    # Check prev_hash matches
                    if stored_prev_hash != prev_hash:
                        return False, line_num

                    # Recalculate hash
                    entry_copy = json.loads(line)
                    if 'integrity' in entry_copy and 'hash' in entry_copy['integrity']:
                        del entry_copy['integrity']['hash']
                    canonical_json = json.dumps(entry_copy, sort_keys=True, separators=(',', ':'))
                    computed_hash = hashlib.sha256(canonical_json.encode()).hexdigest()

                    if computed_hash != stored_hash:
                        return False, line_num

                    prev_hash = stored_hash
                    index += 1

                except (json.JSONDecodeError, KeyError) as e:
                    return False, line_num

        # Check chain file consistency
        if self.chain_file.exists():
            with open(self.chain_file, 'r') as f:
                stored_hash = f.read().strip()
                if stored_hash != prev_hash:
                    return False, index - 1

        return True, None

    def get_statistics(self) -> Dict[str, Any]:
        """Get audit log statistics"""
        stats = {
            'total_entries': 0,
            'by_operation': {},
            'by_level': {},
            'by_status': {}
        }

        if not self.log_file.exists():
            return stats

        with open(self.log_file, 'r') as f:
            for line in f:
                try:
                    entry = json.loads(line.strip())
                    stats['total_entries'] += 1

                    op = entry.get('operation', 'unknown')
                    stats['by_operation'][op] = stats['by_operation'].get(op, 0) + 1

                    level = entry.get('level', 'unknown')
                    stats['by_level'][level] = stats['by_level'].get(level, 0) + 1

                    status = entry.get('status', 'unknown')
                    stats['by_status'][status] = stats['by_status'].get(status, 0) + 1

                except json.JSONDecodeError:
                    continue

        return stats

    def rotate(self, max_size_mb: int = 10, backup_count: int = 5):
        """Rotate audit log if it exceeds max size"""
        if not self.log_file.exists():
            return

        size_mb = self.log_file.stat().st_size / (1024 * 1024)
        if size_mb >= max_size_mb:
            # Rotate files
            for i in range(backup_count - 1, 0, -1):
                old = self.log_file.with_suffix(f'.log.{i}')
                new = self.log_file.with_suffix(f'.log.{i+1}')
                if old.exists():
                    old.rename(new)

            # Rename current log
            self.log_file.rename(self.log_file.with_suffix('.log.1'))

            # Create new log with chain continuity
            last_hash = self._get_prev_hash()
            self._init_log()

            # Update chain file with continuity
            with open(self.chain_file, 'w') as f:
                f.write(last_hash)

            if self.logger:
                self.logger.info(f"Audit log rotated (size: {size_mb:.2f}MB)")

    def detect_anomalies(self, threshold: int = 10, hours: int = 1) -> Dict[str, Any]:
        """
        Detect anomalies in audit log

        Args:
            threshold: Maximum events per hour before warning
            hours: Time window in hours

        Returns:
            Dictionary with anomaly detection results
        """
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

        events = {}
        serials = set()

        if not self.log_file.exists():
            return {
                'anomalies_detected': False,
                'anomalies': [],
                'statistics': {},
                'unique_serials': 0,
                'window_hours': hours
            }

        with open(self.log_file, 'r') as f:
            for line in f:
                try:
                    entry = json.loads(line.strip())
                    ts = datetime.fromisoformat(entry['timestamp'])
                    if ts < cutoff:
                        continue

                    op = entry.get('operation', 'unknown')
                    events[op] = events.get(op, 0) + 1

                    if entry.get('metadata', {}).get('serial'):
                        serials.add(entry['metadata']['serial'])

                except:
                    continue

        anomalies = []

        # Check for high frequency events
        for op, count in events.items():
            if count > threshold:
                anomalies.append({
                    'type': 'high_frequency',
                    'operation': op,
                    'count': count,
                    'threshold': threshold,
                    'hours': hours
                })

        return {
            'anomalies_detected': len(anomalies) > 0,
            'anomalies': anomalies,
            'statistics': events,
            'unique_serials': len(serials),
            'window_hours': hours
        }