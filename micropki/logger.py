"""Logging configuration for MicroPKI."""

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional


class MicroPKILogger:
    """Custom logger for MicroPKI with file/stderr output."""

    def __init__(self, log_file: Optional[str] = None):
        """Initialize logger with optional file output."""
        self.logger = logging.getLogger('micropki')
        self.logger.setLevel(logging.INFO)

        # Clear any existing handlers
        self.logger.handlers.clear()

        # Create formatter
        formatter = logging.Formatter(
            '%(asctime)s.%(msecs)03d - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )

        # Add stderr handler (always present)
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setFormatter(formatter)
        self.logger.addHandler(stderr_handler)

        # Add file handler if specified
        if log_file:
            try:
                log_path = Path(log_file)
                log_path.parent.mkdir(parents=True, exist_ok=True)
                file_handler = logging.FileHandler(log_file, encoding='utf-8')
                file_handler.setFormatter(formatter)
                self.logger.addHandler(file_handler)
            except Exception as e:
                self.logger.error(f"Failed to create log file {log_file}: {e}")
                raise

        self._redacted_passwords = set()

    def info(self, message: str):
        """Log info level message."""
        self.logger.info(self._redact_sensitive(message))

    def warning(self, message: str):
        """Log warning level message."""
        self.logger.warning(self._redact_sensitive(message))

    def error(self, message: str):
        """Log error level message."""
        self.logger.error(self._redact_sensitive(message))

    def _redact_sensitive(self, message: str) -> str:
        """Redact sensitive information from log messages."""
        # Never log passphrases or private keys
        if 'passphrase' in message.lower():
            # Generic redaction without exposing the actual passphrase
            import re
            return re.sub(r'passphrase[:\s]*\S+', 'passphrase=***REDACTED***', message, flags=re.IGNORECASE)
        return message

    def set_passphrase_for_redaction(self, passphrase: bytes):
        """Add passphrase to redaction list (not actually stored, just placeholder)."""
        # We don't store the actual passphrase, just mark that we have one
        pass