"""Unique serial number generator for certificates"""

import os
import time
import threading
from typing import Optional
from pathlib import Path


class SerialNumberGenerator:
    """
    Generates unique serial numbers for certificates

    Format: 64-bit composite number
    - High 32 bits: Unix timestamp (seconds) or counter from DB
    - Low 32 bits: CSPRNG random value
    """

    def __init__(self, db=None):
        """
        Initialize serial number generator

        Args:
            db: Optional database connection for persistent counter
        """
        self.db = db
        self._counter = 0
        self._lock = threading.Lock()

    def generate(self) -> int:
        """
        Generate a unique serial number

        Returns:
            Positive integer serial number
        """
        with self._lock:
            # Method 1: Use database counter for guaranteed uniqueness
            if self.db:
                return self._generate_with_counter()

            # Method 2: Use timestamp + random (fallback)
            return self._generate_with_timestamp()

    def _generate_with_counter(self) -> int:
        """Generate serial using database counter (recommended)"""
        try:
            # Get and increment counter from database
            with self.db._get_connection() as conn:
                # Create counter table if not exists
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS serial_counter (
                        id INTEGER PRIMARY KEY,
                        counter INTEGER NOT NULL
                    )
                """)

                # Initialize counter if empty
                cursor = conn.execute("SELECT counter FROM serial_counter WHERE id = 1")
                row = cursor.fetchone()

                if row:
                    counter = row[0] + 1
                    conn.execute(
                        "UPDATE serial_counter SET counter = ? WHERE id = 1",
                        (counter,)
                    )
                else:
                    counter = 1
                    conn.execute(
                        "INSERT INTO serial_counter (id, counter) VALUES (1, 1)"
                    )

                conn.commit()

                # Generate serial: counter (48 bits) + random (16 bits)
                random_part = int.from_bytes(os.urandom(2), 'big')
                serial = (counter << 16) | random_part

                return serial

        except Exception as e:
            # Fallback to timestamp method on error
            return self._generate_with_timestamp()

    def _generate_with_timestamp(self) -> int:
        """Generate serial using timestamp + random (fallback)"""
        # High 32 bits: Unix timestamp
        timestamp = int(time.time()) & 0xFFFFFFFF

        # Low 32 bits: random
        random_part = int.from_bytes(os.urandom(4), 'big')

        serial = (timestamp << 32) | random_part
        return serial

    def to_hex(self, serial: int) -> str:
        """
        Convert serial number to hexadecimal string

        Args:
            serial: Integer serial number

        Returns:
            Hexadecimal string (uppercase, without 0x prefix)
        """
        return format(serial, 'X').upper()

    def from_hex(self, hex_str: str) -> int:
        """
        Convert hexadecimal string to serial number

        Args:
            hex_str: Hexadecimal string

        Returns:
            Integer serial number
        """
        return int(hex_str, 16)


# Global instance for backward compatibility
_serial_generator = None


def get_serial_generator(db=None) -> SerialNumberGenerator:
    """Get or create global serial generator instance"""
    global _serial_generator
    if _serial_generator is None or (_serial_generator.db is None and db is not None):
        _serial_generator = SerialNumberGenerator(db)
    return _serial_generator


def generate_serial() -> int:
    """Generate a serial number (backward compatible function)"""
    return get_serial_generator().generate()


def generate_serial_hex() -> str:
    """Generate serial number as hex string"""
    serial = generate_serial()
    return get_serial_generator().to_hex(serial)