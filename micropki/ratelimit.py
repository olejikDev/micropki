"""Rate limiting for HTTP servers"""

import time
from collections import defaultdict
from threading import Lock
from typing import Dict, Tuple


class TokenBucket:
    """Token bucket rate limiter"""

    def __init__(self, rate: float, capacity: int):
        """
        Args:
            rate: Tokens added per second
            capacity: Maximum tokens in bucket
        """
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.last_refill = time.time()
        self.lock = Lock()

    def allow(self) -> bool:
        """Check if a request is allowed"""
        with self.lock:
            now = time.time()
            # Calculate tokens to add
            elapsed = now - self.last_refill
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_refill = now

            if self.tokens >= 1:
                self.tokens -= 1
                return True
            return False

    def get_retry_after(self) -> int:
        """Get seconds until next token is available"""
        with self.lock:
            if self.tokens >= 1:
                return 0
            # Time to get one token
            return int((1 - self.tokens) / self.rate) + 1


class RateLimiter:
    """Per-client IP rate limiter"""

    def __init__(self, rate: float, burst: int = 10):
        """
        Args:
            rate: Requests per second per client
            burst: Maximum burst size
        """
        self.rate = rate
        self.burst = burst
        self.buckets: Dict[str, TokenBucket] = {}
        self.lock = Lock()
        self.enabled = rate > 0

    def is_allowed(self, client_ip: str) -> Tuple[bool, int]:
        """
        Check if request from client IP is allowed

        Returns:
            (allowed, retry_after_seconds)
        """
        if not self.enabled:
            return True, 0

        with self.lock:
            if client_ip not in self.buckets:
                self.buckets[client_ip] = TokenBucket(self.rate, self.burst)

            bucket = self.buckets[client_ip]
            allowed = bucket.allow()
            retry_after = bucket.get_retry_after() if not allowed else 0

            return allowed, retry_after

    def cleanup(self, max_age: int = 3600):
        """Remove old buckets (called periodically)"""
        # This is a simplified cleanup - in production you'd track last access time
        pass