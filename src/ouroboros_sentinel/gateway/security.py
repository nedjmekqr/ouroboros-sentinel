"""Webhook HMAC verification, API key auth, and per-IP rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from typing import Dict, Tuple


def verify_github_webhook_signature(
    payload_bytes: bytes, signature_header: str, secret: str
) -> bool:
    """Verify GitHub's `X-Hub-Signature-256` header in constant time."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = (
        "sha256="
        + hmac.new(
            secret.encode("utf-8"), payload_bytes, hashlib.sha256
        ).hexdigest()
    )
    return hmac.compare_digest(expected, signature_header.strip())


def verify_api_key(provided_key: str, expected_key: str) -> bool:
    """Verify X-API-Key or Bearer token in constant time."""
    if not expected_key:
        return True
    if not provided_key:
        return False
    token = provided_key.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    return hmac.compare_digest(token, expected_key)


class TokenBucketRateLimiter:
    """Thread-safe per-client-IP token bucket rate limiter."""

    def __init__(self, requests_per_minute: int = 120) -> None:
        self.capacity = max(1, requests_per_minute)
        self.refill_per_sec = self.capacity / 60.0
        self._buckets: Dict[str, Tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, client_ip: str) -> Tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(client_ip, (float(self.capacity), now))
            elapsed = max(0.0, now - last)
            tokens = min(float(self.capacity), tokens + elapsed * self.refill_per_sec)
            if tokens >= 1.0:
                self._buckets[client_ip] = (tokens - 1.0, now)
                return True, 0
            retry_after = max(1, int((1.0 - tokens) / self.refill_per_sec) + 1)
            self._buckets[client_ip] = (tokens, now)
            return False, retry_after
