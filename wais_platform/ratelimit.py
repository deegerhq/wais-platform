"""Simple in-memory rate limiter for API endpoints."""

from __future__ import annotations

import time
from collections import defaultdict

from fastapi import HTTPException, Request


class RateLimiter:
    """Token-bucket rate limiter keyed by user email or IP.

    Args:
        max_requests: Maximum requests allowed in the window.
        window_seconds: Time window in seconds.
    """

    def __init__(self, max_requests: int = 30, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: dict[str, list[float]] = defaultdict(list)
        self._cleanup_counter = 0

    def _key(self, request: Request) -> str:
        """Derive rate limit key from user email or client IP."""
        email = request.session.get("user_email", "")
        if email:
            return f"user:{email}"
        forwarded = request.headers.get("x-forwarded-for", "")
        ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "unknown")
        return f"ip:{ip}"

    def check(self, request: Request) -> None:
        """Check rate limit. Raises HTTPException(429) if exceeded."""
        key = self._key(request)
        now = time.time()
        cutoff = now - self.window_seconds

        # Evict old entries for this key
        self._requests[key] = [t for t in self._requests[key] if t > cutoff]

        if len(self._requests[key]) >= self.max_requests:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded. Max {self.max_requests} requests per {self.window_seconds}s.",
            )

        self._requests[key].append(now)

        # Periodic cleanup: purge empty/stale keys every 200 checks
        self._cleanup_counter += 1
        if self._cleanup_counter >= 200:
            self._cleanup_counter = 0
            self._requests = defaultdict(
                list,
                {k: v for k, v in self._requests.items() if v and v[-1] > cutoff},
            )


# Shared instances for different endpoints
token_limiter = RateLimiter(max_requests=30, window_seconds=60)
vault_limiter = RateLimiter(max_requests=20, window_seconds=60)
