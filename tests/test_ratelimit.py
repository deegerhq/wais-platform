"""Tests for rate limiter."""

from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

from wais_platform.ratelimit import RateLimiter


def _mock_request(email=None, ip="127.0.0.1"):
    """Create a mock FastAPI request."""
    req = MagicMock()
    req.session = {"user_email": email} if email else {}
    req.headers = {"x-forwarded-for": ip}
    req.client.host = ip
    return req


class TestRateLimiter:
    def test_allows_under_limit(self):
        limiter = RateLimiter(max_requests=5, window_seconds=60)
        req = _mock_request(email="user@test.com")
        for _ in range(5):
            limiter.check(req)  # Should not raise

    def test_blocks_over_limit(self):
        limiter = RateLimiter(max_requests=3, window_seconds=60)
        req = _mock_request(email="user@test.com")
        for _ in range(3):
            limiter.check(req)
        with pytest.raises(HTTPException) as exc:
            limiter.check(req)
        assert exc.value.status_code == 429

    def test_keys_by_email(self):
        limiter = RateLimiter(max_requests=2, window_seconds=60)
        req1 = _mock_request(email="a@test.com")
        req2 = _mock_request(email="b@test.com")
        # Each user gets their own bucket
        limiter.check(req1)
        limiter.check(req1)
        limiter.check(req2)  # Different user, should work
        with pytest.raises(HTTPException):
            limiter.check(req1)  # a@test.com is over limit

    def test_keys_by_ip_when_no_session(self):
        limiter = RateLimiter(max_requests=2, window_seconds=60)
        req = _mock_request(ip="1.2.3.4")
        limiter.check(req)
        limiter.check(req)
        with pytest.raises(HTTPException):
            limiter.check(req)
