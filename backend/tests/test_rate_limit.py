"""The sliding-window rate limiter."""
from __future__ import annotations

import pytest

from app.core.rate_limit import SlidingWindowLimiter, parse_rate


@pytest.mark.parametrize(
    "spec,expected",
    [("30/minute", (30, 60)), ("5/second", (5, 1)), ("100/hour", (100, 3600)),
     ("2/day", (2, 86400)), ("10/m", (10, 60))],
)
def test_parse_rate(spec, expected):
    assert parse_rate(spec) == expected


@pytest.mark.parametrize("spec", ["", "abc", "10/fortnight", "10", "/minute"])
def test_parse_rate_rejects_nonsense(spec):
    with pytest.raises(ValueError):
        parse_rate(spec)


def test_requests_within_the_limit_are_allowed():
    limiter = SlidingWindowLimiter()
    for i in range(5):
        allowed, remaining, _ = limiter.check("b", "client", 5, 60)
        assert allowed is True
        assert remaining == 4 - i


def test_requests_over_the_limit_are_blocked_with_retry_after():
    limiter = SlidingWindowLimiter()
    for _ in range(3):
        limiter.check("b", "client", 3, 60)
    allowed, remaining, retry_after = limiter.check("b", "client", 3, 60)
    assert allowed is False
    assert remaining == 0
    assert retry_after > 0


def test_clients_are_limited_independently():
    limiter = SlidingWindowLimiter()
    for _ in range(3):
        limiter.check("b", "noisy", 3, 60)
    assert limiter.check("b", "noisy", 3, 60)[0] is False
    assert limiter.check("b", "quiet", 3, 60)[0] is True


def test_buckets_are_limited_independently():
    """Exhausting the scan budget must not block read endpoints."""
    limiter = SlidingWindowLimiter()
    for _ in range(3):
        limiter.check("scan", "client", 3, 60)
    assert limiter.check("scan", "client", 3, 60)[0] is False
    assert limiter.check("read", "client", 3, 60)[0] is True


def test_window_expiry_frees_capacity():
    limiter = SlidingWindowLimiter()
    # A zero-length window means every prior hit is already outside it.
    assert limiter.check("b", "c", 1, 0)[0] is True
    assert limiter.check("b", "c", 1, 0)[0] is True


def test_reset_clears_counters():
    limiter = SlidingWindowLimiter()
    limiter.check("b", "c", 1, 60)
    assert limiter.check("b", "c", 1, 60)[0] is False
    limiter.reset()
    assert limiter.check("b", "c", 1, 60)[0] is True
