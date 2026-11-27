"""In-process rate limiting, as a FastAPI dependency.

Why not slowapi: its `@limiter.limit` decorator wraps the endpoint with a
function whose `__globals__` belong to slowapi's own module. Under
`from __future__ import annotations` every annotation is a string, so FastAPI
then cannot resolve `UploadFile` on any decorated upload endpoint and refuses to
build the route. A dependency composes correctly instead of wrapping, works
identically on every endpoint, and removes a dependency.

Scope: counters live in this process only. That is the right trade for a
single-container deployment and for protecting local CPU spent on OCR and model
inference. Behind multiple replicas this limits per replica - documented in
docs/DEPLOYMENT.md, where a shared-store limiter (or the proxy's own rate
limiting) is the correct answer.
"""
# NOTE: deliberately no `from __future__ import annotations` in this module.
# `RateLimit` is used as a dependency via an *instance*, and FastAPI resolves a
# callable instance's annotations against `__globals__`, which an instance does
# not have. String annotations would therefore leave `Request` unresolvable and
# break OpenAPI generation. Python 3.11 evaluates the builtin generics used
# below natively, so nothing here needs the future import.

import threading
import time
from collections import defaultdict, deque

from fastapi import Request

from app.core.config import get_settings


def parse_rate(spec: str) -> tuple[int, int]:
    """Parse a `"30/minute"` style spec into `(limit, window_seconds)`."""
    units = {
        "second": 1, "seconds": 1, "sec": 1, "s": 1,
        "minute": 60, "minutes": 60, "min": 60, "m": 60,
        "hour": 3600, "hours": 3600, "h": 3600,
        "day": 86400, "days": 86400, "d": 86400,
    }
    try:
        count, _, unit = spec.strip().partition("/")
        return int(count), units[unit.strip().lower()]
    except (ValueError, KeyError) as exc:
        raise ValueError(
            f"Invalid rate specification {spec!r}. Expected e.g. '30/minute'."
        ) from exc


class SlidingWindowLimiter:
    """Sliding-window counter per (bucket, client).

    A sliding window is used rather than a fixed window so a client cannot send
    2x the limit by straddling a window boundary.
    """

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_prune = 0.0

    def check(self, bucket: str, client: str, limit: int, window: int) -> tuple[bool, int, int]:
        """Record a hit. Returns `(allowed, remaining, retry_after_seconds)`."""
        now = time.monotonic()
        cutoff = now - window
        key = (bucket, client)

        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= cutoff:
                hits.popleft()

            if len(hits) >= limit:
                retry_after = max(1, int(hits[0] + window - now) + 1)
                return False, 0, retry_after

            hits.append(now)
            remaining = limit - len(hits)

            # Periodically drop idle buckets so memory does not grow without
            # bound across many distinct clients.
            if now - self._last_prune > 300:
                self._last_prune = now
                for k in [k for k, v in self._hits.items() if not v or v[-1] <= cutoff]:
                    del self._hits[k]

            return True, remaining, 0

    def reset(self) -> None:
        """Clear all counters. Used by tests."""
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()


def client_key(request: Request) -> str:
    """Identify the caller for limiting purposes.

    `X-Forwarded-For` is honoured because the documented deployment puts a
    reverse proxy in front. Behind an untrusted proxy this header is
    client-controlled, so it must not be used for anything but rate limiting.
    """
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


class RateLimit:
    """Dependency enforcing one named rate budget.

    Usage:
        @router.post("/url", dependencies=[Depends(scan_limit)])
    """

    def __init__(self, bucket: str, spec: str, reason: str) -> None:
        self.bucket = bucket
        self.spec = spec
        self.reason = reason
        self.limit, self.window = parse_rate(spec)

    async def __call__(self, request: Request) -> None:
        # Imported here to avoid a circular import at module load.
        from app.core.errors import ScamxError

        allowed, remaining, retry_after = limiter.check(
            self.bucket, client_key(request), self.limit, self.window
        )
        request.state.rate_limit_remaining = remaining
        request.state.rate_limit_total = self.limit

        if not allowed:
            class RateLimited(ScamxError):
                code = "rate_limited"
                status_code = 429

            raise RateLimited(
                f"Rate limit exceeded ({self.spec}). {self.reason} Retry in "
                f"{retry_after}s.",
                details={"limit": self.spec, "retry_after_seconds": retry_after},
            )


_settings = get_settings()
scan_limit = RateLimit(
    "scan",
    _settings.rate_limit_scan,
    "Scan endpoints are limited to protect the CPU shared by OCR and model inference.",
)
report_limit = RateLimit(
    "report",
    _settings.rate_limit_report,
    "Report submission is limited so one source cannot flood the moderation queue.",
)
default_limit = RateLimit(
    "default", _settings.rate_limit_default, "This endpoint is rate limited."
)
