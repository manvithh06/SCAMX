"""Shared API dependencies."""
from __future__ import annotations

from fastapi import Request

from app.core.config import get_settings
from app.core.errors import PayloadTooLargeError, UnsupportedMediaError


async def read_limited_upload(
    request: Request, upload, allowed_types: frozenset[str]
) -> bytes:
    """Read an UploadFile with a hard size ceiling.

    Reads in chunks and aborts as soon as the limit is exceeded, so an oversized
    upload is never fully buffered in memory. The declared content type is
    checked first, but the real format check happens in the analyzer - a client
    can claim anything.
    """
    settings = get_settings()
    declared = (upload.content_type or "").lower().split(";")[0].strip()
    if declared and declared not in allowed_types:
        raise UnsupportedMediaError(
            f"Content type '{declared}' is not accepted here. "
            f"Allowed: {', '.join(sorted(allowed_types))}."
        )

    limit = settings.max_upload_bytes
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise PayloadTooLargeError(
                f"Upload exceeds the {limit // 1024 // 1024} MiB limit."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def client_fingerprint(request: Request) -> str:
    """Coarse, non-identifying client key for abuse control.

    Hashed before storage (see `extractors.hash_identifier`). Used only to
    rate-limit and deduplicate community reports.
    """
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
