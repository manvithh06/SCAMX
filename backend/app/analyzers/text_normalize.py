"""Text normalisation shared by training and inference.

This lives in the backend package, not under `ml/`, for a concrete reason: the
fitted `TfidfVectorizer` is persisted with `preprocessor=normalize_message`, and
pickle stores that by *module path*. Keeping the function here means the backend
can load the artifact without depending on the `ml/` tree at runtime, while the
training scripts import it from here - exactly the arrangement used for
`url_features`, and for the same reason: one definition, zero drift.
"""
from __future__ import annotations

import re

_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)\+?\d[\d\s.\-()]{7,18}\d(?!\d)")
_MONEY_RE = re.compile(r"(?i)(?:₹|\brs\.?\b|\binr\b)\s?[\d,]+(?:\.\d{1,2})?")
_NUM_RE = re.compile(r"\d+")
_WS_RE = re.compile(r"\s+")


def normalize_message(text: str) -> str:
    """Replace high-cardinality tokens with class placeholders.

    Without this, TF-IDF wastes capacity on one-off URLs, phone numbers and
    amounts, and the model learns specific strings instead of the *shape* of a
    scam. Collapsing them to `__url__`, `__phone__`, `__money__` keeps the
    structural signal ("a link plus an amount plus a deadline") and discards the
    noise.
    """
    if not text:
        return ""
    lowered = str(text).lower()
    lowered = _URL_RE.sub(" __url__ ", lowered)
    lowered = _EMAIL_RE.sub(" __email__ ", lowered)
    lowered = _MONEY_RE.sub(" __money__ ", lowered)
    lowered = _PHONE_RE.sub(" __phone__ ", lowered)
    lowered = _NUM_RE.sub(" __num__ ", lowered)
    return _WS_RE.sub(" ", lowered).strip()
