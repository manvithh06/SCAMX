"""Extraction of structured indicators from untrusted free text.

Everything in here treats its input as hostile data: it is only ever scanned
with regexes and never evaluated, rendered or fetched.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from app.analyzers.url_features import normalize_url

# Matches http(s):// URLs and bare `www.`/domain-ish tokens. Deliberately
# permissive at the edges because scam messages mangle URLs on purpose; the
# URL feature extractor validates properly afterwards.
_URL_RE = re.compile(
    r"""(?xi)
    \b(
        (?:https?://|www\.)[^\s<>"'\]\),]{2,}
        |
        (?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+
        (?:com|net|org|in|co|io|xyz|top|tk|ml|ga|cf|gq|info|biz|online|site|
           shop|store|live|link|click|app|dev|me|ru|cn|uk|us|org\.in|co\.in|
           gov\.in|ac\.in|net\.in|firm\.in|gen\.in|ind\.in|work|buzz|icu|sbs|
           cyou|rest|fit|monster|quest|zip|mov|bid|loan|win|men|date)
        (?:/[^\s<>"'\]\),]*)?
    )""",
)

# Phone candidates are matched loosely (digits plus common separators) and then
# validated by digit count in `_classify_phone`. Scam messages space numbers out
# in unpredictable ways, so a single rigid pattern misses too many.
_PHONE_CANDIDATE_RE = re.compile(
    r"(?<![\w])\+?\d(?:[\d\s.\-()]{7,18})\d(?![\w])",
)

_EMAIL_RE = re.compile(
    r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b",
)

# UPI virtual payment addresses, e.g. someone@okaxis. Distinct from email.
_UPI_RE = re.compile(
    r"(?i)\b[a-z0-9.\-_]{2,}@(?:paytm|ybl|ibl|axl|okaxis|oksbi|okhdfcbank|"
    r"okicici|upi|apl|abfspay|airtel|freecharge|jupiteraxis|fam|slc|naviaxis)\b",
)

# Currency amounts: Rs. 5,000 / INR 5000 / ₹5000
_AMOUNT_RE = re.compile(
    r"(?i)(?:₹|\brs\.?\b|\binr\b)\s?([\d,]+(?:\.\d{1,2})?)",
)

_WS_RE = re.compile(r"\s+")
_DIGIT_RUN_RE = re.compile(r"\d+")


@dataclass(slots=True)
class ExtractedText:
    urls: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    phones: tuple[str, ...] = ()
    emails: tuple[str, ...] = ()
    upi_ids: tuple[str, ...] = ()
    amounts: tuple[str, ...] = ()


def _dedupe(items: list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return tuple(out)


def _addressed_spans(text: str) -> tuple[tuple[int, int], ...]:
    """Spans of email addresses and UPI handles.

    Their domain part matches the URL pattern too, so URL extraction must skip
    them: `support@sbi-help.com` contains no link.
    """
    spans = [m.span() for m in _EMAIL_RE.finditer(text)]
    spans += [m.span() for m in _UPI_RE.finditer(text)]
    return tuple(spans)


def extract_urls(text: str) -> tuple[str, ...]:
    """Pull candidate URLs out of free text, trimming trailing punctuation."""
    if not text:
        return ()
    return tuple(u for u, _ in _url_matches(text))


def _url_matches(text: str) -> tuple[tuple[str, tuple[int, int]], ...]:
    """URL candidates paired with their character spans in `text`."""
    skip = _addressed_spans(text)
    found: list[tuple[str, tuple[int, int]]] = []
    seen: set[str] = set()
    for match in _URL_RE.finditer(text):
        start, end = match.span(1)
        if any(start < s_end and end > s_start for s_start, s_end in skip):
            continue
        candidate = match.group(1)
        trimmed = candidate.rstrip(".,;:!?)]}>'\"")
        if len(trimmed) < 4:
            continue
        if trimmed in seen:
            continue
        seen.add(trimmed)
        found.append((trimmed, (start, start + len(trimmed))))
    return tuple(found)


def _classify_phone(digits: str, had_plus: bool) -> str:
    """Validate a digit run as a dialable number, returning "" if implausible.

    Length and prefix rules keep OTPs, amounts, order IDs and timestamps out of
    the phone indicator set - a 6-digit OTP must never become a graph node.
    """
    n = len(digits)
    if n == 10 and digits[0] in "6789":            # Indian mobile
        return f"+91{digits}"
    if n == 12 and digits.startswith("91") and digits[2] in "6789":
        return f"+91{digits[2:]}"
    if n == 11 and digits.startswith("0") and digits[1] in "6789":
        return f"+91{digits[1:]}"
    if n == 11 and digits.startswith(("1800", "1900")):   # Indian toll-free
        return f"+{digits}"
    if n == 10 and digits.startswith(("1800", "1900")):
        return f"+{digits}"
    # Only trust other lengths when the author wrote an explicit country code.
    if had_plus and 11 <= n <= 15:
        return f"+{digits}"
    return ""


def extract_phones(text: str, exclude_spans: tuple[tuple[int, int], ...] = ()) -> tuple[str, ...]:
    """Extract dialable phone numbers, skipping any inside `exclude_spans`.

    `exclude_spans` carries the character ranges of already-identified URLs so
    that digits inside a path or query string are not mistaken for numbers.
    """
    if not text:
        return ()
    out: list[str] = []
    for match in _PHONE_CANDIDATE_RE.finditer(text):
        start, end = match.span()
        if any(start < ex_end and end > ex_start for ex_start, ex_end in exclude_spans):
            continue
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        normalized = _classify_phone(digits, raw.lstrip().startswith("+"))
        if normalized:
            out.append(normalized)
    return _dedupe(out)


def extract_emails(text: str) -> tuple[str, ...]:
    if not text:
        return ()
    # UPI handles also match the email shape; classify those separately.
    upi = set(u.lower() for u in _UPI_RE.findall(text))
    out = [
        m.group(0).lower()
        for m in _EMAIL_RE.finditer(text)
        if m.group(0).lower() not in upi
    ]
    return _dedupe(out)


def extract_upi_ids(text: str) -> tuple[str, ...]:
    if not text:
        return ()
    return _dedupe([m.group(0).lower() for m in _UPI_RE.finditer(text)])


def extract_amounts(text: str) -> tuple[str, ...]:
    if not text:
        return ()
    return _dedupe([m.group(0).strip() for m in _AMOUNT_RE.finditer(text)])


def normalize_phone(raw: str) -> str:
    """Reduce a phone number to a canonical E.164-ish form.

    Grouping matters more than strict correctness: the graph must link
    `+91 98765 43210` and `09876543210` to the same node.
    """
    digits = re.sub(r"\D", "", raw or "")
    if not digits:
        return ""
    return _classify_phone(digits, (raw or "").lstrip().startswith("+")) or f"+{digits}"


def extract_all(text: str) -> ExtractedText:
    """Run every extractor over one piece of text."""
    matches = _url_matches(text)
    urls = tuple(u for u, _ in matches)
    url_spans = tuple(span for _, span in matches)
    return ExtractedText(
        urls=urls,
        domains=_dedupe([d for d in (domain_of(u) for u in urls) if d]),
        phones=extract_phones(text, exclude_spans=url_spans),
        emails=extract_emails(text),
        upi_ids=extract_upi_ids(text),
        amounts=extract_amounts(text),
    )


def domain_of(url: str) -> str:
    """Registered domain for a URL string, or "" if it will not parse."""
    # Imported lazily to keep this module importable from the ML scripts, which
    # do not need the heavier tldextract path for pure text extraction.
    from app.analyzers.url_features import extract_features

    f = extract_features(url)
    return f.registered_domain if f.parse_ok else ""


def normalize_for_fingerprint(text: str) -> str:
    """Canonicalise a message so that templated variants collapse together.

    Scam campaigns reuse one template with the amount, name and link swapped.
    Folding digit runs and whitespace makes those variants share a fingerprint,
    which is what powers the `shares_fingerprint` graph edge.
    """
    lowered = (text or "").lower().strip()
    collapsed = _WS_RE.sub(" ", lowered)
    return _DIGIT_RUN_RE.sub("#", collapsed)


def fingerprint(text: str, salt: str) -> str:
    """Salted SHA-256 of the normalised text.

    Salted so that stored fingerprints cannot be used to confirm a guessed
    message by recomputing its hash offline.
    """
    normalized = normalize_for_fingerprint(text)
    return hashlib.sha256(f"{salt}:{normalized}".encode()).hexdigest()


def hash_identifier(value: str, salt: str) -> str:
    """One-way hash for coarse abuse control (e.g. reporter IP)."""
    return hashlib.sha256(f"{salt}:{(value or '').strip().lower()}".encode()).hexdigest()


def safe_preview(text: str, limit: int = 240) -> str:
    """Collapse to a single line and truncate, for history list display.

    Returns plain text only. The frontend renders it as text, never as markup.
    """
    collapsed = _WS_RE.sub(" ", (text or "").strip())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 1].rstrip() + "…"
