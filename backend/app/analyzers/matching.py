"""Negation-aware pattern matching.

Some cues reverse meaning when negated. "Share your OTP to confirm" is a
credential request; "Do not share this OTP with anyone" is the standard warning
that *genuine* OTP messages carry. Matching the bare keyword treats them
identically and produces exactly the false positive users lose trust over.

Only patterns explicitly marked negation-sensitive are filtered this way.
Applying it everywhere would be wrong: "if you do not pay Rs 500 your account
will be blocked" is still a payment demand.
"""
from __future__ import annotations

import re

# Negation cues, searched in a short window immediately before a match.
_NEGATION_RE = re.compile(
    r"(?:\b(?:do|does|did|will|would|should|can|could|must)\s+n[o']?t\b"
    r"|\bdon'?t\b|\bdoesn'?t\b|\bwon'?t\b|\bcan'?t\b|\bshouldn'?t\b"
    r"|\bnever\b|\bno\s+need\s+to\b|\bavoid\b|\bnot\b)"
    r"(?:\s+\w+){0,3}\s*$",
    re.IGNORECASE,
)

# Hindi and romanised-Hindi negators, which come *before* the verb they negate
# ("न बताएं", "mat batao"). Matched against the end of the preceding window.
_INDIC_NEGATION_BEFORE_RE = re.compile(
    r"(?:(?:^|\s)(?:न|ना|मत|नहीं)|\b(?:na|mat|nahi|naa)\b)\s*$",
    re.IGNORECASE,
)

# Negation that *follows* the matched cue: Hindi "शेयर न करें", romanised
# "share mat karo", and the Kannada negative-imperative suffix "-ಬೇಡ".
_NEGATION_AFTER_RE = re.compile(
    r"^(?:\s*(?:न|ना|मत|नहीं)(?:\s|$|[।.,!])|\s*\b(?:na|mat|nahi)\b|ಬೇಡ)",
    re.IGNORECASE,
)

# How far back to look for a negation. Wide enough for "do not ever share",
# narrow enough not to reach into a previous sentence.
_WINDOW = 28


def is_negated(text: str, match_start: int, match_end: int | None = None) -> bool:
    """True when a negation cue immediately precedes `match_start`, or - for
    languages that negate after the verb - immediately follows `match_end`."""
    window_start = max(0, match_start - _WINDOW)
    preceding = text[window_start:match_start]
    # Never look across a sentence boundary (including the Hindi danda).
    for boundary in (". ", "! ", "? ", "\n", "।"):
        idx = preceding.rfind(boundary)
        if idx != -1:
            preceding = preceding[idx + len(boundary) :]
    if _NEGATION_RE.search(preceding) or _INDIC_NEGATION_BEFORE_RE.search(preceding):
        return True
    if match_end is not None:
        following = text[match_end : match_end + 12]
        if _NEGATION_AFTER_RE.match(following):
            return True
    return False


def search(
    pattern: re.Pattern[str], text: str, negation_sensitive: bool = False
) -> re.Match[str] | None:
    """First match of `pattern`, skipping negated ones when asked."""
    if not negation_sensitive:
        return pattern.search(text)
    for match in pattern.finditer(text):
        if not is_negated(text, match.start(), match.end()):
            return match
    return None


def count_matches(
    patterns: tuple[re.Pattern[str], ...], text: str, negation_sensitive: bool = False
) -> int:
    """Number of patterns with at least one non-negated match."""
    return sum(1 for p in patterns if search(p, text, negation_sensitive) is not None)
