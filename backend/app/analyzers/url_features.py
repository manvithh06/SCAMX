"""Canonical URL feature extraction.

This module is the single source of truth for URL features. The ML training
scripts in ``ml/training`` import it directly so that the features used to fit a
model are byte-for-byte the features used at inference time. Changing a feature
here therefore requires retraining; see ``FEATURE_SCHEMA_VERSION``.

Everything here is *passive*: no DNS lookup, no HTTP request. Given only a
string, these are all structural properties of the URL itself.
"""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import unquote, urlsplit

import tldextract

# Bump when the feature set changes in a way that invalidates trained models.
FEATURE_SCHEMA_VERSION = "1.0.0"

# Offline extractor: never fetches the public-suffix list at runtime, so feature
# extraction is deterministic and works without network access.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

# TLDs repeatedly over-represented in abuse reporting relative to their size.
# A suspicious TLD is a weak signal only - plenty of legitimate sites use them.
SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work",
        "click", "link", "country", "stream", "download", "racing", "win",
        "bid", "loan", "review", "men", "date", "faith", "cricket", "science",
        "party", "gdn", "kim", "rest", "fit", "surf", "cyou", "icu", "sbs",
        "buzz", "quest", "monster", "lol", "beauty", "hair", "skin",
    }
)

# Known URL shorteners. Their presence hides the real destination, which is
# relevant context - not evidence of malice.
URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
        "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "bl.ink",
        "lnkd.in", "t.ly", "shorte.st", "adf.ly", "bc.vc", "soo.gd", "s2r.co",
        "clicky.me", "budurl.me", "qps.ru", "v.gd", "x.co", "u.to", "shrtco.de",
    }
)

# Tokens that recur in credential-harvesting and payment-fraud URLs.
SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login", "signin", "sign-in", "logon", "verify", "verification", "validate",
    "secure", "security", "account", "update", "confirm", "confirmation",
    "password", "passwd", "credential", "authenticate", "auth", "unlock",
    "suspend", "suspended", "blocked", "restricted", "recover", "recovery",
    "reset", "billing", "invoice", "payment", "pay", "refund", "reward",
    "bonus", "prize", "winner", "lottery", "claim", "gift", "offer",
    "kyc", "pan", "aadhaar", "aadhar", "upi", "netbanking", "wallet",
    "customer", "support", "helpdesk", "service", "alert", "notice", "urgent",
    "expire", "expired", "limited", "webscr", "cmd", "dispatch", "parcel",
    "delivery", "courier", "shipment", "tracking", "redelivery", "customs",
)

# Characters that are legal in URLs but unusual in benign ones.
_SUSPICIOUS_CHARS = set("@!$^*()+={}[]|\\<>\"'`~")

_HEX_RUN = re.compile(r"[0-9a-f]{12,}", re.IGNORECASE)
# A syntactically valid hostname: dot-separated labels of letters, digits,
# hyphens and underscores (underscores appear in real-world hosts), each 1-63
# characters. Punycode labels (`xn--...`) match this too.
_VALID_HOST = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*$")
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


@dataclass(slots=True)
class UrlFeatures:
    """Numeric feature vector plus the parsed context behind it.

    Fields in ``FEATURE_NAMES`` form the model input; the string fields below
    them are context for the risk engine, explainer and UI.
    """

    # --- Length / size ---
    url_length: int = 0
    host_length: int = 0
    registered_domain_length: int = 0
    path_length: int = 0
    query_length: int = 0

    # --- Structure ---
    num_subdomains: int = 0
    num_dots: int = 0
    num_hyphens_host: int = 0
    num_digits_host: int = 0
    num_path_segments: int = 0
    num_query_params: int = 0
    tld_length: int = 0
    longest_host_token: int = 0

    # --- Ratios / entropy ---
    digit_ratio_host: float = 0.0
    host_entropy: float = 0.0

    # --- Binary / count flags ---
    has_ip_host: int = 0
    is_punycode: int = 0
    has_https: int = 0
    has_at_symbol: int = 0
    has_explicit_port: int = 0
    has_double_slash_in_path: int = 0
    is_shortener: int = 0
    suspicious_tld: int = 0
    num_suspicious_chars: int = 0
    num_encoded_chars: int = 0
    num_suspicious_keywords: int = 0
    keyword_in_subdomain: int = 0
    has_long_hex_run: int = 0
    has_embedded_url: int = 0

    # --- Parsed context (NOT model features) ---
    scheme: str = field(default="", metadata={"feature": False})
    host: str = field(default="", metadata={"feature": False})
    registered_domain: str = field(default="", metadata={"feature": False})
    subdomain: str = field(default="", metadata={"feature": False})
    suffix: str = field(default="", metadata={"feature": False})
    path: str = field(default="", metadata={"feature": False})
    decoded_host: str = field(default="", metadata={"feature": False})
    matched_keywords: tuple[str, ...] = field(default=(), metadata={"feature": False})
    parse_ok: bool = field(default=True, metadata={"feature": False})

    def to_vector(self) -> list[float]:
        d = asdict(self)
        return [float(d[name]) for name in FEATURE_NAMES]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["matched_keywords"] = list(self.matched_keywords)
        return d


# Order is part of the model contract. Append only; never reorder.
FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "host_length",
    "registered_domain_length",
    "path_length",
    "query_length",
    "num_subdomains",
    "num_dots",
    "num_hyphens_host",
    "num_digits_host",
    "num_path_segments",
    "num_query_params",
    "tld_length",
    "longest_host_token",
    "digit_ratio_host",
    "host_entropy",
    "has_ip_host",
    "is_punycode",
    "has_https",
    "has_at_symbol",
    "has_explicit_port",
    "has_double_slash_in_path",
    "is_shortener",
    "suspicious_tld",
    "num_suspicious_chars",
    "num_encoded_chars",
    "num_suspicious_keywords",
    "keyword_in_subdomain",
    "has_long_hex_run",
    "has_embedded_url",
)


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits/char. High values flag algorithmic hostnames."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def normalize_url(raw: str) -> str:
    """Add a scheme when missing so that `urlsplit` finds the host.

    Users paste bare hostnames constantly. We default to ``http://`` rather
    than ``https://`` so that a missing scheme is never silently upgraded into
    a "site uses HTTPS" signal.
    """
    candidate = (raw or "").strip().strip("<>\"'")
    if not candidate:
        return ""
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    return candidate


def _is_valid_host(host: str) -> bool:
    """Whether `host` is a plausible hostname or IP literal.

    Needed because prepending a scheme makes `urlsplit` accept almost anything:
    "not a url at all" becomes `http://not a url at all` and yields a "hostname"
    containing spaces. Without this check such input is reported as a
    successfully parsed URL instead of INSUFFICIENT_EVIDENCE.
    """
    if not host or len(host) > 253:
        return False
    if _is_ip_host(host):
        return True
    if not _VALID_HOST.match(host):
        return False
    # Require a dot, so a bare word is not accepted as a destination. `localhost`
    # is the one conventional exception.
    return "." in host or host == "localhost"


def _is_ip_host(host: str) -> bool:
    bare = host.strip("[]")
    try:
        ipaddress.ip_address(bare)
        return True
    except ValueError:
        return False


def extract_features(raw_url: str) -> UrlFeatures:
    """Extract the full feature set from a URL string.

    Never raises: an unparseable input yields ``parse_ok=False`` with whatever
    could be recovered, so callers can report INSUFFICIENT_EVIDENCE rather than
    a 500.
    """
    f = UrlFeatures()
    url = normalize_url(raw_url)
    if not url:
        f.parse_ok = False
        return f

    try:
        parts = urlsplit(url)
        # `.hostname` re-parses the netloc lazily and raises on malformed input,
        # so it must be inside the guard rather than relying on urlsplit alone.
        host = (parts.hostname or "").lower()
    except ValueError:
        f.parse_ok = False
        return f

    if not _is_valid_host(host):
        f.parse_ok = False
        f.host = host
        return f

    ext = _EXTRACT(host)
    netloc = parts.netloc.lower()
    path = parts.path or ""
    query = parts.query or ""

    f.scheme = (parts.scheme or "").lower()
    f.host = host
    f.suffix = ext.suffix
    f.subdomain = ext.subdomain
    f.registered_domain = ext.registered_domain or host
    f.path = path

    # Punycode: decode for display, and flag that encoding was used at all.
    f.is_punycode = int("xn--" in host)
    if f.is_punycode:
        try:
            f.decoded_host = host.encode("ascii").decode("idna")
        except (UnicodeError, UnicodeDecodeError):
            f.decoded_host = host
    else:
        f.decoded_host = host

    # --- Lengths ---
    f.url_length = len(url)
    f.host_length = len(host)
    f.registered_domain_length = len(f.registered_domain)
    f.path_length = len(path)
    f.query_length = len(query)
    f.tld_length = len(ext.suffix)

    # --- Structure ---
    f.num_dots = host.count(".")
    f.num_subdomains = len([p for p in ext.subdomain.split(".") if p]) if ext.subdomain else 0
    f.num_hyphens_host = host.count("-")
    digits = sum(ch.isdigit() for ch in host)
    f.num_digits_host = digits
    f.digit_ratio_host = round(digits / len(host), 4) if host else 0.0
    f.num_path_segments = len([s for s in path.split("/") if s])
    f.num_query_params = len([p for p in query.split("&") if p]) if query else 0

    host_tokens = [t for t in _TOKEN_SPLIT.split(host) if t]
    f.longest_host_token = max((len(t) for t in host_tokens), default=0)
    f.host_entropy = round(shannon_entropy(host.replace(".", "")), 4)

    # --- Flags ---
    f.has_ip_host = int(_is_ip_host(host))
    f.has_https = int(f.scheme == "https")
    f.has_at_symbol = int("@" in netloc or "@" in url.split("://", 1)[-1].split("/", 1)[0])
    # Same lazy-parse hazard as `.hostname`: a netloc like `host:popUp('`
    # raises here. A malformed port is itself worth noting.
    try:
        f.has_explicit_port = int(parts.port is not None)
    except ValueError:
        f.has_explicit_port = 1

    f.has_double_slash_in_path = int("//" in path)
    f.is_shortener = int(f.registered_domain in URL_SHORTENERS)
    f.suspicious_tld = int(ext.suffix.split(".")[-1] in SUSPICIOUS_TLDS if ext.suffix else 0)

    rest = url.split("://", 1)[-1]
    f.num_suspicious_chars = sum(1 for ch in rest if ch in _SUSPICIOUS_CHARS)
    f.num_encoded_chars = rest.count("%")

    # Keyword matching runs over the percent-decoded URL so that
    # `%6c%6f%67%69%6e` is still seen as "login".
    decoded = unquote(url).lower()
    matched = tuple(k for k in SUSPICIOUS_KEYWORDS if k in decoded)
    f.matched_keywords = matched
    f.num_suspicious_keywords = len(matched)
    f.keyword_in_subdomain = int(
        any(k in ext.subdomain.lower() for k in SUSPICIOUS_KEYWORDS) if ext.subdomain else 0
    )

    f.has_long_hex_run = int(bool(_HEX_RUN.search(path + query)))
    # A second scheme after the first indicates an open-redirect-style payload.
    f.has_embedded_url = int("http://" in rest or "https://" in rest)

    return f
