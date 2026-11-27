"""URL feature extraction."""
from __future__ import annotations

import pytest

from app.analyzers.url_features import (
    FEATURE_NAMES,
    extract_features,
    normalize_url,
    shannon_entropy,
)


def test_feature_vector_matches_declared_schema():
    """The vector length is part of the trained model's contract."""
    features = extract_features("https://example.com/path")
    assert len(features.to_vector()) == len(FEATURE_NAMES)


@pytest.mark.parametrize(
    "raw,expected_domain",
    [
        ("https://www.sbi.co.in/web/personal", "sbi.co.in"),
        ("sbi.co.in", "sbi.co.in"),
        ("http://a.b.c.example.co.uk/x", "example.co.uk"),
        ("https://secure.icicibank.com.verify.xyz/", "verify.xyz"),
    ],
)
def test_registered_domain_uses_public_suffix_list(raw, expected_domain):
    """The registrable domain, not the leftmost label, identifies the owner."""
    assert extract_features(raw).registered_domain == expected_domain


def test_missing_scheme_is_not_treated_as_https():
    """A bare hostname must never be silently upgraded into an HTTPS signal."""
    assert extract_features("example.com").has_https == 0
    assert extract_features("https://example.com").has_https == 1


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "http://", "https://", "not a url at all", "://missing"],
)
def test_unparseable_input_reports_failure_instead_of_raising(raw):
    assert extract_features(raw).parse_ok is False


@pytest.mark.parametrize(
    "raw",
    [
        "site.com:popUpHelpDetails('",   # from the real training corpus
        "http://a.com:abc/",
        "http://a.com:99999/",
        "http://[::1]:8080/x",
    ],
)
def test_malformed_port_does_not_raise(raw):
    """Regression: urlsplit().port raises lazily, long after urlsplit() returned."""
    features = extract_features(raw)
    assert features.parse_ok is True
    assert features.has_explicit_port == 1


def test_ip_host_detected():
    assert extract_features("http://192.168.1.50/login").has_ip_host == 1
    assert extract_features("http://example.com/login").has_ip_host == 0


def test_punycode_decoded_for_display():
    features = extract_features("https://xn--80ak6aa92e.com/")
    assert features.is_punycode == 1
    assert features.decoded_host != features.host


def test_keywords_found_through_percent_encoding():
    """Encoded keywords must still be seen, or filters are trivially bypassed."""
    encoded = extract_features("http://x.tk/%6c%6f%67%69%6e")
    assert "login" in encoded.matched_keywords


def test_embedded_url_flagged():
    assert extract_features("https://a.com/r?next=http://evil.tk").has_embedded_url == 1


def test_shortener_recognised():
    assert extract_features("https://bit.ly/3xYzQ").is_shortener == 1


def test_entropy_is_higher_for_random_hosts():
    assert shannon_entropy("aaaaaa") < shannon_entropy("x7fq2bz9")


def test_normalize_url_defaults_to_http():
    assert normalize_url("example.com").startswith("http://")
    assert normalize_url("https://example.com") == "https://example.com"
