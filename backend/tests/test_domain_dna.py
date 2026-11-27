"""Brand impersonation and homoglyph detection."""
from __future__ import annotations

import pytest

from app.analyzers.domain_dna import (
    analyze_domain,
    fold_homoglyphs,
    load_brands,
    similarity,
)
from app.analyzers.url_features import extract_features


def _analyse(url: str):
    f = extract_features(url)
    return analyze_domain(f.host, f.registered_domain, f.suffix, f.subdomain, f.decoded_host)


def test_brand_reference_loads():
    assert len(load_brands()) > 10


@pytest.mark.parametrize(
    "url",
    ["https://www.sbi.co.in/", "https://onlinesbi.sbi/", "https://www.flipkart.com/"],
)
def test_official_domains_are_allowlisted_and_not_flagged(url):
    dna = _analyse(url)
    assert dna.is_allowlisted is True
    assert dna.impersonation_suspected is False


@pytest.mark.parametrize(
    "url,brand",
    [
        ("http://sbi-kyc-update.verify-login.tk/", "State Bank of India"),
        ("https://hdfcbamk.com/login", "HDFC Bank"),
        ("https://secure.icicibank.com.verify.xyz/", "ICICI Bank"),
        ("https://paytm-cashback.xyz/claim", "Paytm"),
    ],
)
def test_brand_token_in_untrusted_host_is_flagged(url, brand):
    """A brand name in a host whose registrable domain is not the brand's."""
    dna = _analyse(url)
    assert dna.impersonation_suspected is True
    assert brand in {m.brand for m in dna.brand_matches}


def test_typosquat_detected_via_transposition():
    """`gogole.com` is one transposition from `google.com`."""
    dna = _analyse("https://gogole.com/accounts/signin")
    assert dna.impersonation_suspected is True
    assert any(m.kind == "similarity" for m in dna.brand_matches)


@pytest.mark.parametrize(
    "spoofed,target",
    [("раypal.com", "paypal.com"), ("payp4l.com", "paypal.com"),
     ("gοοgle.com", "google.com")],
)
def test_homoglyph_folding_collapses_lookalikes(spoofed, target):
    assert fold_homoglyphs(spoofed) == target


def test_mixed_script_hostname_is_reported():
    dna = analyze_domain(
        host="xn--pypal-4ve.com",
        registered_domain="xn--pypal-4ve.com",
        suffix="com",
        decoded_host="pаypal.com",   # Cyrillic a
    )
    assert dna.mixed_scripts
    assert dna.has_non_ascii is True


def test_similarity_bounds():
    assert similarity("abc", "abc") == 1.0
    assert 0.0 <= similarity("abc", "xyz") <= 1.0


def test_unrelated_domain_is_not_matched_to_a_brand():
    """Guards against the brand matcher firing on everything."""
    dna = _analyse("https://www.wikipedia.org/wiki/Main_Page")
    assert dna.impersonation_suspected is False
