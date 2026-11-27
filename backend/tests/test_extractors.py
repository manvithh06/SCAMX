"""Indicator extraction from untrusted text."""
from __future__ import annotations

import pytest

from app.analyzers.extractors import (
    extract_all,
    fingerprint,
    normalize_for_fingerprint,
    normalize_phone,
    safe_preview,
)

MESSAGE = (
    "Dear user, your a/c is blocked. Call +91 98765-43210 or 1800 123 4567. "
    "Pay Rs 5,000 to fraudster@okaxis or visit http://sbi-kyc.tk/verify?id=99887766554433 "
    "and www.evil-bank.xyz. Contact support@sbi-help.com"
)


def test_urls_extracted_without_email_domains():
    """Regression: `support@sbi-help.com` contains no link."""
    result = extract_all(MESSAGE)
    assert "http://sbi-kyc.tk/verify?id=99887766554433" in result.urls
    assert "www.evil-bank.xyz" in result.urls
    assert not any("sbi-help.com" == u for u in result.urls)


def test_phones_extracted_despite_internal_separators():
    assert "+919876543210" in extract_all(MESSAGE).phones


def test_digits_inside_a_url_are_not_phone_numbers():
    """Regression: a long id in a query string is not a dialable number."""
    phones = extract_all("see http://x.tk/a?id=99887766554433").phones
    assert phones == ()


def test_otp_is_not_a_phone_number():
    assert extract_all("Your OTP is 483920. Valid 10 min.").phones == ()


@pytest.mark.parametrize(
    "raw", ["09876543210", "+91 98765 43210", "+919876543210", "98765 43210"]
)
def test_phone_variants_normalise_to_one_value(raw):
    """Graph nodes must merge, or the same number appears many times."""
    assert normalize_phone(raw) == "+919876543210"


def test_upi_handle_separated_from_email():
    result = extract_all(MESSAGE)
    assert "fraudster@okaxis" in result.upi_ids
    assert "support@sbi-help.com" in result.emails
    assert "fraudster@okaxis" not in result.emails


def test_amounts_extracted():
    assert "Rs 5,000" in extract_all(MESSAGE).amounts


def test_template_variants_share_a_fingerprint():
    """This is what powers the `shares_fingerprint` graph edge."""
    a = "Your KYC expires on 12/05. Pay Rs 499 now."
    b = "Your KYC expires on 30/11. Pay Rs 999 now."
    assert fingerprint(a, "salt") == fingerprint(b, "salt")


def test_different_messages_do_not_share_a_fingerprint():
    assert fingerprint("Your KYC expires", "s") != fingerprint("You won a prize", "s")


def test_fingerprint_is_salted():
    assert fingerprint("same text", "salt-a") != fingerprint("same text", "salt-b")


def test_normalisation_collapses_digits_and_whitespace():
    assert normalize_for_fingerprint("Pay  Rs 500\nnow") == "pay rs # now"


def test_safe_preview_is_single_line_and_bounded():
    preview = safe_preview("line one\n\nline   two " * 50, 100)
    assert len(preview) <= 100
    assert "\n" not in preview
