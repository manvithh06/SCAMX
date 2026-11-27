"""Text signal rules, negation handling and the fraud/spam distinction."""
from __future__ import annotations

import pytest

from app.analyzers.matching import is_negated
from app.analyzers.scam_categories import CATEGORY_BY_CODE, classify_categories
from app.analyzers.text_analysis import analyze_text

SCAM_KYC = (
    "Dear Customer, your SBI KYC is pending. Your account will be BLOCKED today. "
    "Update immediately at http://sbi-kyc.tk and share your OTP to confirm."
)
SCAM_ARREST = (
    "This is CBI. A parcel in your name contains drugs. An FIR has been registered. "
    "Do not tell anyone, stay on the call. Pay Rs 50,000 to settle."
)
LEGIT_OTP = (
    "Your OTP for login is 483920. Valid for 10 minutes. "
    "Do not share this OTP with anyone."
)
LEGIT_RECEIPT = (
    "Rs 1,250.00 debited from a/c XX4321 on 26-11-25. Ref no 998877665544. "
    "Avl bal Rs 12,300."
)
MARKETING = (
    "Myntra End of Season Sale! Flat 50% off on new arrivals. Shop now. "
    "Reply STOP to opt out."
)


@pytest.mark.parametrize("text", [SCAM_KYC, SCAM_ARREST])
def test_scam_messages_score_positive(text):
    assert analyze_text(text).rule_score > 40


@pytest.mark.parametrize("text", [LEGIT_OTP, LEGIT_RECEIPT, MARKETING])
def test_legitimate_messages_score_non_positive(text):
    """The key false-positive guard: benign evidence must outweigh keywords."""
    assert analyze_text(text).rule_score <= 0


def test_legitimate_otp_warning_is_not_a_credential_request():
    """Regression: 'Do not share this OTP' must not match 'share ... OTP'."""
    analysis = analyze_text(LEGIT_OTP)
    codes = {s.code for s in analysis.signals}
    assert "text.credential_request" not in codes
    assert "text.secrecy_instruction" not in codes
    assert analysis.is_fraud_category is False


def test_scam_asking_for_otp_is_a_credential_request():
    """The negation guard must not suppress a genuine request."""
    codes = {s.code for s in analyze_text(SCAM_KYC).signals}
    assert "text.credential_request" in codes


def test_negation_guard_does_not_suppress_conditional_threats():
    """'If you do NOT pay, you will be disconnected' is still a payment demand."""
    analysis = analyze_text(
        "If you do not pay Rs 500 today your electricity connection will be "
        "disconnected permanently."
    )
    assert analysis.rule_score > 30
    assert analysis.top_category == "electricity_disconnection"


def test_marketing_is_classified_as_spam_not_fraud():
    """Distinguishing nuisance from fraud is a core requirement."""
    analysis = analyze_text(MARKETING)
    assert analysis.top_category == "promotional_spam"
    assert analysis.is_fraud_category is False
    assert CATEGORY_BY_CODE["promotional_spam"].is_fraud is False


@pytest.mark.parametrize(
    "text,category",
    [
        ("Approve the collect request and enter your UPI PIN to receive Rs 5000", "upi_collect_fraud"),
        ("Your KYC is pending, update to avoid account block", "kyc_impersonation"),
        ("Your parcel is on hold at customs, pay redelivery fee", "fake_courier_delivery"),
        ("You are under digital arrest. CBI has registered an FIR.", "digital_arrest"),
        ("Work from home job, earn Rs 5000 daily, pay registration fee", "fake_job_offer"),
        ("Congratulations! You won the lucky draw. Claim your prize.", "lottery_prize_scam"),
        ("Install AnyDesk so our customer care can process your refund", "support_impersonation"),
        ("Your electricity will be disconnected tonight, bill unpaid", "electricity_disconnection"),
    ],
)
def test_indian_scam_categories_detected(text, category):
    assert category in {c for c, _, _ in analyze_text(text).categories}


def test_plain_conversation_matches_nothing():
    assert classify_categories("Hey, are we still meeting at 6pm today?") == []


def test_empty_text_is_handled():
    analysis = analyze_text("")
    assert analysis.rule_score == 0.0
    assert analysis.notes


@pytest.mark.parametrize(
    "text,offset_word,expected",
    [
        ("do not share your otp", "share", True),
        ("never share your pin", "share", True),
        ("please share your otp", "share", False),
        ("don't tell anyone", "tell", True),
    ],
)
def test_is_negated(text, offset_word, expected):
    assert is_negated(text, text.index(offset_word)) is expected
