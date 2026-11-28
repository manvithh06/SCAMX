"""Seed reproducible demo data for the SCAMX walkthrough.

Every record created here is marked `is_demo=True`, which:

  * labels it clearly in the UI,
  * excludes it from dashboard totals, and
  * lets `--clear` remove exactly the demo rows and nothing else.

All content is fictional. Domains are either reserved (`example.com`) or
non-resolving lookalikes used purely to exercise detection; no real victim data,
real campaign, or real third party is involved. The scans are run through the
*real* pipeline - nothing is inserted with a hardcoded verdict, so the
walkthrough shows genuine output.

Usage:
    python scripts/seed_demo.py              # seed
    python scripts/seed_demo.py --clear      # remove demo rows only
    python scripts/seed_demo.py --reseed     # clear, then seed
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

from sqlalchemy import delete, func, select  # noqa: E402

from app.db.base import Base  # noqa: E402
from app.db.models import (  # noqa: E402
    CommunityReport,
    ExtractedIndicator,
    IndicatorRelationship,
    Scan,
)
from app.db.session import SessionLocal, engine  # noqa: E402
from app.services import scan_service  # noqa: E402

# --- Demo corpus -----------------------------------------------------------
# Labelled with the point each case demonstrates, so the walkthrough can
# explain *why* each item is in the set.

DEMO_URLS: list[tuple[str, str]] = [
    (
        "http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33",
        "Lookalike bank URL: borrows a bank's name on an abused TLD.",
    ),
    (
        "https://www.sbi.co.in/web/personal-banking",
        "Legitimate bank URL: demonstrates false-positive handling.",
    ),
    (
        "https://github.com/manvithh06/SCAMX",
        "Ordinary legitimate URL with a deep path.",
    ),
    (
        "http://192.168.0.5@paytm-cashback.xyz/claim",
        "The '@' trick: everything before it is ignored by the browser.",
    ),
    (
        "https://gogole.com/accounts/signin",
        "Typosquat caught by transposition similarity, not a keyword.",
    ),
    (
        "http://",
        "Unparseable input: must return INSUFFICIENT_EVIDENCE, not SAFE.",
    ),
]

DEMO_WEBSITES: list[tuple[str, str]] = [
    (
        "https://hdfcbamk-netbanking.xyz/login",
        "Typosquatted bank domain, shown through the Website DNA panel.",
    ),
]

DEMO_SMS: list[tuple[str, str]] = [
    (
        "Dear Customer, your SBI KYC verification is pending. Your account will be "
        "BLOCKED today. Update immediately at http://sbi-kyc-verify.tk/update or "
        "call 1800 123 4567 to avoid suspension.",
        "Bank impersonation SMS: the headline demo case.",
    ),
    (
        "Dear Customer, your SBI KYC verification is pending. Your account will be "
        "BLOCKED today. Update immediately at http://sbi-kyc-verify.tk/update or "
        "call 1800 999 8888 to avoid suspension.",
        "Same template, different phone: shares a fingerprint with the above.",
    ),
    (
        "You have received Rs 5,000 refund. Please approve the collect request and "
        "enter your UPI PIN to receive money. Pay to refund-dept@okaxis",
        "UPI collect-request fraud.",
    ),
    (
        "Your parcel is on hold at customs. Pay a redelivery fee of Rs 25 to "
        "reschedule delivery: http://indiapost-redeliver.top/pay",
        "Fake courier / customs-fee scam.",
    ),
    (
        "This is CBI. A parcel in your name contains narcotics. An FIR has been "
        "registered against you. Do not tell anyone and stay on this call. "
        "Transfer Rs 50,000 for verification.",
        "Digital arrest impersonation.",
    ),
    (
        "Your electricity connection will be disconnected tonight at 9:30 PM as "
        "your bill is unpaid. Contact our officer immediately on 9876543210.",
        "Electricity disconnection threat.",
    ),
    (
        "Your OTP for login is 483920. Valid for 10 minutes. Do not share this OTP "
        "with anyone.",
        "LEGITIMATE OTP: must stay SAFE despite containing 'OTP' and 'share'.",
    ),
    (
        "Rs 1,250.00 debited from a/c XX4321 on 26-11-25. Ref no 998877665544. "
        "Avl bal Rs 12,300.",
        "LEGITIMATE transaction receipt: benign evidence outweighs keywords.",
    ),
    (
        "Myntra End of Season Sale! Flat 50% off on new arrivals. Shop now at "
        "https://www.myntra.com/sale. Reply STOP to opt out.",
        "MARKETING: unsolicited but not fraud. Must not be escalated.",
    ),
    # --- Hindi, Kannada and romanised Hindi ---
    (
        "प्रिय ग्राहक, आपका SBI केवाईसी अपडेट लंबित है। आपका खाता आज ही ब्लॉक हो "
        "जाएगा। तुरंत इस लिंक पर क्लिक करें: http://sbi-kyc-verify.tk/update",
        "HINDI KYC lure: same link as the English one, so the graph links them.",
    ),
    (
        "ನಾನು ಸಿಬಿಐ ಅಧಿಕಾರಿ. ನಿಮ್ಮ ಹೆಸರಿನ ಪಾರ್ಸೆಲ್‌ನಲ್ಲಿ ಡ್ರಗ್ಸ್ ಸಿಕ್ಕಿದೆ, ನಿಮ್ಮ ವಿರುದ್ಧ "
        "ಪ್ರಕರಣ ದಾಖಲಾಗಿದೆ. ಯಾರಿಗೂ ತಿಳಿಸಬೇಡಿ, ಕರೆಯಲ್ಲಿಯೇ ಇರಿ. ಪರಿಶೀಲನೆಗಾಗಿ ₹50,000 ವರ್ಗಾಯಿಸಿ.",
        "KANNADA digital arrest: threat, secrecy and payment, no link.",
    ),
    (
        "Aapka parcel customs par ruka hai. Redelivery ke liye Rs 25 fees turant "
        "pay karein: http://indiapost-redeliver.top/pay",
        "HINGLISH courier fee: romanised Hindi, same link as the English one.",
    ),
    (
        "लॉगिन के लिए आपका OTP 483920 है। यह 10 मिनट के लिए मान्य है। OTP किसी के "
        "साथ साझा न करें।",
        "LEGITIMATE Hindi OTP: negation follows the verb, must stay SAFE.",
    ),
    (
        "ಲಾಗಿನ್‌ಗಾಗಿ ನಿಮ್ಮ OTP 483920. ಇದು 10 ನಿಮಿಷಗಳವರೆಗೆ ಮಾನ್ಯವಾಗಿರುತ್ತದೆ. ನಿಮ್ಮ OTP "
        "ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        "LEGITIMATE Kannada OTP: negative imperative, must stay SAFE.",
    ),
]

PHISHING_EMAIL = """From: "SBI Alerts <alerts@sbi.co.in>" <noreply@sbi-secure-verify.tk>
Reply-To: recover@mailbox-help.xyz
Return-Path: bounce@sbi-secure-verify.tk
To: customer@example.com
Subject: URGENT: Your account will be blocked today - verify KYC now
Date: Thu, 27 Nov 2025 10:00:00 +0530
Message-ID: <demo-phish-001@sbi-secure-verify.tk>
Authentication-Results: mx.example.com; spf=fail dkim=none dmarc=fail
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<html><body>
<p>Dear Customer,</p>
<p>Your KYC verification is pending. Your account will be <b>BLOCKED</b> today
unless you verify immediately. Please confirm your account details within 2 hours.</p>
<p><a href="http://sbi-secure-verify.tk/login">https://onlinesbi.sbi/login</a></p>
<p>Do not ignore this final notice.</p>
</body></html>
"""

LEGITIMATE_EMAIL = """From: "GitHub" <noreply@github.com>
Reply-To: noreply@github.com
To: customer@example.com
Subject: [GitHub] A new SSH key was added to your account
Date: Thu, 27 Nov 2025 09:00:00 +0530
Authentication-Results: mx.example.com; spf=pass dkim=pass dmarc=pass
Content-Type: text/plain; charset=utf-8

Hi there,

An SSH key was added to your GitHub account. If you did not add this key, you
can remove it in your account settings at https://github.com/settings/keys

This is an automated message; no action is required if this was you.
"""

DEMO_EMAILS: list[tuple[str, str]] = [
    (PHISHING_EMAIL, "Phishing email: spoofed display name, failed auth, decoy link text."),
    (LEGITIMATE_EMAIL, "LEGITIMATE email: authenticated sender, must stay SAFE."),
]

DEMO_REPORTS: list[tuple[str, str, str]] = [
    ("domain", "sbi-kyc-verify.tk", "kyc_impersonation"),
    ("domain", "indiapost-redeliver.top", "fake_courier_delivery"),
    ("phone_number", "+919876543210", "electricity_disconnection"),
]


def build_demo_screenshot() -> bytes:
    """Render a fictional phishing SMS as a PNG, for the screenshot demo.

    Generated rather than committed so the content is auditable in source and
    the repository carries no opaque binary.
    """
    import io

    from PIL import Image, ImageDraw, ImageFont

    image = Image.new("RGB", (900, 460), "white")
    draw = ImageDraw.Draw(image)
    try:
        font = ImageFont.truetype("/usr/share/fonts/noto/NotoSans-Regular.ttf", 24)
        bold = ImageFont.truetype("/usr/share/fonts/noto/NotoSans-Bold.ttf", 26)
    except OSError:
        font = bold = ImageFont.load_default(size=24)

    draw.text((30, 20), "DEMO DATA - fictional message", font=font, fill="#808080")
    draw.text((30, 64), "SBI ALERT", font=bold, fill="black")
    lines = [
        "Dear Customer, your KYC verification is",
        "pending. Your account will be BLOCKED",
        "today. Update immediately at",
        "http://sbi-kyc-verify.tk/update",
        "or call 1800 123 4567 to avoid suspension.",
    ]
    y = 118
    for line in lines:
        draw.text((30, y), line, font=font, fill="black")
        y += 52

    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def clear_demo() -> int:
    """Delete demo scans and demo reports.

    Goes through the same `delete_scans` path as the API and the retention
    reaper, so indicators shared with real scans keep accurate counts and
    indicators referenced only by demo scans are removed.
    """
    from app.services.retention_service import delete_scans

    with SessionLocal() as db:
        demo_ids = list(db.scalars(select(Scan.id).where(Scan.is_demo.is_(True))))
        delete_scans(db, demo_ids)

        # Demo reports are identified by their fictional indicator values.
        demo_values = [value for _, value, _ in DEMO_REPORTS]
        db.execute(delete(CommunityReport).where(CommunityReport.indicator_value.in_(demo_values)))
        db.commit()

        return len(demo_ids)


async def seed() -> None:
    created: list[tuple[str, str, int, str]] = []

    with SessionLocal() as db:
        for url, note in DEMO_URLS:
            outcome = await scan_service.scan_url(db, url, is_demo=True)
            created.append(("url", outcome.scan.verdict, outcome.scan.risk_score, note))

        for url, note in DEMO_WEBSITES:
            outcome = await scan_service.scan_url(db, url, is_demo=True, website_mode=True)
            created.append(("website", outcome.scan.verdict, outcome.scan.risk_score, note))

        for text, note in DEMO_SMS:
            outcome = await scan_service.scan_sms(db, text, is_demo=True)
            created.append(("sms", outcome.scan.verdict, outcome.scan.risk_score, note))

        for raw, note in DEMO_EMAILS:
            outcome = await scan_service.scan_email(db, raw, is_demo=True)
            created.append(("email", outcome.scan.verdict, outcome.scan.risk_score, note))

        # Screenshot: only if OCR is available here.
        from app.analyzers.ocr import ocr_status

        ocr_ok, reason = ocr_status()
        if ocr_ok:
            outcome, ocr = await scan_service.scan_screenshot(
                db, build_demo_screenshot(), "image/png", is_demo=True
            )
            if outcome is not None:
                created.append(
                    (
                        "screenshot",
                        outcome.scan.verdict,
                        outcome.scan.risk_score,
                        f"Fictional phishing screenshot (OCR confidence "
                        f"{ocr.mean_confidence:.0f}%).",
                    )
                )
            else:
                print(f"  ! screenshot produced no text: {ocr.error or 'unknown'}")
        else:
            print(f"  ! skipping screenshot demo - OCR unavailable: {reason}")

        # Community reports, left PENDING so the UI shows the moderation state.
        from app.analyzers.extractors import hash_identifier
        from app.core.config import get_settings

        salt = get_settings().fingerprint_salt
        for kind, value, category in DEMO_REPORTS:
            fingerprint = hash_identifier(f"{kind}:{value}", salt)
            existing = db.scalar(
                select(CommunityReport).where(
                    CommunityReport.indicator_fingerprint == fingerprint
                )
            )
            if existing:
                existing.report_count += 1
            else:
                db.add(
                    CommunityReport(
                        indicator_kind=kind,
                        indicator_value=value,
                        indicator_fingerprint=fingerprint,
                        category=category,
                        context="Demo report. Unverified, and never used to change a verdict.",
                        reporter_hash=hash_identifier("demo-seeder", salt),
                    )
                )
        db.commit()

        indicator_count = db.scalar(select(func.count()).select_from(ExtractedIndicator)) or 0
        edge_count = db.scalar(select(func.count()).select_from(IndicatorRelationship)) or 0

    # --- Report ---
    print()
    print("=" * 78)
    print(f"Seeded {len(created)} demo scans (all marked is_demo=True)")
    print("=" * 78)
    width = max(len(kind) for kind, *_ in created)
    for kind, verdict, score, note in created:
        shown = "  n/a" if verdict == "INSUFFICIENT_EVIDENCE" else f"{score:3d}  "
        print(f"  {kind:<{width}}  {verdict:<22} {shown}  {note}")

    print()
    print(f"Intelligence graph: {indicator_count} indicators, {edge_count} indicator edges")
    print()
    print("All content is fictional. Demo rows are excluded from dashboard totals")
    print("and labelled in the UI. Remove them with: python scripts/seed_demo.py --clear")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clear", action="store_true", help="remove demo rows and exit")
    parser.add_argument("--reseed", action="store_true", help="clear, then seed")
    args = parser.parse_args(argv)

    # Create the schema if the database has never been migrated, so the seeder
    # works on a fresh clone before `alembic upgrade head`.
    Base.metadata.create_all(bind=engine)

    if args.clear or args.reseed:
        removed = clear_demo()
        print(f"Removed {removed} demo scan(s) and any orphaned indicators.")
        if args.clear:
            return 0

    asyncio.run(seed())
    return 0


if __name__ == "__main__":
    sys.exit(main())
