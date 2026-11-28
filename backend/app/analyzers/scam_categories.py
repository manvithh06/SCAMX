"""Scam category taxonomy, weighted toward fraud patterns common in India.

Each category carries the regex cues that identify it plus a short
victim-facing description. Categories are data, not behaviour: the risk engine
decides what a match *means*, this module only says what was matched.

Language note: each category's English patterns are extended with Hindi
(Devanagari), Kannada and romanised-Hindi cues from `lexicon_indic`, under the
same category code. Those cue sets are checked against a hand-written test
corpus, which is not a measured accuracy on real-world messages.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace

from app.analyzers.lexicon_indic import CATEGORY_CUES, flatten
from app.analyzers.matching import search as _search


@dataclass(frozen=True, slots=True)
class ScamCategory:
    code: str
    label: str
    description: str
    # How the scam typically reaches a victim - drives the simulator.
    channel: str
    patterns: tuple[re.Pattern[str], ...]
    # Categories that are nuisance, not financial fraud.
    is_fraud: bool = True
    # When True, a cue preceded by a negation does not count as a match. Set on
    # categories whose cues appear verbatim inside legitimate safety warnings.
    negation_sensitive: bool = False


def _p(*parts: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in parts)


CATEGORIES: tuple[ScamCategory, ...] = (
    ScamCategory(
        code="upi_collect_fraud",
        label="UPI collect-request fraud",
        description=(
            "The sender asks you to approve a UPI 'collect' or 'request money' "
            "prompt, or to enter your UPI PIN to *receive* money. Approving a "
            "collect request sends money out of your account - receiving money "
            "never requires your PIN."
        ),
        channel="sms",
        patterns=_p(
            r"\bupi\b.{0,40}\b(pin|collect|request|approve|accept)\b",
            r"\b(collect|payment)\s+request\b",
            r"\benter\s+(your\s+)?upi\s*pin\b",
            r"\bapprove\s+(the\s+)?(request|payment)\b.{0,40}\breceive\b",
            r"\bscan\b.{0,30}\bqr\b.{0,30}\b(receive|get|claim)\b",
            r"@(paytm|ybl|okaxis|oksbi|okhdfcbank|okicici|upi|apl|ibl)\b",
        ),
    ),
    ScamCategory(
        code="kyc_impersonation",
        label="KYC update impersonation",
        description=(
            "A message claiming your KYC, PAN or Aadhaar details have expired "
            "and that your account will be frozen unless you update them via a "
            "link. Banks do not collect KYC documents through SMS links."
        ),
        channel="sms",
        patterns=_p(
            r"\bkyc\b",
            r"\bk\.?y\.?c\b.{0,30}\b(update|expire|pending|verif)",
            r"\b(pan|aadhaar|aadhar)\s*(card\s*)?(link|update|verif|expir)",
            r"\bre-?kyc\b",
            r"\bvideo\s*kyc\b.{0,30}\b(complete|pending)\b",
        ),
    ),
    ScamCategory(
        code="fake_bank_alert",
        label="Fake bank alert",
        description=(
            "A forged bank notification about a debit, block or suspension, "
            "designed to make you click a link or call a number in panic."
        ),
        channel="sms",
        patterns=_p(
            r"\b(account|a\/c|acct)\b.{0,30}\b(block|suspend|freez|deactivat|clos)",
            r"\b(debit|debited|withdraw\w*)\b.{0,30}(rs\.?|inr|₹)\s?[\d,]+",
            r"\b(net\s*banking|netbanking|internet\s+banking)\b.{0,30}\b(disab|block|suspend)",
            r"\b(card|debit\s*card|credit\s*card)\b.{0,25}\b(block|expir|suspend)",
            r"\bunusual\s+(login|activity|transaction)\b",
            r"\breward\s+points?\b.{0,30}\bexpir",
        ),
    ),
    ScamCategory(
        code="fake_courier_delivery",
        label="Fake courier / delivery scam",
        description=(
            "A claim that a parcel is held, undeliverable, or needs a small "
            "customs or redelivery fee. The fee page harvests card details."
        ),
        channel="sms",
        patterns=_p(
            r"\b(parcel|package|shipment|consignment)\b.{0,40}\b(hold|held|pending|stuck|suspend|fail|unable)",
            r"\b(redeliver|re-?deliver|reschedul)\w*\b",
            r"\b(customs?|clearance)\s+(fee|charge|duty|payment)\b",
            r"\b(delivery)\b.{0,30}\b(fail|attempt|address\s+incomplete|incorrect\s+address)",
            r"\b(courier|india\s*post|bluedart|dtdc|delhivery|fedex|dhl)\b.{0,40}\b(fee|pay|update|confirm)",
        ),
    ),
    ScamCategory(
        code="electricity_disconnection",
        label="Electricity disconnection threat",
        description=(
            "A threat that your power will be cut tonight over an unpaid bill, "
            "pushing you to pay immediately or call a 'lineman' number."
        ),
        channel="sms",
        patterns=_p(
            r"\b(electric\w*|power|energy)\b.{0,40}\b(disconnect|cut|discontinu|terminat)",
            r"\b(bescom|mseb|mahadiscom|tneb|bses|tata\s*power|adani\s*electricity)\b",
            r"\b(electricity)\s+bill\b.{0,30}\b(unpaid|pending|overdue|not\s+paid)",
            r"\b(meter)\b.{0,30}\b(update|kyc|verif)",
        ),
    ),
    ScamCategory(
        code="fake_government_notice",
        label="Fake government notice",
        description=(
            "A forged notice from a tax, subsidy or welfare authority, usually "
            "offering a refund or threatening a penalty."
        ),
        channel="sms",
        patterns=_p(
            r"\b(income\s*tax|it\s*department|itd)\b.{0,40}\b(refund|notice|penalt|outstanding)",
            r"\b(gst|gstn)\b.{0,30}\b(notice|refund|penalt|return)",
            r"\b(subsidy|scheme|yojana)\b.{0,30}\b(approv|credit|claim|eligib)",
            r"\b(epfo|pf)\b.{0,30}\b(withdraw|claim|kyc|balance)",
            r"\b(government|govt)\s+(of\s+india\s+)?(approved|notice|scheme|grant)\b",
            r"\btax\s+refund\b",
        ),
    ),
    ScamCategory(
        code="fake_job_offer",
        label="Fake employment offer",
        description=(
            "An unsolicited high-paying 'work from home' or part-time offer. "
            "Victims are moved to a chat app and asked for a registration or "
            "security deposit, or recruited into task-based fraud."
        ),
        channel="sms",
        patterns=_p(
            r"\b(work\s+from\s+home|wfh|part\s*time\s+job)\b",
            r"\b(daily|weekly)\s+(income|earning|payout|salary)\b",
            r"\b(earn|income)\b.{0,25}(rs\.?|inr|₹)\s?[\d,]{3,}\b.{0,25}\b(daily|per\s+day|day|hour|week)",
            r"\b(job|hiring|vacancy|recruitment)\b.{0,40}\b(no\s+(experience|interview)|immediate\s+join|direct\s+join)",
            r"\b(registration|security|refundable)\s+(fee|deposit|amount)\b",
            r"\b(task|review|rating|like)\s+(based\s+)?(job|work|earning)\b",
        ),
    ),
    ScamCategory(
        code="lottery_prize_scam",
        label="Lottery / prize scam",
        description=(
            "You have 'won' a lottery, lucky draw or branded giveaway you never "
            "entered. A processing fee or your bank details are requested to "
            "release the prize."
        ),
        channel="sms",
        patterns=_p(
            r"\b(congratulation|congrats)\w*\b",
            r"\b(you(\s+have)?\s+(won|win)|winner|winning)\b",
            r"\b(lucky\s+(draw|winner)|lottery|jackpot|bumper\s+prize)\b",
            r"\b(claim)\b.{0,25}\b(prize|reward|gift|amount|cash)\b",
            r"\b(processing|handling|release)\s+fee\b",
            r"\b(free)\b.{0,20}\b(iphone|gift\s*card|voucher|recharge)\b",
        ),
    ),
    ScamCategory(
        code="support_impersonation",
        label="Customer support impersonation",
        description=(
            "Someone posing as bank, wallet or e-commerce support asks you to "
            "install a screen-sharing or remote-access app, or to read out an "
            "OTP, in order to 'resolve' a complaint or refund."
        ),
        channel="call",
        negation_sensitive=True,
        patterns=_p(
            r"\b(customer\s+(care|support|service)|helpline|help\s*desk)\b.{0,40}\b(call|contact|dial)",
            r"\b(anydesk|teamviewer|quick\s*support|screen\s*shar\w+|remote\s+access)\b",
            r"\b(share|tell|provide|confirm|read)\b.{0,20}\b(otp|o\.t\.p|one\s*time\s*password|cvv|pin)\b",
            r"\b(refund)\b.{0,30}\b(process|initiat|claim)\b.{0,30}\b(app|link|form)\b",
            r"\bdo\s+not\s+share\s+(this\s+)?otp\b.{0,60}\b(call|click|link)\b",
        ),
    ),
    ScamCategory(
        code="digital_arrest",
        label="Digital arrest / law-enforcement impersonation",
        description=(
            "Callers posing as police, CBI, narcotics or customs officials claim "
            "a parcel or case in your name and keep you on a video call under "
            "'digital arrest' until you transfer money."
        ),
        channel="call",
        patterns=_p(
            r"\bdigital\s+arrest\b",
            r"\b(cbi|ncb|narcotics|customs|cyber\s*(crime|cell)|enforcement\s+directorate|ed)\b.{0,50}\b(case|fir|warrant|notice|parcel|arrest)",
            r"\b(arrest\s+warrant|non-?bailable|fir\s+(registered|lodged))\b",
            r"\b(your\s+)?(aadhaar|aadhar|sim|parcel)\b.{0,40}\b(illegal|drug|money\s+launder|criminal)",
            r"\b(police|court)\b.{0,30}\b(summon|notice|warrant)\b.{0,40}\b(settle|pay|transfer)",
        ),
    ),
    ScamCategory(
        code="credential_phishing",
        label="Credential phishing",
        description=(
            "A link to a fake sign-in page built to capture your username, "
            "password or OTP for a real service."
        ),
        channel="email",
        patterns=_p(
            r"\b(verify|confirm|validate|update)\b.{0,25}\b(your\s+)?(account|identity|password|login|credential)",
            r"\b(sign\s*in|log\s*in|login)\b.{0,30}\b(immediate|now|within|verify|confirm|secure)",
            r"\b(password)\b.{0,25}\b(expir|reset|chang)\w*",
            r"\b(unusual|suspicious)\s+(sign-?in|login|activity)\b",
            r"\b(session|access)\b.{0,20}\b(expir|terminat)\w*",
            r"\b(click|tap)\b.{0,20}\b(here|link|below)\b.{0,30}\b(verify|confirm|secure|restore|unlock)",
        ),
    ),
    ScamCategory(
        code="investment_fraud",
        label="Investment / trading fraud",
        description=(
            "Guaranteed-return trading, crypto or IPO 'tips', usually run "
            "through a WhatsApp or Telegram group with a fake profit dashboard."
        ),
        channel="messaging",
        patterns=_p(
            r"\b(guaranteed|assured|fixed)\s+(return|profit|income)\b",
            r"\b(\d{2,3}\s*%)\s*(return|profit|gain)\b",
            r"\b(crypto|bitcoin|forex|binary|trading)\b.{0,40}\b(profit|double|multiply|signal|tip)",
            r"\b(ipo|stock|share)\b.{0,30}\b(tip|allot|guarantee|insider)",
            r"\b(join)\b.{0,20}\b(telegram|whatsapp)\b.{0,30}\b(group|channel)\b.{0,40}\b(profit|earn|trading)",
        ),
    ),
    ScamCategory(
        code="loan_fraud",
        label="Instant loan fraud",
        description=(
            "An instant-approval loan with no documents, which collects a "
            "processing fee up front or installs a predatory app."
        ),
        channel="sms",
        patterns=_p(
            r"\b(instant|pre-?approved|pre\s+approved)\s+(loan|credit|cash)\b",
            r"\bloan\b.{0,35}\b(no\s+(document|cibil|credit\s+check)|without\s+document)",
            r"\bloan\b.{0,30}\b(approv\w+|sanction\w*|disburs\w*)\b.{0,30}\b(click|link|apply|download)",
            r"\b(processing|file)\s+(fee|charge)\b.{0,30}\b(loan|disburs)",
        ),
    ),
    ScamCategory(
        code="promotional_spam",
        label="Promotional / marketing message",
        description=(
            "Unsolicited commercial marketing. Annoying and often unwanted, but "
            "not in itself an attempt at financial fraud."
        ),
        channel="sms",
        is_fraud=False,
        patterns=_p(
            r"\b(sale|discount|off)\b.{0,20}\b(\d{1,2}\s*%|flat)\b",
            r"\b(unsubscribe|opt\s*out|stop\s+to\s+\d+|reply\s+stop)\b",
            r"\b(new\s+(arrival|collection|launch)|shop\s+now|buy\s+now)\b",
            r"\b(limited\s+(stock|edition)|end(s|ing)\s+(soon|today))\b",
            r"\b(coupon|promo)\s*code\b",
        ),
    ),
)

CATEGORIES = tuple(
    replace(cat, patterns=cat.patterns + flatten(CATEGORY_CUES, cat.code)) for cat in CATEGORIES
)

CATEGORY_BY_CODE: dict[str, ScamCategory] = {c.code: c for c in CATEGORIES}
FRAUD_CATEGORY_CODES: frozenset[str] = frozenset(c.code for c in CATEGORIES if c.is_fraud)


def classify_categories(text: str) -> list[tuple[ScamCategory, int]]:
    """Return every category with at least one cue match, strongest first.

    The integer is the number of distinct patterns that matched, which the risk
    engine uses as a crude strength signal (one cue is weak, four is not).
    """
    if not text:
        return []
    scored: list[tuple[ScamCategory, int]] = []
    for cat in CATEGORIES:
        hits = sum(
            1
            for pat in cat.patterns
            if _search(pat, text, cat.negation_sensitive) is not None
        )
        if hits:
            scored.append((cat, hits))
    scored.sort(key=lambda pair: (-pair[1], pair[0].code))
    return scored
