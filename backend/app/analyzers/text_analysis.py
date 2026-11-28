"""Rule-based signal extraction from SMS / email / OCR text.

These rules are the *transparent* half of text scanning: every signal has a
stable code, a human-readable reason, and a signed weight. The TF-IDF model
(see `app.services.ml_registry`) is the statistical half. The risk engine
combines both and never lets either alone decide a DANGEROUS verdict.

Negative weights matter as much as positive ones. A message carrying a working
unsubscribe footer and no credential request is behaving like marketing, and
that evidence must be able to pull a score *down*.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from app.analyzers.language import LanguageInfo, detect_language, normalize_indic_digits
from app.analyzers.lexicon_indic import EXTRA_EXCLUDES, RULE_CUES, flatten
from app.analyzers.matching import search as _search
from app.analyzers.scam_categories import ScamCategory, classify_categories

# 1.1.0: Hindi, Kannada and romanised-Hindi cue sets.
# 1.1.1: shouting rule is case-sensitive, as intended.
RULES_VERSION = "1.1.1"


@dataclass(slots=True)
class TextSignal:
    code: str
    label: str
    detail: str
    severity: str          # info | low | medium | high
    weight: float          # signed contribution, negative = benign
    kind: str = "observation"
    matches: tuple[str, ...] = ()


@dataclass(slots=True)
class TextAnalysis:
    signals: tuple[TextSignal, ...] = ()
    categories: tuple[tuple[str, str, int], ...] = ()   # (code, label, hit_count)
    top_category: str | None = None
    top_category_label: str | None = None
    is_fraud_category: bool = False
    # Rule-only subtotal, before the ML model is consulted.
    rule_score: float = 0.0
    char_count: int = 0
    notes: list[str] = field(default_factory=list)
    language: LanguageInfo = field(default_factory=lambda: detect_language(""))


@dataclass(frozen=True, slots=True)
class _Rule:
    code: str
    label: str
    detail: str
    severity: str
    weight: float
    patterns: tuple[re.Pattern[str], ...]
    # Skip cues preceded by a negation (see app.analyzers.matching).
    negation_sensitive: bool = False
    # Skip a match whose own text contains any of these substrings. Used where
    # the same grammar serves both a scam instruction and a safety warning.
    exclude_if_contains: tuple[str, ...] = ()


def _p(*parts: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(x, re.IGNORECASE) for x in parts)


def _p_case(*parts: str) -> tuple[re.Pattern[str], ...]:
    """Case-sensitive patterns, for rules that are *about* letter case."""
    return tuple(re.compile(x) for x in parts)


# --- Fraud-indicative rules -------------------------------------------------
_POSITIVE_RULES: tuple[_Rule, ...] = (
    _Rule(
        code="text.credential_request",
        label="Requests a credential or one-time code",
        detail=(
            "The message asks for an OTP, PIN, CVV or password. No legitimate "
            "bank, wallet or government service ever asks for these."
        ),
        severity="high",
        weight=26.0,
        negation_sensitive=True,
        patterns=_p(
            r"\b(share|send|tell|give|provide|confirm|enter|submit|read\s+out)\b[^.]{0,30}\b(otp|o\.t\.p|pin|cvv|password|passcode|mpin|upi\s*pin)\b",
            r"\b(otp|cvv|mpin|upi\s*pin)\b[^.]{0,25}\b(required|needed|to\s+(proceed|confirm|verify))\b",
            r"\b(verify|confirm)\b[^.]{0,25}\b(your\s+)?(password|credential|net\s*banking\s+(id|login))\b",
            r"\b(login|user)\s*(id|name)\b[^.]{0,20}\band\b[^.]{0,20}\bpassword\b",
        ),
    ),
    _Rule(
        code="text.urgency_pressure",
        label="Artificial time pressure",
        detail=(
            "A deadline measured in hours or 'immediately' is used to stop you "
            "verifying the message through an official channel."
        ),
        severity="medium",
        weight=12.0,
        patterns=_p(
            r"\b(immediate(ly)?|urgent(ly)?|right\s+now|at\s+once|asap)\b",
            r"\bwithin\s+\d+\s*(min(ute)?s?|hour|hrs?|days?)\b",
            r"\b(today|tonight|now)\b[^.]{0,20}\b(or|else|otherwise)\b",
            r"\b(last|final)\s+(warning|notice|chance|reminder)\b",
            r"\b(expir(es|ing|ed)|deadline)\b[^.]{0,25}\b(today|tonight|soon|\d+\s*(hour|hrs?|day))",
            r"\bact\s+(now|fast|immediately)\b",
        ),
    ),
    _Rule(
        code="text.threat_consequence",
        label="Threatens loss of access, money or legal action",
        detail=(
            "Fear of a frozen account, a penalty or arrest is the primary lever "
            "in most financial scams."
        ),
        severity="high",
        weight=18.0,
        patterns=_p(
            r"\b(account|a\/c|card|sim|service|connection)\b[^.]{0,30}\b(block(ed)?|suspend(ed)?|deactivat\w+|freez\w+|terminat\w+|clos(e|ed|ure)|disconnect\w*)\b",
            r"\b(penalt\w+|fine|legal\s+action|court|arrest|fir|police|jail)\b",
            r"\b(will\s+be|shall\s+be)\b[^.]{0,25}\b(block|suspend|cancel|charge|deduct|disconnect)\w*\b",
            r"\b(lose|forfeit|los(e|ing))\b[^.]{0,25}\b(access|account|money|benefit)\b",
        ),
    ),
    _Rule(
        code="text.payment_demand",
        label="Demands a payment or transfer",
        detail=(
            "An unsolicited message asking you to pay a fee, fine or deposit is "
            "a direct route to losing money."
        ),
        severity="high",
        weight=16.0,
        patterns=_p(
            r"\b(pay|transfer|deposit|remit|send)\b[^.]{0,30}(₹|\brs\.?\b|\binr\b)\s?[\d,]+",
            r"\b(processing|handling|registration|security|customs?|clearance|redelivery|release|convenience)\s+(fee|charge|amount|deposit)\b",
            r"\b(pay|clear)\b[^.]{0,25}\b(outstanding|due|pending|bill|dues)\b",
            r"\b(minimum|small)\s+(amount|payment|fee)\b[^.]{0,25}\b(to\s+)?(claim|release|unlock|activate|verify)\b",
        ),
    ),
    _Rule(
        code="text.remote_access_request",
        label="Asks you to install a remote-access or screen-sharing app",
        detail=(
            "Apps like AnyDesk or TeamViewer hand a stranger live control of "
            "your device, including your banking apps."
        ),
        severity="high",
        weight=28.0,
        patterns=_p(
            r"\b(anydesk|teamviewer|quick\s*support|airdroid|screen\s*shar\w+|remote\s+(access|desktop|control))\b",
            r"\b(install|download)\b[^.]{0,30}\b(app|apk|application)\b[^.]{0,30}\b(support|assist|resolve|refund)\b",
            r"\bdownload\b[^.]{0,20}\bapk\b",
        ),
    ),
    _Rule(
        code="text.unsolicited_reward",
        label="Offers an unsolicited prize or reward",
        detail=(
            "Winning something you never entered is a pretext for collecting a "
            "'release fee' or your bank details."
        ),
        severity="medium",
        weight=14.0,
        patterns=_p(
            r"\b(congratulation|congrats)\w*\b",
            r"\byou(\s+have)?\s+(won|win)\b",
            r"\b(lucky\s+(draw|winner)|lottery|jackpot|bumper)\b",
            r"\b(claim)\b[^.]{0,25}\b(prize|reward|gift|cashback|cash\s+prize)\b",
            r"\b(free)\b[^.]{0,20}\b(iphone|laptop|gift\s*card|voucher|recharge|gold)\b",
        ),
    ),
    _Rule(
        code="text.generic_greeting",
        label="Impersonal greeting from a supposed account provider",
        detail=(
            "A real provider that holds your account normally knows your name. "
            "'Dear Customer/User' is a mass-send tell."
        ),
        severity="low",
        weight=5.0,
        patterns=_p(
            r"\bdear\s+(customer|user|sir\s*\/?\s*madam|sir|madam|member|subscriber|account\s+holder)\b",
            r"^\s*(dear\s+all|hello\s+dear)\b",
        ),
    ),
    _Rule(
        code="text.click_link_instruction",
        label="Pushes you to a link instead of an official app",
        detail=(
            "Being told to click a link to resolve an account problem bypasses "
            "the official app or website, where the message could be verified."
        ),
        severity="medium",
        weight=10.0,
        patterns=_p(
            r"\b(click|tap|open|visit|follow)\b[^.]{0,20}\b(here|link|below|this\s+link|url)\b",
            r"\bclick\s*:?\s*(https?://|www\.)",
            r"\b(kindly|please)\b[^.]{0,20}\b(click|visit|update)\b[^.]{0,25}\b(link|below|here)\b",
        ),
    ),
    _Rule(
        code="text.secrecy_instruction",
        label="Tells you to keep the matter secret",
        detail=(
            "Instructions not to discuss the matter with family or bank staff "
            "exist purely to prevent you getting a second opinion."
        ),
        severity="high",
        weight=20.0,
        exclude_if_contains=("otp", "one time password", "one-time", "pin", "code", "password"),
        patterns=_p(
            r"\b(do\s*n[o']?t|never)\b[^.]{0,30}\b(tell|inform|discuss|share)\b[^.]{0,30}\b(anyone|family|wife|husband|bank|police)\b",
            r"\b(keep|maintain)\b[^.]{0,20}\b(confidential|secret)\b",
            r"\bstay\s+on\s+(the\s+)?(call|line)\b",
        ),
    ),
    _Rule(
        code="text.identity_document_request",
        label="Requests identity documents",
        detail=(
            "Aadhaar, PAN or bank-passbook images collected over chat or a web "
            "form are used to open accounts or take loans in your name."
        ),
        severity="medium",
        weight=13.0,
        negation_sensitive=True,
        patterns=_p(
            r"\b(send|upload|share|submit)\b[^.]{0,30}\b(aadhaar|aadhar|pan\s*card|passbook|cheque|photo\s*id|selfie)\b",
            r"\b(aadhaar|aadhar|pan)\s*(card\s*)?(number|details)\b[^.]{0,25}\b(send|share|provide|confirm)\b",
        ),
    ),
    _Rule(
        code="text.shouting_formatting",
        label="Shouting or heavy punctuation",
        detail=(
            "Long runs of capitals and repeated exclamation marks are typical of "
            "bulk scam templates, though some legitimate alerts shout too."
        ),
        severity="info",
        weight=3.0,
        # Case-sensitive on purpose: compiled with IGNORECASE, "[A-Z]{6,}"
        # matched any two six-letter words, so this fired on most messages.
        patterns=_p_case(
            r"\b[A-Z]{6,}\b.*\b[A-Z]{6,}\b",
            r"[!?]{3,}",
        ),
    ),
)

# --- Benign / exculpatory rules --------------------------------------------
_NEGATIVE_RULES: tuple[_Rule, ...] = (
    _Rule(
        code="text.opt_out_present",
        label="Contains a standard opt-out footer",
        detail=(
            "A working unsubscribe or STOP instruction is a regulated-marketing "
            "convention. Fraud messages rarely offer one."
        ),
        severity="info",
        weight=-8.0,
        patterns=_p(
            r"\b(to\s+)?unsubscribe\b",
            r"\breply\s+stop\b",
            r"\bstop\s+to\s+\d{4,}\b",
            r"\bopt\s*-?\s*out\b",
            r"\bsms\s+stop\b",
        ),
    ),
    _Rule(
        code="text.otp_do_not_share_notice",
        label="Carries a 'do not share this OTP' warning",
        detail=(
            "Genuine OTP messages deliver a code and warn against sharing it. "
            "They never ask you to send it onward or click a link."
        ),
        severity="info",
        weight=-14.0,
        patterns=_p(
            r"\b(do\s*n[o']?t|never)\s+share\b[^.]{0,30}\b(otp|code|pin)\b",
            r"\botp\b[^.]{0,30}\b(valid|expires?)\b[^.]{0,25}\b\d+\s*(min(ute)?s?|sec)",
            r"\bnot\s+(requested|initiated)\s+(this|by\s+you)\b",
        ),
    ),
    _Rule(
        code="text.transactional_receipt",
        label="Reads as a transaction receipt",
        detail=(
            "Reference numbers, closing balances and dated postings are the "
            "shape of a real statement notification, not a lure."
        ),
        severity="info",
        weight=-10.0,
        patterns=_p(
            r"\b(ref(erence)?\s*(no\.?|number|id)|txn\s*(id|no)|utr|transaction\s+id)\b[\s:]*[a-z0-9]{6,}",
            r"\b(avl|available|closing)\s+(bal(ance)?)\b",
            r"\b(a\/c|account)\s*(no\.?)?\s*[x*]{2,}\d{2,4}\b",
            r"\bon\s+\d{1,2}[-\/](\d{1,2}|[a-z]{3})[-\/]\d{2,4}\b",
        ),
    ),
    _Rule(
        code="text.no_action_requested",
        label="Informational only - requests no action",
        detail=(
            "The message explicitly tells you that no response is needed, which "
            "is the opposite of a scam's goal."
        ),
        severity="info",
        weight=-6.0,
        patterns=_p(
            r"\bno\s+(action|response|reply)\s+(is\s+)?(required|needed)\b",
            r"\bthis\s+is\s+an?\s+(automated|auto-generated)\s+(message|notification)\b",
            r"\bdo\s+not\s+reply\s+to\s+this\b",
        ),
    ),
)


def _with_indic_cues(rules: tuple[_Rule, ...]) -> tuple[_Rule, ...]:
    """Attach the Hindi, Kannada and romanised-Hindi cues to each rule.

    The cues share the rule's code, weight and family, so a Hindi credential
    request is scored exactly like an English one.
    """
    return tuple(
        replace(
            rule,
            patterns=rule.patterns + flatten(RULE_CUES, rule.code),
            exclude_if_contains=rule.exclude_if_contains + EXTRA_EXCLUDES.get(rule.code, ()),
        )
        for rule in rules
    )


_POSITIVE_RULES = _with_indic_cues(_POSITIVE_RULES)
_NEGATIVE_RULES = _with_indic_cues(_NEGATIVE_RULES)


_CAPS_RE = re.compile(r"[A-Z]")
_ALPHA_RE = re.compile(r"[A-Za-z]")


def _apply(rules: tuple[_Rule, ...], text: str) -> list[TextSignal]:
    out: list[TextSignal] = []
    for rule in rules:
        hits: list[str] = []
        for pat in rule.patterns:
            m = _search(pat, text, rule.negation_sensitive)
            if m:
                snippet = m.group(0).strip()
                lowered = snippet.lower()
                if any(x in lowered for x in rule.exclude_if_contains):
                    continue
                # Cap snippet length: this is echoed back to the UI as evidence
                # and must never become a channel for a wall of attacker text.
                hits.append(snippet[:120])
        if hits:
            out.append(
                TextSignal(
                    code=rule.code,
                    label=rule.label,
                    detail=rule.detail,
                    severity=rule.severity,
                    weight=rule.weight,
                    matches=tuple(dict.fromkeys(hits))[:4],
                )
            )
    return out


def analyze_text(text: str) -> TextAnalysis:
    """Run every rule and the category taxonomy over a piece of text."""
    # Devanagari and Kannada digits become ASCII so amounts, deadlines and
    # phone numbers match the same patterns whatever script they arrive in.
    content = normalize_indic_digits((text or "").strip())
    analysis = TextAnalysis(char_count=len(content), language=detect_language(content))
    if not content:
        analysis.notes.append("No text was supplied or extracted.")
        return analysis

    signals = _apply(_POSITIVE_RULES, content)
    signals += _apply(_NEGATIVE_RULES, content)

    # Category cues
    scored: list[tuple[ScamCategory, int]] = classify_categories(content)
    analysis.categories = tuple((c.code, c.label, hits) for c, hits in scored)

    fraud_hits = [(c, h) for c, h in scored if c.is_fraud]
    if fraud_hits:
        top, hits = fraud_hits[0]
        analysis.top_category = top.code
        analysis.top_category_label = top.label
        analysis.is_fraud_category = True
        # Multiple independent cues for one category is itself a signal.
        signals.append(
            TextSignal(
                code=f"category.{top.code}",
                label=f"Matches a known scam pattern: {top.label}",
                detail=top.description,
                severity="high" if hits >= 2 else "medium",
                weight=min(10.0 + 6.0 * hits, 26.0),
                kind="inference",
                matches=(f"{hits} independent cue(s) matched",),
            )
        )
    elif scored:
        top, _ = scored[0]
        analysis.top_category = top.code
        analysis.top_category_label = top.label
        analysis.is_fraud_category = False
        signals.append(
            TextSignal(
                code=f"category.{top.code}",
                label=f"Looks like {top.label.lower()}",
                detail=top.description,
                severity="info",
                weight=-4.0,
                kind="inference",
            )
        )

    # Very short messages carry little signal either way; say so explicitly
    # rather than letting one keyword drive a verdict.
    if len(content) < 25:
        analysis.notes.append(
            "The text is very short, so there is little linguistic signal to assess."
        )

    alpha = len(_ALPHA_RE.findall(content))
    if alpha >= 20:
        caps_ratio = len(_CAPS_RE.findall(content)) / alpha
        if caps_ratio > 0.6:
            analysis.notes.append(
                f"{int(caps_ratio * 100)}% of letters are uppercase."
            )

    analysis.signals = tuple(signals)
    analysis.rule_score = round(sum(s.weight for s in signals), 2)
    return analysis
