"""Hindi, Kannada and romanised-Hindi cue sets.

These extend the English rules in `text_analysis` and the categories in
`scam_categories`, keyed by the same codes, so a Hindi credential request
raises exactly the same evidence item (same weight, same capped family) as an
English one. Nothing about scoring changes with language.

Writing patterns for Indic scripts
----------------------------------
* **No `\\b` around Devanagari or Kannada.** Vowel signs (matras) are combining
  marks, which Python's regex engine does not treat as word characters, so
  `\\b` can fire in the middle of a word. Native-script cues are matched as
  plain substrings, which works because the words chosen are distinctive.
* **Negation follows the verb.** Hindi says "OTP किसी को न बताएं" (do not tell
  anyone the OTP) and Kannada "OTP ಯಾರಿಗೂ ತಿಳಿಸಬೇಡಿ", where the English rule
  looks for "do not" *before* the verb. So every credential-request cue names
  an affirmative imperative ("बताएं", "ತಿಳಿಸಿ") and Hindi verbs carry
  lookbehinds rejecting a preceding "न"/"ना"/"मत"/"नहीं". The Kannada negative
  imperative ("ತಿಳಿಸಬೇಡಿ") is a different string from the affirmative
  ("ತಿಳಿಸಿ"), so it never matches. `matching.is_negated` adds a second check.
* **Zero-width non-joiner.** Kannada loanwords are often typed with U+200C
  ("ಅಪ್‌ಡೇಟ್"); cues allow it optionally.
* Digits are already ASCII here: `language.normalize_indic_digits` runs first.

Coverage is stated, not claimed: these sets are checked against a hand-written
test corpus in `backend/tests/test_multilingual.py`, which is not a measured
accuracy on real-world traffic. A native-speaker review of every cue is the
recommended next step before relying on them in production.
"""
from __future__ import annotations

import re

# Hindi negators that may precede a verb. Each lookbehind is fixed-width, as
# Python requires, so they are listed individually.
_HI_NOT = r"(?<!\sन )(?<!\sना )(?<!\sमत )(?<!\sनहीं )"
# Romanised Hindi equivalents.
_HG_NOT = r"(?<!\bna )(?<!\bmat )(?<!\bnahi )(?<!\bnaa )"

# Amount expressions after digit normalisation.
_HI_AMOUNT = r"(?:(?:₹|रु\.?|रुपये|रुपए|rs\.?|inr)\s?[\d,]+|[\d,]+\s*(?:रुपये|रुपए|रु\.?))"
_KN_AMOUNT = r"(?:(?:₹|ರೂ\.?|ರೂಪಾಯಿ|rs\.?|inr)\s?[\d,]+|[\d,]+\s*(?:ರೂ\.?|ರೂಪಾಯಿ))"

_ZW = "‌?"  # optional zero-width non-joiner

# Credential nouns.
_HI_CRED = r"(?:otp|ओटीपी|पिन|pin|सीवीवी|cvv|पासवर्ड|एमपिन|mpin)"
_KN_CRED = rf"(?:otp|ಒಟಿಪಿ|ಓಟಿಪಿ|ಪಿನ್|pin|ಸಿವಿವಿ|cvv|ಪಾಸ್{_ZW}ವರ್ಡ್)"

_HI_TELL = (
    rf"{_HI_NOT}(?:बताएं|बताएँ|बताइए|बताइये|बताओ|बता\s+दें|शेयर\s+करें|शेयर\s+कीजिए|"
    rf"शेयर\s+करो|साझा\s+करें|भेजें|भेजिए|भेजो|दीजिए|डालें|दर्ज\s+करें)"
)
_KN_TELL = (
    r"(?:ಹಂಚಿಕೊಳ್ಳಿ|ತಿಳಿಸಿ|ಹೇಳಿ|ಕಳುಹಿಸಿ|ನೀಡಿ|ನಮೂದಿಸಿ|ಹಾಕಿ)(?!ಬೇಡ)"
)
_HG_TELL = (
    rf"{_HG_NOT}\b(?:batayein|batayen|bataiye|batao|bata\s+do|share\s+karein|share\s+karen|"
    r"share\s+karo|share\s+kijiye|bhejein|bhejo|bhej\s+do|dijiye|de\s+do|daalein|dalein|"
    r"enter\s+karein)\b"
)


def _p(*parts: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.IGNORECASE) for p in parts)


# Each value is (language code, compiled patterns). Languages: hi = Hindi in
# Devanagari, kn = Kannada script, hinglish = romanised Hindi.
RuleCues = dict[str, tuple[tuple[str, tuple[re.Pattern[str], ...]], ...]]

RULE_CUES: RuleCues = {
    "text.credential_request": (
        ("hi", _p(
            rf"{_HI_CRED}[^।.]{{0,30}}{_HI_TELL}",
            rf"(?:यूपीआई|upi)\s*पिन[^।.]{{0,25}}{_HI_NOT}(?:डालें|दर्ज\s+करें|एंटर\s+करें)",
        )),
        ("kn", _p(
            rf"{_KN_CRED}[^.]{{0,40}}{_KN_TELL}",
            r"(?:ಯುಪಿಐ|upi)\s*ಪಿನ್[^.]{0,25}(?:ನಮೂದಿಸಿ|ಹಾಕಿ|ಎಂಟರ್\s*ಮಾಡಿ)(?!ಬೇಡ)",
        )),
        ("hinglish", _p(
            rf"\b(?:otp|pin|cvv|password|mpin|upi\s*pin)\b[^.]{{0,30}}{_HG_TELL}",
        )),
    ),
    "text.urgency_pressure": (
        ("hi", _p(
            r"(?:तुरंत|तुरन्त|फ़ौरन|फौरन|जल्द\s+से\s+जल्द|आज\s+ही|आज\s+रात\s+तक)",
            r"वरना",
            r"अभी\s+(?:करें|अपडेट|कॉल|भुगतान|क्लिक|संपर्क)",
            r"\d+\s*(?:घंटे|घंटों|मिनट)\s*(?:में|के\s+अंदर|के\s+भीतर)",
            r"(?:अंतिम|आखिरी|आख़िरी)\s+(?:चेतावनी|सूचना|मौका|मौक़ा|नोटिस)",
        )),
        ("kn", _p(
            r"(?:ತಕ್ಷಣ|ಕೂಡಲೇ|ಈಗಲೇ|ಇಂದೇ|ಇಂದು\s*ರಾತ್ರಿಯೊಳಗೆ)",
            r"ಇಲ್ಲದಿದ್ದರೆ",
            r"\d+\s*(?:ಗಂಟೆ|ನಿಮಿಷ)\S*\s*(?:ಒಳಗೆ|ಒಳಗಾಗಿ)",
            r"ಕೊನೆಯ\s*(?:ಎಚ್ಚರಿಕೆ|ಅವಕಾಶ|ಸೂಚನೆ)",
        )),
        ("hinglish", _p(
            r"\b(?:turant|jaldi\s+se|aaj\s+hi|aaj\s+raat\s+tak|warna|varna)\b",
            r"\babhi\s+(?:karein|karen|update|call|pay|click)\b",
            r"\b\d+\s*(?:ghante|ghanton|minute|min)\s*(?:mein|me|ke\s+andar)\b",
            r"\b(?:aakhri|akhri|antim)\s+(?:chetavani|warning|mauka|notice)\b",
        )),
    ),
    "text.threat_consequence": (
        ("hi", _p(
            r"(?:खाता|खाते|अकाउंट|कार्ड|सिम|कनेक्शन|सेवा)[^।.]{0,30}(?:बंद|ब्लॉक|निलंबित|फ्रीज़|फ्रीज|रद्द|काट)",
            r"(?:गिरफ्तार|गिरफ़्तार|गिरफ्तारी|कानूनी\s+कार्रवाई|क़ानूनी\s+कार्रवाई|जुर्माना|एफआईआर|वारंट|जेल)",
            r"(?:बंद|ब्लॉक|रद्द)\s+(?:हो\s+जाएगा|हो\s+जायेगा|हो\s+जाएगी|कर\s+दिया\s+जाएगा|कर\s+दी\s+जाएगी)",
        )),
        ("kn", _p(
            r"(?:ಖಾತೆ|ಅಕೌಂಟ್|ಕಾರ್ಡ್|ಸಿಮ್|ಸಂಪರ್ಕ|ಸೇವೆ)[^.]{0,30}(?:ಬ್ಲಾಕ್|ಸ್ಥಗಿತ|ನಿಷ್ಕ್ರಿಯ|ಕಡಿತ|ರದ್ದು|ಫ್ರೀಜ್)",
            rf"(?:ಬಂಧನ|ಬಂಧಿಸ|ಕಾನೂನು\s*ಕ್ರಮ|ದಂಡ|ಎಫ್{_ZW}ಐಆರ್|ವಾರಂಟ್|ಜೈಲು)",
            r"ಪ್ರಕರಣ\s*ದಾಖಲ",
            r"(?:ಕಡಿತ|ಸ್ಥಗಿತ|ಬ್ಲಾಕ್)\s*(?:ಆಗುತ್ತದೆ|ಗೊಳ್ಳುತ್ತದೆ|ಮಾಡಲಾಗುವುದು|ಗೊಳಿಸಲಾಗುವುದು)",
        )),
        ("hinglish", _p(
            r"\b(?:khata|account|card|sim|connection)\b[^.]{0,30}\b(?:band|block)\s+(?:ho\s+jayega|ho\s+jaayega|ho\s+jayegi|kar\s+diya\s+jayega|hone|ho\s+sakta)\b",
            r"\b(?:giraftar|giraftaar|griftar|kanuni\s+karyawahi|jurmana)\b",
        )),
    ),
    "text.payment_demand": (
        ("hi", _p(
            rf"{_HI_AMOUNT}[^।.]{{0,40}}(?:भुगतान\s+करें|भुगतान\s+कीजिए|पेमेंट\s+करें|जमा\s+करें|ट्रांसफर\s+करें|भेजें|भेजिए|भरें)",
            rf"(?:भुगतान|पेमेंट|जमा|ट्रांसफर)\s+करें[^।.]{{0,30}}{_HI_AMOUNT}",
            r"(?:प्रोसेसिंग|रजिस्ट्रेशन|पंजीकरण|डिलीवरी|कस्टम|सिक्योरिटी)\s*(?:शुल्क|फीस|फ़ीस|चार्ज)",
            r"(?:शुल्क|फीस|फ़ीस|चार्ज|बकाया|बिल)[^।.]{0,30}(?:भुगतान\s+करें|जमा\s+करें|भरें|चुकाएं)",
        )),
        ("kn", _p(
            rf"{_KN_AMOUNT}[^.]{{0,40}}(?:ಪಾವತಿಸಿ|ಪಾವತಿ\s*ಮಾಡಿ|ವರ್ಗಾಯಿಸಿ|ಕಳುಹಿಸಿ|ಜಮಾ\s*ಮಾಡಿ)",
            rf"(?:ಪಾವತಿಸಿ|ವರ್ಗಾಯಿಸಿ)[^.]{{0,30}}{_KN_AMOUNT}",
            r"(?:ಪ್ರೊಸೆಸಿಂಗ್|ನೋಂದಣಿ|ಡೆಲಿವರಿ|ಕಸ್ಟಮ್ಸ್|ಸೆಕ್ಯುರಿಟಿ)\s*(?:ಶುಲ್ಕ|ಫೀ)",
            r"(?:ಶುಲ್ಕ|ಬಾಕಿ|ಬಿಲ್)[^.]{0,30}(?:ಪಾವತಿಸಿ|ಪಾವತಿ\s*ಮಾಡಿ)",
        )),
        ("hinglish", _p(
            r"(?:₹|\brs\.?)\s?[\d,]+[^.]{0,30}\b(?:bhejein|bhejo|jama\s+karein|pay\s+karein|pay\s+karo|transfer\s+karein|bharein)\b",
            r"\b(?:fees?|charge|shulk|bakaya)\b[^.]{0,20}\b(?:bharein|bhariye|jama\s+karein|pay\s+karein|pay\s+karo)\b",
        )),
    ),
    "text.click_link_instruction": (
        ("hi", _p(
            r"लिंक[^।.]{0,25}(?:क्लिक|पर\s+जाएं|खोलें|टैप)",
            r"क्लिक\s+(?:करें|कीजिए|करो)",
        )),
        ("kn", _p(
            r"ಲಿಂಕ್[^.]{0,25}(?:ಕ್ಲಿಕ್|ತೆರೆಯಿರಿ|ಒತ್ತಿ|ಭೇಟಿ)",
            r"ಕ್ಲಿಕ್\s*ಮಾಡಿ",
        )),
        ("hinglish", _p(
            r"\blink\b[^.]{0,20}\b(?:par|pe)\s+(?:click|tap)\s+(?:karein|karen|karo|kare|kijiye)\b",
            r"\bclick\s+(?:karein|karen|karo|kijiye)\b",
        )),
    ),
    "text.generic_greeting": (
        ("hi", _p(r"(?:प्रिय|आदरणीय)\s+(?:ग्राहक|उपभोक्ता|उपयोगकर्ता|खाताधारक|सदस्य)")),
        ("kn", _p(r"(?:ಆತ್ಮೀಯ|ಪ್ರಿಯ)\s*(?:ಗ್ರಾಹಕ|ಬಳಕೆದಾರ|ಖಾತೆದಾರ|ಸದಸ್ಯ)")),
        ("hinglish", _p(r"\b(?:priya|pyare)\s+(?:grahak|customer|upbhokta)\b")),
    ),
    "text.unsolicited_reward": (
        ("hi", _p(
            r"बधाई",
            r"(?:आपने|आप)[^।.]{0,20}(?:जीता|जीते|जीती|विजेता)",
            r"(?:लॉटरी|लकी\s+ड्रा|जैकपॉट|इनाम)",
        )),
        ("kn", _p(
            r"ಅಭಿನಂದನೆ",
            r"(?:ಗೆದ್ದಿದ್ದೀರಿ|ಗೆದ್ದಿದ್ದೀರ|ವಿಜೇತ)",
            rf"(?:ಲಾಟರಿ|ಲಕ್ಕಿ\s*ಡ್ರಾ|ಬಹುಮಾನ|ಜಾಕ್{_ZW}ಪಾಟ್)",
        )),
        ("hinglish", _p(
            r"\b(?:badhai|badhaai|mubarak)\b",
            r"\b(?:aapne|apne)\b[^.]{0,20}\b(?:jeeta|jeete|jita|jeeti)\b",
            r"\b(?:inaam|inam)\b",
        )),
    ),
    "text.secrecy_instruction": (
        ("hi", _p(
            # The leading context is captured on purpose: the rule drops any
            # match whose text mentions an OTP, PIN or code, which is how the
            # genuine "OTP किसी को न बताएं" warning is told apart.
            r"[^\n]{0,60}(?:किसी\s+को|परिवार\s+को|घरवालों\s+को|बैंक\s+को|पुलिस\s+को)\s+(?:भी\s+)?(?:न|ना|मत)\s+(?:बताएं|बताएँ|बताइए|बताना|बताओ)",
            r"(?:गोपनीय|गुप्त)\s+रखें",
            r"कॉल\s+(?:पर\s+)?(?:बने\s+रहें|जुड़े\s+रहें)",
            r"कॉल\s+(?:न|मत)\s+(?:काटें|काटना|काटिए)",
        )),
        ("kn", _p(
            r"[^\n]{0,60}(?:ಯಾರಿಗೂ|ಕುಟುಂಬಕ್ಕೆ|ಮನೆಯವರಿಗೆ|ಬ್ಯಾಂಕಿಗೆ|ಪೊಲೀಸರಿಗೆ)[^.]{0,15}(?:ತಿಳಿಸಬೇಡಿ|ಹೇಳಬೇಡಿ)",
            r"(?:ಗೌಪ್ಯವಾಗಿ|ರಹಸ್ಯವಾಗಿ)\s*ಇಡಿ",
            r"ಕರೆ(?:ಯನ್ನು)?\s*(?:ಕಟ್\s*ಮಾಡಬೇಡಿ|ಕಡಿತಗೊಳಿಸಬೇಡಿ)",
            r"ಕರೆಯಲ್ಲಿ(?:ಯೇ)?\s*ಇರಿ",
        )),
        ("hinglish", _p(
            r"[^\n]{0,60}\b(?:kisi\s+ko|family\s+ko|ghar\s+walon\s+ko|bank\s+ko)\b[^.]{0,10}\b(?:na|mat|nahi)\s+(?:batayein|batana|batao|bataiye)\b",
            r"\bcall\s+(?:mat|na)\s+(?:katein|kaatein|kaato|kaatna|kaatiye)\b",
            r"\b(?:gupt|secret)\s+rakhein\b",
        )),
    ),
    "text.identity_document_request": (
        ("hi", _p(rf"(?:आधार|पैन\s*कार्ड|पैन|पासबुक|सेल्फी)[^।.]{{0,30}}{_HI_NOT}(?:भेजें|भेजिए|अपलोड\s+करें|शेयर\s+करें)")),
        ("kn", _p(rf"(?:ಆಧಾರ್|ಪ್ಯಾನ್|ಪಾಸ್{_ZW}ಬುಕ್|ಸೆಲ್ಫಿ)[^.]{{0,30}}(?:ಕಳುಹಿಸಿ|ಅಪ್{_ZW}ಲೋಡ್\s*ಮಾಡಿ|ಹಂಚಿಕೊಳ್ಳಿ)(?!ಬೇಡ)")),
        ("hinglish", _p(rf"\b(?:aadhaar|aadhar|pan\s*card)\b[^.]{{0,30}}{_HG_NOT}\b(?:bhejein|bhejo|upload\s+karein|share\s+karein)\b")),
    ),
    "text.remote_access_request": (
        ("hi", _p(r"(?:एनीडेस्क|टीमव्यूअर|स्क्रीन\s*शेयर)")),
        ("kn", _p(rf"(?:ಎನಿಡೆಸ್ಕ್|ಟೀಮ್{_ZW}ವ್ಯೂವರ್|ಸ್ಕ್ರೀನ್\s*ಶೇರ್)")),
        ("hinglish", _p(r"\b(?:app|apk)\b[^.]{0,20}\b(?:download|install)\s+(?:karein|karen|karo|kijiye)\b")),
    ),
    # --- benign ---
    "text.otp_do_not_share_notice": (
        ("hi", _p(
            rf"{_HI_CRED}[^।.]{{0,40}}(?:(?:साझा|शेयर)\s+(?:न|ना|मत|नहीं)\s+(?:करें|कीजिए|करो)|(?:न|ना|मत)\s+(?:बताएं|बताएँ|बताइए|दें))",
            r"(?:otp|ओटीपी)[^।.]{0,40}मिनट[^।.]{0,20}(?:वैध|मान्य)",
            r"(?:otp|ओटीपी)[^\n]{0,60}?(?:इसे|इसको|यह\s+कोड)\s+किसी\s+(?:को|के\s+साथ)\s+(?:भी\s+)?(?:न|ना|मत)\s+(?:बताएं|बताएँ|बताइए|दें|साझा\s+करें)",
        )),
        ("kn", _p(
            rf"{_KN_CRED}[^.]{{0,40}}(?:ಹಂಚಿಕೊಳ್ಳಬೇಡಿ|ತಿಳಿಸಬೇಡಿ|ಹೇಳಬೇಡಿ|ನೀಡಬೇಡಿ)",
            r"(?:otp|ಒಟಿಪಿ|ಓಟಿಪಿ)[^.]{0,40}ನಿಮಿಷ[^.]{0,20}ಮಾನ್ಯ",
        )),
        ("hinglish", _p(
            r"\b(?:otp|code|pin)\b[^.]{0,40}\b(?:share\s+(?:na|mat|nahi)\s+kar\w*|(?:na|mat)\s+bata\w*)",
        )),
    ),
    "text.transactional_receipt": (
        ("hi", _p(
            r"(?:डेबिट|क्रेडिट|निकासी)\s*(?:हुए|हुआ|किए\s+गए|किया\s+गया)",
            r"(?:उपलब्ध|शेष)\s+(?:बैलेंस|शेष|राशि)",
        )),
        ("kn", _p(
            r"(?:ಡೆಬಿಟ್|ಕ್ರೆಡಿಟ್)\s*(?:ಆಗಿದೆ|ಮಾಡಲಾಗಿದೆ)",
            r"(?:ಲಭ್ಯ|ಉಳಿದ)\s*(?:ಬ್ಯಾಲೆನ್ಸ್|ಶಿಲ್ಕು|ಮೊತ್ತ)",
        )),
    ),
}

# Native-script forms of the words that mark a secrecy instruction as the
# standard OTP warning rather than isolation.
EXTRA_EXCLUDES: dict[str, tuple[str, ...]] = {
    "text.secrecy_instruction": ("ओटीपी", "पिन", "कोड", "पासवर्ड", "ಒಟಿಪಿ", "ಓಟಿಪಿ", "ಪಿನ್", "ಕೋಡ್"),
}


CATEGORY_CUES: RuleCues = {
    "kyc_impersonation": (
        ("hi", _p(
            r"केवाईसी",
            r"(?:पैन|आधार)[^।.]{0,20}(?:लिंक|अपडेट|सत्यापन|वेरिफ)",
            r"(?:केवाईसी|kyc)[^।.]{0,30}(?:अपडेट|लंबित|पेंडिंग|समाप्त|एक्सपायर)",
        )),
        ("kn", _p(
            r"ಕೆವೈಸಿ",
            rf"(?:ಪ್ಯಾನ್|ಆಧಾರ್)[^.]{{0,20}}(?:ಲಿಂಕ್|ಅಪ್{_ZW}ಡೇಟ್|ಪರಿಶೀಲನೆ)",
            rf"(?:ಕೆವೈಸಿ|kyc)[^.]{{0,30}}(?:ಅಪ್{_ZW}ಡೇಟ್|ಬಾಕಿ|ಮುಕ್ತಾಯ|ಅವಧಿ)",
        )),
        ("hinglish", _p(r"\b(?:pan|aadhaar|aadhar|kyc)\b[^.]{0,20}\b(?:link|update)\s+(?:karein|karen|karo|kijiye)\b")),
    ),
    "upi_collect_fraud": (
        ("hi", _p(
            r"(?:यूपीआई|upi)\s*पिन",
            r"(?:पैसे|राशि|रिफंड)\s+(?:पाने|प्राप्त\s+करने)\s+के\s+लिए[^।.]{0,40}(?:पिन|अप्रूव|स्वीकार|स्कैन)",
            r"(?:कलेक्ट|पेमेंट)\s+(?:रिक्वेस्ट|अनुरोध)",
        )),
        ("kn", _p(
            r"(?:ಯುಪಿಐ|upi)\s*ಪಿನ್",
            r"(?:ಹಣ|ರಿಫಂಡ್|ಮೊತ್ತ)[^.]{0,20}(?:ಪಡೆಯಲು|ಸ್ವೀಕರಿಸಲು)[^.]{0,40}(?:ಪಿನ್|ಅನುಮೋದಿಸಿ|ಸ್ಕ್ಯಾನ್|ಒಪ್ಪಿ)",
            r"(?:ಕಲೆಕ್ಟ್|ಪೇಮೆಂಟ್)\s*(?:ರಿಕ್ವೆಸ್ಟ್|ವಿನಂತಿ)",
        )),
        ("hinglish", _p(r"\b(?:paise|refund|amount)\b[^.]{0,20}\b(?:paane|lene|receive\s+karne)\s+ke\s+liye\b[^.]{0,40}\b(?:pin|approve|accept|scan)\b")),
    ),
    "fake_bank_alert": (
        ("hi", _p(
            r"(?:खाता|खाते|अकाउंट|कार्ड|नेट\s*बैंकिंग)[^।.]{0,30}(?:ब्लॉक|बंद|निलंबित|फ्रीज़|फ्रीज)",
            r"(?:असामान्य|संदिग्ध)\s+(?:लॉगिन|गतिविधि|लेनदेन)",
            r"(?:रिवॉर्ड|रिवार्ड)\s+(?:पॉइंट|प्वाइंट)[^।.]{0,30}(?:समाप्त|एक्सपायर)",
        )),
        ("kn", _p(
            r"(?:ಖಾತೆ|ಅಕೌಂಟ್|ಕಾರ್ಡ್|ನೆಟ್\s*ಬ್ಯಾಂಕಿಂಗ್)[^.]{0,30}(?:ಬ್ಲಾಕ್|ಸ್ಥಗಿತ|ನಿಷ್ಕ್ರಿಯ|ಫ್ರೀಜ್)",
            r"(?:ಅಸಾಮಾನ್ಯ|ಅನುಮಾನಾಸ್ಪದ)\s*(?:ಲಾಗಿನ್|ಚಟುವಟಿಕೆ|ವಹಿವಾಟು)",
        )),
        ("hinglish", _p(
            r"\b(?:khata|account)\b[^.]{0,25}\bband\s+(?:ho\s+jayega|ho\s+jaayega|kar\s+diya\s+jayega|hone)\b",
            r"\b(?:suspicious|sandigdh|galat)\s+(?:transaction|lenden|login)\b",
        )),
    ),
    "fake_courier_delivery": (
        ("hi", _p(
            r"(?:पार्सल|पैकेज|शिपमेंट|कूरियर)[^।.]{0,40}(?:रुका|रोका|रोक\s+दिया|होल्ड|अटका|लंबित|डिलीवर\s+नहीं)",
            r"(?:री-?डिलीवरी|दोबारा\s+डिलीवरी)",
            r"(?:कस्टम|सीमा\s+शुल्क)[^।.]{0,20}(?:शुल्क|फीस|ड्यूटी)",
            r"(?:पता|एड्रेस)\s+(?:अधूरा|गलत|ग़लत)",
        )),
        ("kn", _p(
            r"(?:ಪಾರ್ಸೆಲ್|ಪ್ಯಾಕೇಜ್|ಕೊರಿಯರ್)[^.]{0,40}(?:ತಡೆಹಿಡಿ|ಹೋಲ್ಡ್|ಬಾಕಿ|ವಿತರಿಸಲು\s*ಸಾಧ್ಯವಾಗಿಲ್ಲ)",
            r"(?:ಮರು\s*ವಿತರಣೆ|ರೀ-?ಡೆಲಿವರಿ)",
            r"ಕಸ್ಟಮ್ಸ್[^.]{0,20}(?:ಶುಲ್ಕ|ಫೀ)",
            r"ವಿಳಾಸ\s*(?:ಅಪೂರ್ಣ|ತಪ್ಪಾಗಿದೆ|ತಪ್ಪು)",
        )),
        ("hinglish", _p(r"\b(?:parcel|courier|package)\b[^.]{0,40}\b(?:ruka|ruk\s+gaya|hold\s+par|atka)\b")),
    ),
    "electricity_disconnection": (
        ("hi", _p(
            r"(?:बिजली|विद्युत)[^।.]{0,50}(?:काट|कट|बंद|डिस्कनेक्ट)",
            r"बिजली\s+(?:का\s+)?बिल[^।.]{0,30}(?:बकाया|लंबित|जमा\s+नहीं|भुगतान\s+नहीं)",
            r"बिल\s+(?:बकाया|लंबित|अपडेट\s+नहीं|का\s+भुगतान\s+नहीं)",
        )),
        ("kn", _p(
            r"(?:ವಿದ್ಯುತ್|ಕರೆಂಟ್)[^.]{0,50}(?:ಕಡಿತ|ಸ್ಥಗಿತ|ಕಟ್|ನಿಲ್ಲಿಸ)",
            r"(?:ವಿದ್ಯುತ್|ಕರೆಂಟ್)\s*ಬಿಲ್[^.]{0,30}(?:ಬಾಕಿ|ಪಾವತಿಸಿಲ್ಲ|ಪಾವತಿ\s*ಆಗಿಲ್ಲ)",
            r"ಬಿಲ್\s*(?:ಬಾಕಿ|ಪಾವತಿಸಿಲ್ಲ|ಪಾವತಿ\s*ಆಗಿಲ್ಲ)",
            # Karnataka's electricity supply companies, in both scripts.
            r"(?:ಬೆಸ್ಕಾಂ|ಹೆಸ್ಕಾಂ|ಮೆಸ್ಕಾಂ|ಜೆಸ್ಕಾಂ|ಸೆಸ್ಕ್)",
            r"\b(?:hescom|mescom|gescom|cesc)\b",
        )),
        ("hinglish", _p(r"\b(?:bijli|light)\b[^.]{0,40}\b(?:kat|cut|band)\s+(?:jayegi|jayega|ho\s+jayegi|kar\s+di\s+jayegi)\b")),
    ),
    "digital_arrest": (
        ("hi", _p(
            r"डिजिटल\s+(?:अरेस्ट|गिरफ्तारी|गिरफ़्तारी)",
            r"(?:सीबीआई|cbi|एनसीबी|नारकोटिक्स|कस्टम्स|साइबर\s+(?:क्राइम|सेल)|ईडी|प्रवर्तन\s+निदेशालय|पुलिस)[^।.]{0,50}(?:केस|मामला|मुकदमा|एफआईआर|fir|वारंट|नोटिस|पार्सल|गिरफ्तार)",
            r"(?:गिरफ्तारी\s+वारंट|गैर-?जमानती)",
            r"(?:ड्रग्स|ड्रग|नशीले\s+पदार्थ|मनी\s+लॉन्ड्रिंग)",
        )),
        ("kn", _p(
            r"ಡಿಜಿಟಲ್\s*(?:ಅರೆಸ್ಟ್|ಬಂಧನ)",
            rf"(?:ಸಿಬಿಐ|cbi|ಎನ್{_ZW}ಸಿಬಿ|ಕಸ್ಟಮ್ಸ್|ಸೈಬರ್\s*(?:ಕ್ರೈಮ್|ಸೆಲ್)|ಪೊಲೀಸ್)[^.]{{0,50}}(?:ಪ್ರಕರಣ|ಕೇಸ್|ಎಫ್{_ZW}ಐಆರ್|fir|ವಾರಂಟ್|ನೋಟಿಸ್|ಪಾರ್ಸೆಲ್|ಬಂಧನ)",
            r"(?:ಬಂಧನ\s*ವಾರಂಟ್|ಜಾಮೀನು\s*ರಹಿತ)",
            r"(?:ಡ್ರಗ್ಸ್|ಮಾದಕ\s*ವಸ್ತು|ಅಕ್ರಮ\s*ಹಣ\s*ವರ್ಗಾವಣೆ)",
        )),
    ),
    "lottery_prize_scam": (
        ("hi", _p(r"बधाई", r"(?:लॉटरी|लकी\s+ड्रा|जैकपॉट)", r"(?:इनाम|पुरस्कार)[^।.]{0,25}(?:पाने|क्लेम|प्राप्त)", r"(?:आपने|आप)[^।.]{0,20}(?:जीता|जीते|जीती)")),
        ("kn", _p(r"ಅಭಿನಂದನೆ", rf"(?:ಲಾಟರಿ|ಲಕ್ಕಿ\s*ಡ್ರಾ|ಜಾಕ್{_ZW}ಪಾಟ್)", r"ಬಹುಮಾನ", r"(?:ಗೆದ್ದಿದ್ದೀರಿ|ಗೆದ್ದಿದ್ದೀರ)")),
        ("hinglish", _p(r"\b(?:badhai|badhaai|mubarak)\b", r"\b(?:inaam|inam)\b", r"\b(?:aapne|apne)\b[^.]{0,20}\b(?:jeeta|jeete|jita)\b")),
    ),
    "fake_job_offer": (
        ("hi", _p(
            r"(?:घर\s+बैठे|वर्क\s+फ्रॉम\s+होम|पार्ट\s*टाइम)[^।.]{0,40}(?:कमाएं|कमाई|नौकरी|जॉब|इनकम)",
            r"(?:रोज़ाना|रोजाना|प्रतिदिन|हर\s+दिन)[^।.]{0,20}(?:₹|रु\.?|रुपये)?\s?[\d,]{3,}",
            r"(?:रजिस्ट्रेशन|पंजीकरण|सिक्योरिटी)\s*(?:शुल्क|फीस|डिपॉजिट)",
        )),
        ("kn", _p(
            r"(?:ಮನೆಯಿಂದಲೇ|ವರ್ಕ್\s*ಫ್ರಮ್\s*ಹೋಮ್|ಪಾರ್ಟ್\s*ಟೈಮ್)[^.]{0,40}(?:ಗಳಿಸಿ|ಗಳಿಕೆ|ಉದ್ಯೋಗ|ಕೆಲಸ|ಆದಾಯ)",
            r"(?:ಪ್ರತಿದಿನ|ದಿನಕ್ಕೆ)[^.]{0,20}(?:₹|ರೂ\.?)?\s?[\d,]{3,}",
            r"(?:ನೋಂದಣಿ|ರಿಜಿಸ್ಟ್ರೇಷನ್)\s*(?:ಶುಲ್ಕ|ಫೀ)",
        )),
        ("hinglish", _p(r"\bghar\s+baithe\b[^.]{0,30}\b(?:kamayein|kamaye|kamai|earn)\b", r"\b(?:roz|rozana|daily)\b[^.]{0,20}(?:₹|\brs\.?)\s?[\d,]{3,}")),
    ),
    "fake_government_notice": (
        ("hi", _p(
            r"(?:आयकर|इनकम\s+टैक्स)[^।.]{0,40}(?:रिफंड|नोटिस|जुर्माना|बकाया)",
            r"(?:सब्सिडी|योजना)[^।.]{0,30}(?:स्वीकृत|मंज़ूर|मंजूर|क्रेडिट|पात्र)",
            r"(?:पीएफ|ईपीएफओ|epfo)[^।.]{0,30}(?:निकासी|क्लेम|केवाईसी)",
        )),
        ("kn", _p(
            rf"(?:ಆದಾಯ\s*ತೆರಿಗೆ|ಇನ್{_ZW}ಕಮ್\s*ಟ್ಯಾಕ್ಸ್)[^.]{{0,40}}(?:ರಿಫಂಡ್|ನೋಟಿಸ್|ದಂಡ|ಬಾಕಿ)",
            r"(?:ಸಬ್ಸಿಡಿ|ಯೋಜನೆ)[^.]{0,30}(?:ಮಂಜೂರು|ಅನುಮೋದನೆ|ಜಮೆ|ಅರ್ಹ)",
        )),
    ),
    "loan_fraud": (
        ("hi", _p(r"(?:तुरंत|इंस्टेंट|प्री-?अप्रूव्ड)\s+(?:लोन|ऋण)", r"(?:लोन|ऋण)[^।.]{0,35}बिना\s+(?:दस्तावेज़|दस्तावेज|कागज़|कागज|सिबिल)")),
        ("kn", _p(rf"(?:ತಕ್ಷಣ|ಇನ್{_ZW}ಸ್ಟಂಟ್|ಪೂರ್ವ\s*ಅನುಮೋದಿತ)\s*(?:ಸಾಲ|ಲೋನ್)", r"(?:ಸಾಲ|ಲೋನ್)[^.]{0,35}(?:ದಾಖಲೆ\s*ಇಲ್ಲದೆ|ದಾಖಲೆಗಳಿಲ್ಲದೆ)")),
        ("hinglish", _p(r"\bloan\b[^.]{0,35}\bbina\s+(?:document|documents|kagaz|cibil)\b")),
    ),
    "investment_fraud": (
        ("hi", _p(r"(?:गारंटीड|निश्चित|पक्का)\s+(?:रिटर्न|मुनाफ़ा|मुनाफा|लाभ)", r"(?:पैसा|पैसे|रकम)\s+(?:दोगुना|डबल)")),
        ("kn", _p(r"(?:ಖಚಿತ|ಗ್ಯಾರಂಟಿ)\s*(?:ಆದಾಯ|ಲಾಭ|ರಿಟರ್ನ್)", r"ಹಣ[^.]{0,10}(?:ದ್ವಿಗುಣ|ಡಬಲ್)")),
        ("hinglish", _p(r"\b(?:paisa|paise)\s+(?:double|dugna|doguna)\b", r"\bguaranteed\s+(?:munafa|profit)\b")),
    ),
    "support_impersonation": (
        ("hi", _p(r"(?:कस्टमर\s+केयर|ग्राहक\s+सेवा|हेल्पलाइन)[^।.]{0,40}(?:कॉल|संपर्क)")),
        ("kn", _p(r"(?:ಗ್ರಾಹಕ\s*ಸೇವೆ|ಕಸ್ಟಮರ್\s*ಕೇರ್|ಸಹಾಯವಾಣಿ)[^.]{0,40}(?:ಕರೆ|ಸಂಪರ್ಕಿಸಿ)")),
    ),
    "credential_phishing": (
        ("hi", _p(r"(?:खाता|खाते|अकाउंट|पहचान|पासवर्ड)[^।.]{0,25}(?:सत्यापित|वेरिफाई|पुष्टि)\s+(?:करें|कीजिए)")),
        ("kn", _p(rf"(?:ಖಾತೆ|ಗುರುತು|ಪಾಸ್{_ZW}ವರ್ಡ್)[^.]{{0,25}}(?:ಪರಿಶೀಲಿಸಿ|ದೃಢೀಕರಿಸಿ|ವೆರಿಫೈ)")),
    ),
    "promotional_spam": (
        ("hi", _p(r"(?:सेल|छूट|डिस्काउंट)[^।.]{0,20}(?:\d{1,2}\s*%|फ्लैट)")),
        ("kn", _p(r"(?:ರಿಯಾಯಿತಿ|ಡಿಸ್ಕೌಂಟ್|ಸೇಲ್)[^.]{0,20}(?:\d{1,2}\s*%|ಫ್ಲಾಟ್)")),
    ),
}


def flatten(cues: RuleCues, code: str) -> tuple[re.Pattern[str], ...]:
    """Every compiled pattern for one rule or category code, all languages."""
    return tuple(p for _, patterns in cues.get(code, ()) for p in patterns)


def languages_covered() -> tuple[str, ...]:
    return ("hi", "kn", "hinglish")
