"""Language and script detection for message text.

Indian scam messages arrive in three broad shapes, and the pipeline has to know
which one it is looking at:

* **Native script**: Hindi in Devanagari, Kannada in Kannada script. The
  English-trained text model cannot read these at all, so its output would be
  noise and is not used (see `scan_service._assess_text`).
* **Romanised Hindi ("Hinglish")**: Hindi written in Latin letters, the most
  common form in bulk SMS ("aapka account band ho jayega"). Detected from a
  small set of high-frequency function words, since the script alone says
  "English".
* **English**, often with Indian banking vocabulary mixed in.

Detection is deliberately simple and explainable: script counts for native
scripts, a function-word ratio for Hinglish. It is used to choose which cue
sets to describe in the report and whether the English model applies - never
to change a weight on its own.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

DEVANAGARI = (0x0900, 0x097F)
KANNADA = (0x0C80, 0x0CFF)

# Native-script digits, normalised to ASCII before rules and extractors run so
# that "₹५०००" and "೯೮೭೬೫೪೩೨೧೦" are treated like their ASCII forms.
_DIGIT_MAP = {
    **{0x0966 + i: str(i) for i in range(10)},  # Devanagari ०-९
    **{0x0CE6 + i: str(i) for i in range(10)},  # Kannada ೦-೯
}

# High-frequency Hindi function words and verb endings as they are commonly
# romanised. Each is a whole word, and none is an English word, so a message
# needs several of them before it is called Hinglish.
_HINGLISH_WORDS = re.compile(
    r"\b(aap|aapka|aapke|aapki|apka|apke|apki|hai|hain|ho|hoga|hogi|jayega|jaayega|"
    r"jayegi|karein|karen|kare|karo|kijiye|kripya|turant|abhi|warna|nahi|nahin|mat|"
    r"ko|ka|ki|ke|se|mein|par|liye|gaya|gayi|raha|rahi|band|khata|paise|rupaye|"
    r"bhejein|bhejo|batayein|batao|dijiye|mila|milega|jaldi|yeh|ye|apna|apni)\b",
    re.IGNORECASE,
)
_LATIN_WORD = re.compile(r"\b[a-z]{2,}\b", re.IGNORECASE)
_ADDRESS_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+|\S+@\S+")

LANGUAGE_LABELS: dict[str, str] = {
    "en": "English",
    "hi": "Hindi",
    "kn": "Kannada",
    "hinglish": "Hindi (romanised)",
}


@dataclass(frozen=True, slots=True)
class LanguageInfo:
    # Primary language code: en | hi | kn | hinglish.
    code: str
    # Every language with meaningful presence, primary first. A Kannada SMS
    # with an English link is ("kn", "en").
    present: tuple[str, ...]
    # Share of letters in each native script, for the report.
    devanagari_share: float
    kannada_share: float

    @property
    def label(self) -> str:
        return LANGUAGE_LABELS.get(self.code, self.code)

    @property
    def native_script(self) -> bool:
        """True when the primary language is written in a non-Latin script."""
        return self.code in ("hi", "kn")


def normalize_indic_digits(text: str) -> str:
    """Replace Devanagari and Kannada digits with ASCII digits."""
    if not text:
        return ""
    return text.translate(_DIGIT_MAP)


def _in(ch: str, block: tuple[int, int]) -> bool:
    return block[0] <= ord(ch) <= block[1]


def detect_language(text: str) -> LanguageInfo:
    """Classify the dominant language of a message."""
    # Links and addresses are Latin whatever language the message is in, so
    # they are left out of the count.
    content = _ADDRESS_RE.sub(" ", text or "")
    # Vowel signs are combining marks, not "alphabetic" to Python, but they are
    # part of the word; count every non-digit, non-space character in a block.
    deva = sum(1 for ch in content if _in(ch, DEVANAGARI) and not ch.isdigit() and ch != "।")
    kann = sum(1 for ch in content if _in(ch, KANNADA) and not ch.isdigit())
    latin = sum(1 for ch in content if ch.isascii() and ch.isalpha())
    letters = deva + kann + latin
    if letters == 0:
        return LanguageInfo("en", ("en",), 0.0, 0.0)

    deva_share = deva / letters
    kann_share = kann / letters

    present: list[str] = []
    scored = sorted(
        [("hi", deva_share), ("kn", kann_share)], key=lambda pair: -pair[1]
    )
    for code, share in scored:
        # 15% of letters is enough for a script to be "present": a mostly
        # Kannada SMS still carries a Latin URL and a brand name.
        if share >= 0.15:
            present.append(code)

    latin_share = latin / letters
    if latin_share >= 0.15:
        words = _LATIN_WORD.findall(content)
        hinglish_hits = len(_HINGLISH_WORDS.findall(content))
        # At least three distinct function-word hits and a fifth of the words.
        if words and hinglish_hits >= 3 and hinglish_hits / len(words) >= 0.2:
            present.append("hinglish")
        else:
            present.append("en")

    if not present:
        present.append("en")

    # The primary language is the native script with the largest share when
    # one dominates; otherwise whatever the Latin text is.
    if deva_share >= 0.35 or kann_share >= 0.35:
        primary = "hi" if deva_share >= kann_share else "kn"
    else:
        primary = next((code for code in present if code in ("hinglish", "en")), present[0])

    ordered = (primary, *[code for code in present if code != primary])
    return LanguageInfo(primary, ordered, round(deva_share, 3), round(kann_share, 3))
