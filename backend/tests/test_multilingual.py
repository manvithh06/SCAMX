"""Hindi, Kannada and romanised-Hindi detection.

Every message here is fictional and hand-written for the test; the domains are
the same non-resolving lookalikes the English demo corpus uses. Passing this
file shows the cue sets behave as designed on this corpus - it is not a
measured accuracy on real-world traffic.

The cases mirror the English guarantees:

* each scam pattern is detected in each language,
* the genuine "do not share your OTP" message stays SAFE in each language,
  even though Hindi and Kannada put the negation *after* the verb,
* receipts and ordinary personal messages stay SAFE,
* the English-only text model is not applied to native-script text.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.analyzers.language import detect_language, normalize_indic_digits
from app.analyzers.text_analysis import analyze_text
from app.services.scan_service import _assess_text
from app.services.text_scan import scan_text_content

PHISH = "http://sbi-kyc-verify.tk/update"
COURIER = "http://indiapost-redeliver.top/pay"

# (expected verdict, language, label, text)
CORPUS: list[tuple[str, str, str, str]] = [
    # --- Hindi (Devanagari) ---
    ("DANGEROUS", "hi", "KYC lure",
     f"प्रिय ग्राहक, आपका SBI केवाईसी अपडेट लंबित है। आपका खाता आज ही ब्लॉक हो जाएगा। तुरंत इस लिंक पर क्लिक करें: {PHISH}"),
    ("DANGEROUS", "hi", "OTP request",
     "आपके खाते में संदिग्ध लेनदेन हुआ है। खाता बंद होने से बचाने के लिए अपना OTP तुरंत बताएं।"),
    ("DANGEROUS", "hi", "UPI collect",
     "आपको ₹5000 का रिफंड मिला है। पैसे पाने के लिए कलेक्ट रिक्वेस्ट स्वीकार करें और अपना UPI पिन डालें। refund-dept@okaxis"),
    ("DANGEROUS", "hi", "digital arrest",
     "मैं सीबीआई से बोल रहा हूं। आपके नाम के पार्सल में ड्रग्स मिले हैं और एफआईआर दर्ज हो गई है। "
     "किसी को न बताएं और कॉल पर बने रहें। सत्यापन के लिए ₹50,000 ट्रांसफर करें।"),
    ("DANGEROUS", "hi", "courier fee",
     f"आपका पार्सल कस्टम पर रुका हुआ है। री-डिलीवरी के लिए ₹25 शुल्क का भुगतान करें: {COURIER}"),
    # Threat + urgency only, no link, payment or credential: the English model
    # is not applied to Devanagari, so nothing corroborates past SUSPICIOUS.
    ("SUSPICIOUS", "hi", "electricity threat",
     "आपकी बिजली का कनेक्शन आज रात 9:30 बजे काट दिया जाएगा क्योंकि बिल बकाया है। "
     "तुरंत हमारे अधिकारी से ९८७६५४३२१० पर संपर्क करें।"),
    ("SAFE", "hi", "genuine OTP",
     "लॉगिन के लिए आपका OTP 483920 है। यह 10 मिनट के लिए मान्य है। OTP किसी के साथ साझा न करें।"),
    ("SAFE", "hi", "genuine OTP, warning in next sentence",
     "आपका ओटीपी ४८३९२० है। कृपया इसे किसी को न बताएं। बैंक कभी भी ओटीपी नहीं मांगता।"),
    ("SAFE", "hi", "genuine PIN warning",
     "कृपया अपना पिन किसी को न बताएं। बैंक कभी पिन नहीं मांगता।"),
    ("SAFE", "hi", "receipt",
     "आपके खाते XX4321 से रु 1,250.00 डेबिट हुए। संदर्भ संख्या 998877665544। उपलब्ध बैलेंस रु 12,300।"),
    ("SAFE", "hi", "bill paid",
     "बिजली बिल ₹1,250 का भुगतान सफलतापूर्वक हो गया। धन्यवाद।"),
    ("SAFE", "hi", "personal",
     "माँ, मैं आज रात देर से घर आऊंगा। खाना मत बनाना।"),
    # --- Kannada ---
    ("DANGEROUS", "kn", "KYC lure",
     f"ಆತ್ಮೀಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ಕೆವೈಸಿ ಅಪ್‌ಡೇಟ್ ಬಾಕಿ ಇದೆ. ನಿಮ್ಮ ಖಾತೆ ಇಂದೇ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ತಕ್ಷಣ ಈ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ: {PHISH}"),
    ("DANGEROUS", "kn", "OTP request",
     "ನಿಮ್ಮ ಖಾತೆಯಲ್ಲಿ ಅನುಮಾನಾಸ್ಪದ ವಹಿವಾಟು ಕಂಡುಬಂದಿದೆ. ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುವುದನ್ನು ತಪ್ಪಿಸಲು ನಿಮ್ಮ OTP ತಕ್ಷಣ ತಿಳಿಸಿ."),
    ("DANGEROUS", "kn", "digital arrest",
     "ನಾನು ಸಿಬಿಐ ಅಧಿಕಾರಿ. ನಿಮ್ಮ ಹೆಸರಿನ ಪಾರ್ಸೆಲ್‌ನಲ್ಲಿ ಡ್ರಗ್ಸ್ ಸಿಕ್ಕಿದೆ, ನಿಮ್ಮ ವಿರುದ್ಧ ಪ್ರಕರಣ ದಾಖಲಾಗಿದೆ. "
     "ಯಾರಿಗೂ ತಿಳಿಸಬೇಡಿ, ಕರೆಯಲ್ಲಿಯೇ ಇರಿ. ಪರಿಶೀಲನೆಗಾಗಿ ₹50,000 ವರ್ಗಾಯಿಸಿ."),
    ("DANGEROUS", "kn", "courier fee",
     f"ನಿಮ್ಮ ಪಾರ್ಸೆಲ್ ಕಸ್ಟಮ್ಸ್‌ನಲ್ಲಿ ತಡೆಹಿಡಿಯಲಾಗಿದೆ. ಮರು ವಿತರಣೆಗಾಗಿ ₹25 ಶುಲ್ಕ ಪಾವತಿಸಿ: {COURIER}"),
    ("SUSPICIOUS", "kn", "electricity threat",
     "ನಿಮ್ಮ ವಿದ್ಯುತ್ ಬಿಲ್ ಬಾಕಿ ಇರುವುದರಿಂದ ಇಂದು ರಾತ್ರಿ 9:30ಕ್ಕೆ ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ. "
     "ತಕ್ಷಣ ಬೆಸ್ಕಾಂ ಅಧಿಕಾರಿಯನ್ನು ೯೮೭೬೫೪೩೨೧೦ ಸಂಖ್ಯೆಗೆ ಸಂಪರ್ಕಿಸಿ."),
    ("SAFE", "kn", "genuine OTP",
     "ಲಾಗಿನ್‌ಗಾಗಿ ನಿಮ್ಮ OTP 483920. ಇದು 10 ನಿಮಿಷಗಳವರೆಗೆ ಮಾನ್ಯವಾಗಿರುತ್ತದೆ. ನಿಮ್ಮ OTP ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ."),
    ("SAFE", "kn", "genuine PIN warning",
     "ನಿಮ್ಮ ಪಿನ್ ಅನ್ನು ಯಾರಿಗೂ ತಿಳಿಸಬೇಡಿ. ಬ್ಯಾಂಕ್ ಎಂದಿಗೂ ಪಿನ್ ಕೇಳುವುದಿಲ್ಲ."),
    ("SAFE", "kn", "receipt",
     "ನಿಮ್ಮ ಖಾತೆ XX4321 ರಿಂದ ರೂ 1,250.00 ಡೆಬಿಟ್ ಆಗಿದೆ. ಉಲ್ಲೇಖ ಸಂಖ್ಯೆ 998877665544. ಲಭ್ಯ ಬ್ಯಾಲೆನ್ಸ್ ರೂ 12,300."),
    ("SAFE", "kn", "bill paid",
     "ನಿಮ್ಮ ವಿದ್ಯುತ್ ಬಿಲ್ ₹840 ಯಶಸ್ವಿಯಾಗಿ ಪಾವತಿಯಾಗಿದೆ. ಧನ್ಯವಾದಗಳು."),
    ("SAFE", "kn", "personal",
     "ಅಮ್ಮಾ, ನಾನು ಇಂದು ಸಂಜೆ ಏಳು ಗಂಟೆಗೆ ಮನೆಗೆ ಬರುತ್ತೇನೆ. ಊಟಕ್ಕೆ ಕಾಯಬೇಡಿ."),
    # --- Romanised Hindi ---
    ("DANGEROUS", "hinglish", "KYC lure",
     f"Priya grahak, aapka KYC update pending hai. Aapka khata aaj hi band ho jayega. Turant link par click karein: {PHISH}"),
    ("DANGEROUS", "hinglish", "OTP request",
     "Aapke account mein suspicious transaction hua hai. Account band hone se bachane ke liye apna OTP turant batayein."),
    ("DANGEROUS", "hinglish", "courier fee",
     f"Aapka parcel customs par ruka hai. Redelivery ke liye Rs 25 fees turant pay karein: {COURIER}"),
    ("SAFE", "hinglish", "genuine OTP",
     "Aapka login OTP 483920 hai. Yeh 10 minute ke liye valid hai. OTP kisi ke saath share na karein."),
    ("SAFE", "hinglish", "genuine OTP warning",
     "Apna OTP kisi ko mat batao, bank kabhi OTP nahi maangta."),
]


def _verdict(text: str):
    result = scan_text_content(text)
    assessment, probability = _assess_text(result, text, [])
    return result, assessment, probability


@pytest.mark.parametrize(
    ("expected", "language", "label", "text"),
    CORPUS,
    ids=[f"{lang}-{label}" for _, lang, label, _ in CORPUS],
)
def test_corpus_verdicts(expected: str, language: str, label: str, text: str):
    result, assessment, _ = _verdict(text)
    assert assessment.verdict == expected, [
        (e.code, e.weight) for e in assessment.evidence if e.weight
    ]
    if language in ("hi", "kn"):
        assert result.analysis.language.code == language


# --- language detection -----------------------------------------------------
@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("Your OTP for login is 483920. Do not share it.", "en"),
        ("आपका खाता आज ब्लॉक हो जाएगा, तुरंत अपडेट करें", "hi"),
        ("ನಿಮ್ಮ ಖಾತೆ ಇಂದೇ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ, ತಕ್ಷಣ ಅಪ್‌ಡೇಟ್ ಮಾಡಿ", "kn"),
        ("Aapka khata aaj band ho jayega, turant update karein", "hinglish"),
        ("", "en"),
    ],
)
def test_language_detection(text: str, code: str):
    assert detect_language(text).code == code


def test_mixed_script_lists_every_language_present():
    info = detect_language("ನಿಮ್ಮ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. Visit http://sbi-kyc-verify.tk/update now please")
    assert info.code == "kn"
    assert "en" in info.present


def test_native_digits_are_normalised():
    assert normalize_indic_digits("₹५,०००") == "₹5,000"
    assert normalize_indic_digits("೯೮೭೬೫೪೩೨೧೦") == "9876543210"


def test_native_digit_phone_number_is_extracted():
    result = scan_text_content("तुरंत हमारे अधिकारी से ९८७६५४३२१० पर संपर्क करें, वरना बिजली कट जाएगी।")
    assert any("9876543210" in phone for phone in result.extracted.phones)


# --- negation ---------------------------------------------------------------
@pytest.mark.parametrize(
    "warning",
    [
        "OTP किसी के साथ साझा न करें।",
        "अपना OTP किसी को न बताएं।",
        "OTP शेयर मत करो।",
        "ನಿಮ್ಮ OTP ಅನ್ನು ಯಾರಿಗೂ ತಿಳಿಸಬೇಡಿ.",
        "OTP kisi ke saath share na karein.",
    ],
)
def test_negated_otp_instruction_is_not_a_credential_request(warning: str):
    codes = {s.code for s in analyze_text(warning).signals}
    assert "text.credential_request" not in codes


@pytest.mark.parametrize(
    "request_text",
    [
        "अपना OTP तुरंत बताएं।",
        "अपना UPI पिन डालें।",
        "ನಿಮ್ಮ OTP ತಕ್ಷಣ ತಿಳಿಸಿ.",
        "Apna OTP turant batayein.",
    ],
)
def test_affirmative_otp_instruction_is_a_credential_request(request_text: str):
    codes = {s.code for s in analyze_text(request_text).signals}
    assert "text.credential_request" in codes


def test_secrecy_instruction_still_fires_without_an_otp():
    codes = {s.code for s in analyze_text("इस मामले के बारे में किसी को न बताएं।").signals}
    assert "text.secrecy_instruction" in codes


# --- the English model ------------------------------------------------------
def test_text_model_is_not_applied_to_native_script():
    _, assessment, probability = _verdict(CORPUS[1][3])
    assert probability is None
    assert assessment.model_confidence is None
    assert not any(e.code.startswith("model.") for e in assessment.evidence)
    assert any("not applied" in item for item in assessment.limitations)


def test_language_is_reported_as_zero_weight_context():
    _, assessment, _ = _verdict(CORPUS[0][3])
    language = [e for e in assessment.evidence if e.code == "text.language_detected"]
    assert language and language[0].weight == 0.0
    assert "Hindi" in language[0].label


def test_english_messages_carry_no_language_evidence():
    _, assessment, _ = _verdict("Your OTP for login is 483920. Valid for 10 minutes. Do not share this OTP with anyone.")
    assert not any(e.code == "text.language_detected" for e in assessment.evidence)


# --- end to end -------------------------------------------------------------
def test_hindi_scam_through_the_api(client: TestClient):
    body = client.post("/api/v1/scans/sms", json={"text": CORPUS[0][3]}).json()
    assert body["verdict"] == "DANGEROUS"
    assert body["scam_category"] == "kyc_impersonation"
    assert body["analysis_detail"]["text_analysis"]["language"]["code"] == "hi"


def test_kannada_genuine_otp_through_the_api(client: TestClient):
    text = next(t for exp, lang, label, t in CORPUS if lang == "kn" and label == "genuine OTP")
    body = client.post("/api/v1/scans/sms", json={"text": text}).json()
    assert body["verdict"] == "SAFE"


# --- OCR --------------------------------------------------------------------
def test_hindi_screenshot_is_read_and_flagged(client: TestClient):
    """Needs the Hindi OCR data (scripts/setup_ocr.sh) and a Devanagari font."""
    import io
    from pathlib import Path

    from PIL import Image, ImageDraw, ImageFont, features

    from app.analyzers.ocr import ocr_languages, ocr_status

    deva_font = Path("/usr/share/fonts/noto/NotoSansDevanagari-Regular.ttf")
    latin_font = Path("/usr/share/fonts/noto/NotoSans-Regular.ttf")
    available, _ = ocr_status()
    if not (available and "hin" in ocr_languages() and deva_font.exists()
            and latin_font.exists() and features.check("raqm")):
        pytest.skip("Hindi OCR data, Devanagari font or text shaping not installed")

    lines = [
        ("प्रिय ग्राहक, आपका केवाईसी अपडेट लंबित है।", deva_font),
        ("आपका खाता आज ही ब्लॉक हो जाएगा।", deva_font),
        ("तुरंत इस लिंक पर क्लिक करें:", deva_font),
        (PHISH, latin_font),
    ]
    image = Image.new("RGB", (1100, 300), "white")
    draw = ImageDraw.Draw(image)
    for index, (line, font_path) in enumerate(lines):
        font = ImageFont.truetype(str(font_path), 30, layout_engine=ImageFont.Layout.RAQM)
        draw.text((30, 30 + 60 * index), line, font=font, fill="black")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")

    response = client.post(
        "/api/v1/scans/screenshot",
        files={"file": ("hindi.png", buffer.getvalue(), "image/png")},
    ).json()
    assert "hin" in response["ocr"]["languages"]
    assert "केवाईसी" in response["ocr"]["text"]
    assert response["scan"]["verdict"] == "DANGEROUS"
